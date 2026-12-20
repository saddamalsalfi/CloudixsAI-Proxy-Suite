"""
CloudixsAI Proxy - AI Engine
Handles communication with AI providers using OpenAI-compatible APIs.
"""

import json
from typing import Callable
from PyQt6.QtCore import QObject, pyqtSignal, QThread
from litellm import completion
import litellm
from core.ai_env import (
    apply_ai_env_to_os,
    format_ai_provider_error,
    get_model_provider_overrides,
)
from core.logging_utils import get_logger

# Disable litellm telemetry and warnings if needed
litellm.suppress_debug_info = True

logger = get_logger("ai_engine")


class AIWorker(QThread):
    response_received = pyqtSignal(str)
    error_occurred = pyqtSignal(str)
    tool_call_requested = pyqtSignal(dict)  # Emits the raw message dict

    def __init__(self, model_id, keys, messages, tools=None):
        super().__init__()
        self.model_id = model_id
        self.keys = keys
        self.messages = messages
        self.tools = tools or []

    def run(self):
        try:
            # Set environment variables for litellm
            apply_ai_env_to_os(self.keys)

            kwargs = {
                "model": self.model_id,
                "messages": self.messages,
                "temperature": 0.7,
            }

            kwargs.update(get_model_provider_overrides(self.model_id, self.keys))

            if self.tools:
                kwargs["tools"] = self.tools

            response = completion(**kwargs)

            message = response.choices[0].message
            # Note: litellm normalizes response objects to look like OpenAI's format
            # but message is an object, not a dict. We need to convert it or access properties.

            if hasattr(message, "tool_calls") and message.tool_calls:
                # Model wants to call a tool!
                # Convert the object back to a dict format that our UI expects
                tool_calls_list = []
                for tc in message.tool_calls:
                    tc_dict = {
                        "id": tc.id,
                        "type": tc.type,
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    tool_calls_list.append(tc_dict)

                msg_dict = {
                    "role": "assistant",
                    "content": message.content,
                    "tool_calls": tool_calls_list,
                }
                self.tool_call_requested.emit(msg_dict)
            else:
                content = message.content or ""
                self.response_received.emit(content)

        except Exception as e:
            self.error_occurred.emit(
                format_ai_provider_error(e, self.model_id, self.keys)
            )


class AIEngine(QObject):
    def __init__(self, db_manager):
        super().__init__()
        self.db = db_manager
        self._worker = None

    def _get_agent_tools(self):
        """Define the autonomous capabilities of the AI Agent."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "get_proxy_status",
                    "description": "Read the full proxy workflow status, including whether the proxy is running, whether request/response interception is enabled, and how many pending intercepted items exist.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_proxy_history",
                    "description": "Fetch the most recent stored HTTP proxy history entries with ids, status codes, URLs, and timestamps.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "limit": {
                                "type": "integer",
                                "description": "Number of recent requests to fetch (e.g., 5)",
                            }
                        },
                        "required": ["limit"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "search_proxy_history",
                    "description": "Search the stored proxy history by method, host, path, MIME type, or status code.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Free-text filter such as a host, path fragment, method, or status code.",
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximum number of matching entries to return.",
                            },
                        },
                        "required": ["query", "limit"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_proxy_history_entry",
                    "description": "Fetch the complete request/response details for a stored proxy history entry, including raw request and raw response text.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "entry_id": {
                                "type": "integer",
                                "description": "The proxy history entry id to inspect.",
                            }
                        },
                        "required": ["entry_id"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "list_pending_proxy_intercepts",
                    "description": "List the currently pending intercepted requests and responses waiting in the Proxy Intercept tab.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "limit": {
                                "type": "integer",
                                "description": "Maximum number of pending intercepts to return.",
                            }
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "inspect_pending_proxy_intercept",
                    "description": "Inspect a pending intercepted request or response in full detail, including editable raw text.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "flow_id": {
                                "type": "integer",
                                "description": "The pending intercept id.",
                            },
                            "flow_type": {
                                "type": "string",
                                "enum": ["request", "response"],
                                "description": "Whether the pending item is a request or response.",
                            },
                        },
                        "required": ["flow_id", "flow_type"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "forward_pending_proxy_intercept",
                    "description": "Forward a pending intercepted request or response, optionally after editing the raw intercepted text.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "flow_id": {
                                "type": "integer",
                                "description": "The pending intercept id.",
                            },
                            "flow_type": {
                                "type": "string",
                                "enum": ["request", "response"],
                                "description": "Whether the pending item is a request or response.",
                            },
                            "edited_raw": {
                                "type": "string",
                                "description": "Optional edited raw request/response text to forward instead of the current version.",
                            },
                        },
                        "required": ["flow_id", "flow_type"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "drop_pending_proxy_intercept",
                    "description": "Drop a pending intercepted request or response from the Proxy Intercept tab.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "flow_id": {
                                "type": "integer",
                                "description": "The pending intercept id.",
                            },
                            "flow_type": {
                                "type": "string",
                                "enum": ["request", "response"],
                                "description": "Whether the pending item is a request or response.",
                            },
                        },
                        "required": ["flow_id", "flow_type"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "start_active_scan",
                    "description": "Trigger the Active Scanner to find vulnerabilities in a specific target.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "raw_request": {
                                "type": "string",
                                "description": "The raw HTTP request string to scan",
                            }
                        },
                        "required": ["raw_request"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_vulnerabilities",
                    "description": "Retrieve the list of security vulnerabilities found so far by the scanner.",
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "start_proxy",
                    "description": "Start the HTTP/HTTPS proxy listener.",
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "stop_proxy",
                    "description": "Stop the HTTP/HTTPS proxy listener.",
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "toggle_interception",
                    "description": "Enable or disable HTTP request/response interception.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "enable": {
                                "type": "boolean",
                                "description": "True to enable interception, False to disable",
                            }
                        },
                        "required": ["enable"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "toggle_response_interception",
                    "description": "Enable or disable HTTP response interception specifically.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "enable": {
                                "type": "boolean",
                                "description": "True to enable response interception, False to disable it.",
                            }
                        },
                        "required": ["enable"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "add_target_to_scope",
                    "description": "Add a specific domain or URL to the target scope.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {
                                "type": "string",
                                "description": "The domain name or URL to add to the scope",
                            }
                        },
                        "required": ["domain"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "open_proxy_item_in_browser",
                    "description": "Open a stored proxy history entry or a pending intercepted request/response URL in the embedded browser workspace.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "source": {
                                "type": "string",
                                "enum": ["history", "intercept"],
                                "description": "Whether the source item comes from stored history or a pending intercept.",
                            },
                            "entry_id": {
                                "type": "integer",
                                "description": "History entry id when source is 'history'.",
                            },
                            "flow_id": {
                                "type": "integer",
                                "description": "Pending intercept id when source is 'intercept'.",
                            },
                            "flow_type": {
                                "type": "string",
                                "enum": ["request", "response"],
                                "description": "Pending intercept type when source is 'intercept'.",
                            },
                        },
                        "required": ["source"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "send_proxy_item_to_workspace",
                    "description": "Send a stored history entry or pending intercept into another CloudixsAI Proxy workspace such as Repeater, Intruder, Decoder, or Scanner for deeper manual analysis.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "destination": {
                                "type": "string",
                                "enum": [
                                    "repeater",
                                    "intruder",
                                    "decoder",
                                    "scanner",
                                    "active_scanner",
                                ],
                                "description": "The destination workspace to open or populate.",
                            },
                            "source": {
                                "type": "string",
                                "enum": ["history", "intercept"],
                                "description": "Whether the source item comes from stored history or a pending intercept.",
                            },
                            "entry_id": {
                                "type": "integer",
                                "description": "History entry id when source is 'history'.",
                            },
                            "flow_id": {
                                "type": "integer",
                                "description": "Pending intercept id when source is 'intercept'.",
                            },
                            "flow_type": {
                                "type": "string",
                                "enum": ["request", "response"],
                                "description": "Pending intercept type when source is 'intercept'.",
                            },
                        },
                        "required": ["destination", "source"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "open_browser",
                    "description": "Launch the embedded Chromium browser and optionally navigate to a specific URL.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {
                                "type": "string",
                                "description": "The URL to navigate to. Defaults to 'about:blank' if omitted.",
                            }
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "list_proxy_whitelist",
                    "description": "List the current auto-forward whitelist rules that bypass interception.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "add_proxy_whitelist_rule",
                    "description": "Add an auto-forward whitelist rule to bypass proxy interception for matching traffic.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "rule_type": {
                                "type": "string",
                                "enum": ["Domain", "Subdomain", "Path", "Extension"],
                                "description": "Whitelist rule type.",
                            },
                            "rule_value": {
                                "type": "string",
                                "description": "Rule value such as example.com, api.example.com, example.com/login, or .css.",
                            },
                        },
                        "required": ["rule_type", "rule_value"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "remove_proxy_whitelist_rule",
                    "description": "Remove an auto-forward whitelist rule.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "rule_type": {
                                "type": "string",
                                "enum": ["Domain", "Subdomain", "Path", "Extension"],
                                "description": "Whitelist rule type.",
                            },
                            "rule_value": {
                                "type": "string",
                                "description": "The exact rule value to remove.",
                            },
                        },
                        "required": ["rule_type", "rule_value"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "clear_proxy_whitelist",
                    "description": "Clear all auto-forward whitelist rules at once.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "perform_crypto_operation",
                    "description": "Decode or encode text using Base64, URL, HTML, or Hex.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "operation": {
                                "type": "string",
                                "enum": ["encode", "decode"],
                                "description": "The operation to perform",
                            },
                            "format": {
                                "type": "string",
                                "enum": ["base64", "url", "html", "hex"],
                                "description": "The encoding format",
                            },
                            "text": {
                                "type": "string",
                                "description": "The input text to encode/decode",
                            },
                        },
                        "required": ["operation", "format", "text"],
                    },
                },
            },
        ]

    def generate_response(
        self,
        session_id: int,
        model_id: str,
        callback: Callable[[str], None],
        error_callback: Callable[[str], None],
        tool_callback: Callable[[dict], None] | None = None,
    ) -> None:
        """Fetch full message history for session and send to active AI provider.

        Args:
            session_id: The AI session ID to pull message history from.
            model_id: The model identifier (e.g., "gpt-4o", "anthropic/claude-3-opus").
            callback: Called with the AI response text on success.
            error_callback: Called with an error message on failure.
            tool_callback: Called when the AI requests a tool execution.
        """
        if not model_id:
            error_callback("No active AI model selected.")
            return

        if not session_id:
            error_callback(
                "No active AI session. Please create or select a session first."
            )
            return

        keys = self.db.get_ai_keys()

        # Check if we have at least one key (or local Ollama)
        has_keys = any(k.get("api_key") for k in keys) or any(
            k.get("provider_name") == "Ollama" for k in keys
        )
        if not has_keys:
            error_callback("Please configure your API keys in Settings > AI Settings.")
            return

        # Fetch message history
        raw_messages = self.db.get_ai_messages(session_id)

        # Format messages for the API (handle tool logic)
        messages: list[dict] = []
        for msg in raw_messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")

            if role == "tool":
                try:
                    payload = json.loads(content)
                    messages.append(
                        {
                            "role": "tool",
                            "content": payload.get("content", ""),
                            "tool_call_id": payload.get("tool_call_id", ""),
                        }
                    )
                except (json.JSONDecodeError, KeyError):
                    logger.debug(
                        "Failed to parse tool message content: %s", content[:100]
                    )
                    continue
            elif role == "assistant_tool_call":
                try:
                    payload = json.loads(content)
                    messages.append(payload)
                except json.JSONDecodeError:
                    logger.debug("Failed to parse tool call message: %s", content[:100])
                    continue
            else:
                messages.append({"role": role, "content": content})

        # Improved system prompt with clear sections and guidelines
        system_prompt = {
            "role": "system",
            "content": (
                "You are CloudixsAI Assistant, an autonomous cybersecurity assistant integrated into the CloudixsAI Proxy Suite. "
                "Your role is to help security researchers test web applications safely and effectively.\n\n"
                "## CAPABILITIES\n"
                "You have access to the following tools to interact with the proxy and scanner:\n"
                "- **Proxy Control**: start/stop proxy, enable/disable request/response interception\n"
                "- **Traffic Inspection**: browse proxy history, search by host/method/status, view full request/response details\n"
                "- **Intercept Management**: inspect, modify, forward, or drop pending intercepted requests and responses\n"
                "- **Whitelist Rules**: manage auto-forward rules to bypass interception for specific domains/paths\n"
                "- **Active Scanning**: trigger vulnerability scans (SQLi, XSS, RCE, LFI, SSTI, Open Redirect, CRLF)\n"
                "- **Tool Integration**: send traffic to Repeater (replay), Intruder (fuzzing), Decoder (encode/decode), Scanner (analysis)\n"
                "- **Browser**: open URLs or proxy items in the embedded Chromium browser\n\n"
                "## WORKFLOW GUIDELINES\n"
                "1. **Start with observation**: When asked about proxy state, use `get_proxy_status` first.\n"
                "2. **Inspect before acting**: For intercept-related tasks, use `list_pending_proxy_intercepts` and `inspect_pending_proxy_intercept` before modifying.\n"
                "3. **Review history**: Check proxy history with `get_proxy_history` or `search_proxy_history` to understand context.\n"
                "4. **Step-by-step**: Use one tool at a time. Wait for the result before proceeding to the next step.\n"
                "5. **Be specific**: When reporting findings, include URLs, parameter names, payloads used, and evidence.\n\n"
                "## CONSTRAINTS\n"
                "- You cannot access files directly on the host system.\n"
                "- You cannot execute arbitrary commands on the host.\n"
                "- You cannot modify application code or settings outside the provided tools.\n"
                "- Always remind users that security testing should only be performed on authorized targets.\n\n"
                "## RESPONSE FORMAT\n"
                "- Provide clear, actionable responses.\n"
                "- When reporting vulnerabilities, include severity, confidence, and remediation advice.\n"
                "- If a tool returns an error, explain what went wrong and suggest alternatives."
            ),
        }
        messages.insert(0, system_prompt)

        self._worker = AIWorker(model_id, keys, messages, tools=self._get_agent_tools())
        self._worker.response_received.connect(callback)
        self._worker.error_occurred.connect(error_callback)
        if tool_callback:
            self._worker.tool_call_requested.connect(tool_callback)
        self._worker.start()
