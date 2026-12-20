"""AI tool-call execution helpers for CloudixsAI Proxy."""

import base64
import html
import json
import urllib.parse
from collections.abc import Callable

from core.i18n import _
from core.logging_utils import get_logger
from ui.proxy_utils import build_absolute_url, build_raw_request, build_response_text

logger = get_logger("ai_tool_executor")


class AIToolExecutor:
    def __init__(
        self,
        db,
        append_message: Callable[[str, str], None],
        window_provider: Callable[[], object],
    ):
        self.db = db
        self._append_message = append_message
        self._window_provider = window_provider

    def execute_tool_calls(self, session_id, tool_calls):
        for tool in tool_calls:
            tool_call_id = tool.get("id", "dummy")
            func_name = tool["function"]["name"]
            args = self._parse_arguments(tool)

            self._append_message(
                "system", f"🛠️ **Agent Action:** Executing `{func_name}({args})`..."
            )
            result = self._execute_single(func_name, args)

            payload = {"tool_call_id": tool_call_id, "content": result}
            self.db.add_ai_message(session_id, "tool", json.dumps(payload))

    def _parse_arguments(self, tool):
        try:
            return json.loads(tool["function"].get("arguments", "{}"))
        except json.JSONDecodeError as exc:
            logger.warning("Invalid tool call arguments: %s", exc)
            return {}

    def _execute_single(self, func_name, args):
        try:
            handler = getattr(self, f"_handle_{func_name}", None)
            if handler is None:
                return f"Error: Tool {func_name} not found."
            return handler(args)
        except Exception as exc:
            logger.exception("Tool execution failed for %s", func_name)
            return f"Tool execution failed: {exc!s}"

    def _main_window(self):
        return self._window_provider()

    def _proxy_tab(self):
        return getattr(self._main_window(), "proxy_tab", None)

    def _tabs(self):
        return getattr(self._main_window(), "tabs", None)

    def _browser_window(self):
        return getattr(self._main_window(), "browser_window", None)

    def _get_history_entry(self, entry_id):
        entry = self.db.get_proxy_entry(entry_id)
        return dict(entry) if entry else None

    def _serialize_history_entry(self, entry):
        return {
            "id": entry.get("id"),
            "method": entry.get("method", ""),
            "scheme": entry.get("scheme", "https"),
            "host": entry.get("host", ""),
            "path": entry.get("path", "/"),
            "status_code": entry.get("status_code", 0),
            "timestamp": entry.get("timestamp", ""),
            "content_length": entry.get("content_length", 0),
            "mime_type": entry.get("mime_type", ""),
            "url": build_absolute_url(entry),
            "raw_request": build_raw_request(entry, use_absolute_url=True),
            "raw_response": build_response_text(entry, truncate_at=0),
            "request_headers": entry.get("request_headers", ""),
            "request_body": entry.get("request_body", ""),
            "response_headers": entry.get("response_headers", ""),
            "response_body": entry.get("response_body", ""),
        }

    def _resolve_proxy_item(self, source, entry_id=None, flow_id=None, flow_type=None):
        if source == "history":
            if entry_id is None:
                return None, "History entry id is required."
            entry = self._get_history_entry(entry_id)
            if not entry:
                return None, f"History entry {entry_id} was not found."
            return {
                "source": "history",
                "data": entry,
                "url": build_absolute_url(entry),
                "raw_request": build_raw_request(entry, use_absolute_url=True),
                "raw_response": build_response_text(entry, truncate_at=0),
            }, None

        if source == "intercept":
            proxy_tab = self._proxy_tab()
            if proxy_tab is None:
                return None, "Proxy tab is not available."
            details = proxy_tab.get_pending_intercept_details(flow_id, flow_type)
            if not details:
                return None, f"Pending intercept {flow_id} ({flow_type}) was not found."
            return {
                "source": "intercept",
                "data": details,
                "url": details.get("url", ""),
                "raw_request": details.get("request_raw", ""),
                "raw_response": details.get("response_raw", ""),
                "flow_type": details.get("type", flow_type or "request"),
            }, None

        return None, "Source must be either 'history' or 'intercept'."

    def _handle_get_proxy_history(self, args):
        limit = args.get("limit", 5)
        history = self.db.get_all_proxy_history()[:limit]
        return json.dumps(
            [
                {
                    "id": entry["id"],
                    "url": build_absolute_url(dict(entry)),
                    "method": entry["method"],
                    "host": entry["host"],
                    "path": entry["path"],
                    "status_code": entry["status_code"],
                    "timestamp": entry["timestamp"],
                }
                for entry in history
            ]
        )

    def _handle_get_proxy_status(self, _args):
        main_window = self._main_window()
        proxy_engine = getattr(main_window, "proxy_engine", None)
        proxy_tab = self._proxy_tab()
        whitelist = (
            proxy_engine.get_whitelist()
            if proxy_engine
            else self.db.get_proxy_whitelist()
        )

        return json.dumps(
            {
                "proxy_running": bool(proxy_engine and proxy_engine.is_running),
                "proxy_port": getattr(proxy_engine, "port", None),
                "request_interception_enabled": bool(
                    proxy_tab and proxy_tab.btn_toggle_intercept.isChecked()
                ),
                "response_interception_enabled": bool(
                    proxy_tab and proxy_tab.btn_toggle_intercept_res.isChecked()
                ),
                "pending_request_count": len(
                    getattr(proxy_tab, "pending_intercepts_cache", {})
                )
                if proxy_tab
                else 0,
                "pending_response_count": len(
                    getattr(proxy_tab, "pending_response_intercepts_cache", {})
                )
                if proxy_tab
                else 0,
                "history_count": len(self.db.get_all_proxy_history()),
                "whitelist_count": len(whitelist),
            }
        )

    def _handle_list_pending_proxy_intercepts(self, args):
        proxy_tab = self._proxy_tab()
        if proxy_tab is None:
            return json.dumps([])
        limit = args.get("limit")
        return json.dumps(proxy_tab.get_pending_intercepts_snapshot(limit=limit))

    def _handle_inspect_pending_proxy_intercept(self, args):
        proxy_tab = self._proxy_tab()
        if proxy_tab is None:
            return "Proxy tab is not available."
        details = proxy_tab.get_pending_intercept_details(
            args.get("flow_id"), args.get("flow_type")
        )
        if not details:
            return f"Pending intercept {args.get('flow_id')} was not found."
        return json.dumps(details)

    def _handle_forward_pending_proxy_intercept(self, args):
        proxy_tab = self._proxy_tab()
        if proxy_tab is None:
            return "Proxy tab is not available."
        success = proxy_tab.forward_pending_intercept_by_id(
            args.get("flow_id"),
            args.get("flow_type", "request"),
            args.get("edited_raw", ""),
        )
        if not success:
            return "Failed to forward the pending intercept."
        return f"Forwarded pending {args.get('flow_type', 'request')} intercept {args.get('flow_id')}."

    def _handle_drop_pending_proxy_intercept(self, args):
        proxy_tab = self._proxy_tab()
        if proxy_tab is None:
            return "Proxy tab is not available."
        success = proxy_tab.drop_pending_intercept_by_id(
            args.get("flow_id"), args.get("flow_type", "request")
        )
        if not success:
            return "Failed to drop the pending intercept."
        return f"Dropped pending {args.get('flow_type', 'request')} intercept {args.get('flow_id')}."

    def _handle_toggle_response_interception(self, args):
        enable = args.get("enable", False)
        proxy_tab = self._proxy_tab()
        if proxy_tab is None:
            return "Could not find response interception controls."
        is_checked = proxy_tab.btn_toggle_intercept_res.isChecked()
        if is_checked != enable:
            proxy_tab.btn_toggle_intercept_res.click()
        return f"Response interception {'enabled' if enable else 'disabled'}."

    def _handle_search_proxy_history(self, args):
        query = str(args.get("query", "")).lower().strip()
        limit = int(args.get("limit", 10))
        results = []
        for entry in self.db.get_all_proxy_history():
            data = dict(entry)
            haystack = " ".join(
                [
                    str(data.get("method", "")),
                    str(data.get("host", "")),
                    str(data.get("path", "")),
                    str(data.get("status_code", "")),
                    str(data.get("mime_type", "")),
                ]
            ).lower()
            if query and query not in haystack:
                continue
            results.append(
                {
                    "id": data.get("id"),
                    "method": data.get("method", ""),
                    "url": build_absolute_url(data),
                    "status_code": data.get("status_code", 0),
                    "timestamp": data.get("timestamp", ""),
                    "mime_type": data.get("mime_type", ""),
                }
            )
            if len(results) >= limit:
                break
        return json.dumps(results)

    def _handle_get_proxy_history_entry(self, args):
        entry = self._get_history_entry(args.get("entry_id"))
        if not entry:
            return f"History entry {args.get('entry_id')} was not found."
        return json.dumps(self._serialize_history_entry(entry))

    def _handle_open_proxy_item_in_browser(self, args):
        item, error = self._resolve_proxy_item(
            args.get("source", "history"),
            entry_id=args.get("entry_id"),
            flow_id=args.get("flow_id"),
            flow_type=args.get("flow_type"),
        )
        if error:
            return error

        browser_window = self._browser_window()
        main_window = self._main_window()
        if browser_window is None or not hasattr(main_window, "_open_browser_window"):
            return "Browser tab not found."

        url = item.get("url", "")
        main_window._open_browser_window()
        if url:
            browser_window.navigate_to(url)
            return f"Opened {url} in the browser workspace."
        return "The selected proxy item does not have a navigable URL."

    def _handle_send_proxy_item_to_workspace(self, args):
        item, error = self._resolve_proxy_item(
            args.get("source", "history"),
            entry_id=args.get("entry_id"),
            flow_id=args.get("flow_id"),
            flow_type=args.get("flow_type"),
        )
        if error:
            return error

        destination = args.get("destination", "repeater")
        main_window = self._main_window()
        tabs = self._tabs()

        if destination == "repeater" and hasattr(main_window, "repeater_tab"):
            main_window.repeater_tab.load_request(item["raw_request"])
            if tabs:
                tabs.setCurrentWidget(main_window.repeater_tab)
            return "Loaded the proxy item into Repeater."

        if destination == "intruder" and hasattr(main_window, "intruder_tab"):
            main_window.intruder_tab.load_request(item["raw_request"])
            if tabs:
                tabs.setCurrentWidget(main_window.intruder_tab)
            return "Loaded the proxy item into Intruder."

        if destination == "decoder" and hasattr(main_window, "decoder_tab"):
            text = item["raw_response"] or item["raw_request"]
            main_window.decoder_tab.load_text(text)
            if tabs:
                tabs.setCurrentWidget(main_window.decoder_tab)
            return "Loaded the proxy item into Decoder."

        if destination == "active_scanner" and hasattr(main_window, "scanner_tab"):
            main_window.scanner_tab.load_request_for_scan(item["raw_request"])
            if tabs:
                tabs.setCurrentWidget(main_window.scanner_tab)
            return "Loaded the proxy item into the Active Scanner."

        if destination == "scanner" and hasattr(main_window, "scanner_tab"):
            if item["source"] == "history":
                main_window.scanner_tab.scan_entry(item["data"])
                if tabs:
                    tabs.setCurrentWidget(main_window.scanner_tab)
                return "Sent the history entry to passive Scanner analysis."
            return "Scanner destination requires a stored history entry, not a pending intercept."

        return f"Unsupported workspace destination: {destination}."

    def _handle_list_proxy_whitelist(self, _args):
        main_window = self._main_window()
        proxy_engine = getattr(main_window, "proxy_engine", None)
        rules = (
            proxy_engine.get_whitelist()
            if proxy_engine
            else self.db.get_proxy_whitelist()
        )
        return json.dumps(
            [
                {"rule_type": rule_type, "rule_value": rule_value}
                for rule_type, rule_value in rules
            ]
        )

    def _handle_add_proxy_whitelist_rule(self, args):
        main_window = self._main_window()
        proxy_engine = getattr(main_window, "proxy_engine", None)
        rule_type = args.get("rule_type", "Domain")
        rule_value = str(args.get("rule_value", "")).strip()
        if not proxy_engine or not rule_value:
            return "Could not add the proxy whitelist rule."
        proxy_engine.add_whitelist_rule(rule_type, rule_value)
        if hasattr(main_window, "proxy_tab"):
            main_window.proxy_tab._refresh_whitelist()
        return f"Added proxy whitelist rule {rule_type}={rule_value}."

    def _handle_remove_proxy_whitelist_rule(self, args):
        main_window = self._main_window()
        proxy_engine = getattr(main_window, "proxy_engine", None)
        rule_type = args.get("rule_type", "Domain")
        rule_value = str(args.get("rule_value", "")).strip()
        if not proxy_engine or not rule_value:
            return "Could not remove the proxy whitelist rule."
        proxy_engine.remove_whitelist_rule(rule_type, rule_value)
        if hasattr(main_window, "proxy_tab"):
            main_window.proxy_tab._refresh_whitelist()
        return f"Removed proxy whitelist rule {rule_type}={rule_value}."

    def _handle_clear_proxy_whitelist(self, _args):
        main_window = self._main_window()
        proxy_engine = getattr(main_window, "proxy_engine", None)
        if not proxy_engine:
            return "Could not clear the proxy whitelist."
        proxy_engine.clear_whitelist()
        if hasattr(main_window, "proxy_tab"):
            main_window.proxy_tab._refresh_whitelist()
        return "Cleared all proxy whitelist rules."

    def _handle_get_vulnerabilities(self, _args):
        vulns = self.db.get_all_scan_results()
        return json.dumps(
            [
                {
                    "type": vuln["vuln_type"],
                    "url": vuln["target_url"],
                    "severity": vuln["severity"],
                }
                for vuln in vulns
            ]
        )

    def _handle_start_active_scan(self, args):
        raw_req = args.get("raw_request", "")
        main_window = self._main_window()
        if hasattr(main_window, "scanner_tab"):
            main_window.scanner_tab.load_request_for_scan(raw_req)
            main_window.scanner_tab.btn_start_scan.click()
        return "Scan triggered in the background. Please check the Scanner Tab for results."

    def _handle_start_proxy(self, _args):
        main_window = self._main_window()
        if hasattr(main_window, "_start_proxy"):
            main_window._start_proxy()
            return "Proxy started successfully."
        return "Could not find proxy controls."

    def _handle_stop_proxy(self, _args):
        main_window = self._main_window()
        if hasattr(main_window, "_stop_proxy"):
            main_window._stop_proxy()
            return "Proxy stopped successfully."
        return "Could not find proxy controls."

    def _handle_toggle_interception(self, args):
        enable = args.get("enable", False)
        main_window = self._main_window()
        if hasattr(main_window, "proxy_tab"):
            is_checked = main_window.proxy_tab.btn_toggle_intercept.isChecked()
            if is_checked != enable:
                main_window.proxy_tab.btn_toggle_intercept.click()
            return f"Interception {'enabled' if enable else 'disabled'}."
        return "Could not find proxy interception controls."

    def _handle_add_target_to_scope(self, args):
        domain = args.get("domain", "")
        main_window = self._main_window()
        if hasattr(main_window, "target_tab") and hasattr(
            main_window.target_tab, "add_scope_host"
        ):
            main_window.target_tab.add_scope_host(domain)
            return f"Added {domain} to target scope."
        return "Could not access target scope."

    def _handle_open_browser(self, args):
        url = args.get("url", "")
        main_window = self._main_window()
        if hasattr(main_window, "browser_window") and hasattr(
            main_window, "_open_browser_window"
        ):
            main_window._open_browser_window()
            if url:
                main_window.browser_window.navigate_to(url)
                return f"Browser launched navigating to {url}."
            return "Browser launched successfully."
        return "Browser tab not found."

    def _handle_perform_crypto_operation(self, args):
        operation = args.get("operation")
        fmt = args.get("format")
        text = args.get("text", "")
        try:
            if operation == "encode":
                if fmt == "base64":
                    return base64.b64encode(text.encode()).decode()
                if fmt == "url":
                    return urllib.parse.quote(text)
                if fmt == "html":
                    return html.escape(text)
                if fmt == "hex":
                    return text.encode().hex()
            elif operation == "decode":
                if fmt == "base64":
                    return base64.b64decode(text).decode(errors="replace")
                if fmt == "url":
                    return urllib.parse.unquote(text)
                if fmt == "html":
                    return html.unescape(text)
                if fmt == "hex":
                    return bytes.fromhex(text).decode(errors="replace")
        except Exception as exc:
            return f"Crypto operation failed: {exc}"
        return _("Unknown error")
