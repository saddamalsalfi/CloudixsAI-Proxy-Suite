"""
CloudixsAI Proxy Suite - Proxy Engine
Intercepting HTTP/HTTPS proxy that captures all browser traffic.
Runs mitmproxy in a background thread and communicates with the UI.
"""

import threading
import asyncio
from datetime import datetime
from core.logging_utils import get_logger

try:
    from mitmproxy import options as moptions
    from mitmproxy.tools.dump import DumpMaster

    MITMPROXY_AVAILABLE = True
except ImportError:
    MITMPROXY_AVAILABLE = False

from PyQt6.QtCore import QObject, pyqtSignal
from core.session_engine import SessionEngine


logger = get_logger("proxy_engine")


class ProxySignals(QObject):
    """Qt signals for proxy events to communicate with UI thread."""

    new_request = pyqtSignal(dict)
    proxy_started = pyqtSignal(int)
    proxy_stopped = pyqtSignal()
    proxy_error = pyqtSignal(str)
    intercepted_request = pyqtSignal(dict)
    intercepted_response = pyqtSignal(dict)


class RequestInterceptor:
    """mitmproxy addon that captures HTTP flows and emits Qt signals."""

    def __init__(self, signals, db_manager):
        self.signals = signals
        self.db = db_manager
        self.request_counter = 0
        self.intercept_enabled = False
        self.whitelist = set()
        self.pending_intercepts = {}
        self.dropped_intercepts = set()
        self.intercept_responses_enabled = False
        self.pending_response_intercepts = {}
        self.dropped_response_intercepts = set()

    def _is_whitelisted(self, flow):
        if not self.whitelist:
            return False

        host = flow.request.host
        path = flow.request.path
        url = f"{host}{path}"

        for rule_type, rule_val in self.whitelist:
            if rule_type == "Domain":
                if host == rule_val:
                    return True
            elif rule_type == "Subdomain":
                if host == rule_val or host.endswith("." + rule_val):
                    return True
            elif rule_type == "Path":
                if url.startswith(rule_val) or url == rule_val:
                    return True
            elif rule_type == "Extension":
                if path.split("?")[0].endswith(rule_val):
                    return True
        return False

    async def request(self, flow):
        """Called when a client request is intercepted before sending to server."""
        if self.intercept_enabled and not self._is_whitelisted(flow):
            SessionEngine.get_instance().process_flow_request(flow)

            flow_id = id(flow)
            event = asyncio.Event()
            self.pending_intercepts[flow_id] = (flow, event)

            req_headers = "\n".join(
                f"{k}: {v}" for k, v in flow.request.headers.items()
            )
            req_body = ""
            if flow.request.content:
                req_body = flow.request.content.decode("utf-8", errors="replace")

            flow_data = {
                "id": flow_id,
                "method": flow.request.method,
                "scheme": flow.request.scheme,
                "host": flow.request.host,
                "path": flow.request.path,
                "headers": req_headers,
                "body": req_body,
            }

            self.signals.intercepted_request.emit(flow_data)
            await event.wait()

            if flow_id in self.dropped_intercepts:
                self.dropped_intercepts.remove(flow_id)
                flow.kill()

    async def response(self, flow):
        """Called when a response is received from the server."""
        try:
            self.request_counter += 1

            # Decode response if it's compressed (removes content-encoding header)
            flow.response.decode(strict=False)

            SessionEngine.get_instance().process_flow_response(flow)

            req_headers = "\n".join(
                f"{k}: {v}" for k, v in flow.request.headers.items()
            )
            res_headers = "\n".join(
                f"{k}: {v}" for k, v in flow.response.headers.items()
            )

            req_body = ""
            if flow.request.content:
                req_body = flow.request.content.decode("utf-8", errors="replace")

            res_body = ""
            if flow.response.content:
                res_body = flow.response.content.decode("utf-8", errors="replace")

            content_length = len(flow.response.content) if flow.response.content else 0
            mime_type = flow.response.headers.get("content-type", "")

            query_string = ""
            if flow.request.query:
                query_string = "&".join(
                    f"{k}={v}" for k, v in flow.request.query.items()
                )

            entry_id = self.db.add_proxy_entry(
                method=flow.request.method,
                scheme=flow.request.scheme,
                host=flow.request.host,
                port=flow.request.port,
                path=flow.request.path,
                query_string=query_string,
                request_headers=req_headers,
                request_body=req_body,
                status_code=flow.response.status_code,
                response_headers=res_headers,
                response_body=res_body,
                content_length=content_length,
                mime_type=mime_type,
                is_intercepted=0,
            )

            entry_data = {
                "id": entry_id,
                "method": flow.request.method,
                "scheme": flow.request.scheme,
                "host": flow.request.host,
                "port": flow.request.port,
                "path": flow.request.path,
                "status_code": flow.response.status_code,
                "content_length": content_length,
                "mime_type": mime_type,
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "request_headers": req_headers,
                "request_body": req_body,
                "response_headers": res_headers,
                "response_body": res_body,
            }
            self.signals.new_request.emit(entry_data)

            if self.intercept_responses_enabled and not self._is_whitelisted(flow):
                flow_id = id(flow)
                event = asyncio.Event()
                self.pending_response_intercepts[flow_id] = (flow, event)

                res_data = {
                    "id": flow_id,
                    "method": flow.request.method,
                    "scheme": flow.request.scheme,
                    "host": flow.request.host,
                    "path": flow.request.path,
                    "request_headers": req_headers,
                    "request_body": req_body,
                    "status_code": flow.response.status_code,
                    "response_headers": res_headers,
                    "response_body": res_body,
                }
                self.signals.intercepted_response.emit(res_data)
                await event.wait()

                if flow_id in self.dropped_response_intercepts:
                    self.dropped_response_intercepts.remove(flow_id)
                    flow.kill()

        except Exception as e:
            self.signals.proxy_error.emit(f"Flow error: {str(e)}")


class ProxyEngine:
    """Manages the mitmproxy intercepting proxy."""

    def __init__(self, db_manager, port=8080):
        self.db = db_manager
        self.port = port
        self.signals = ProxySignals()
        self.master = None
        self._thread = None
        self._running = False
        self._loop = None

    @property
    def is_available(self):
        return MITMPROXY_AVAILABLE

    @property
    def is_running(self):
        return self._running

    def start(self):
        """Start the proxy in a background thread."""
        if not MITMPROXY_AVAILABLE:
            self.signals.proxy_error.emit(
                "mitmproxy is not installed. Install it with: pip install mitmproxy"
            )
            return False

        if self._running:
            return True

        self._thread = threading.Thread(target=self._run_proxy, daemon=True)
        self._thread.start()
        return True

    def _run_proxy(self):
        """Run the proxy event loop in a background thread."""
        try:
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)

            # Suppress annoying Windows Proactor ConnectionResetError logs
            def handle_exception(loop, context):
                exc = context.get("exception")
                msg = context.get("message", "")
                if exc and isinstance(exc, ConnectionResetError):
                    return
                if "WinError 10054" in str(msg) or "WinError 10054" in str(exc):
                    return
                if "WinError 121" in str(msg) or "WinError 121" in str(exc):
                    return
                # Default behavior for other errors
                loop.default_exception_handler(context)

            self._loop.set_exception_handler(handle_exception)
            self._loop.run_until_complete(self._async_run_proxy())
        except OSError as e:
            if "address already in use" in str(e).lower() or "10048" in str(e):
                self.signals.proxy_error.emit(
                    f"Port {self.port} is already in use. "
                    f"Close the other process or change the port."
                )
            else:
                self.signals.proxy_error.emit(f"Proxy error: {str(e)}")
        except Exception as e:
            self.signals.proxy_error.emit(f"Proxy error: {str(e)}")
        finally:
            self._running = False
            self.signals.proxy_stopped.emit()

    async def _async_run_proxy(self):
        """Async portion of the proxy engine run."""
        # SSL verification - user configurable from database
        ssl_insecure = self.db.get_setting("proxy_ssl_insecure", "False") == "True"
        if ssl_insecure:
            logger.warning(
                "SSL verification is DISABLED for proxy. "
                "This is INSECURE and should only be used in isolated test environments. "
                "Enable it in Proxy Settings."
            )
        else:
            logger.info("SSL verification is ENABLED for proxy connections.")

        opts = moptions.Options(
            listen_host="127.0.0.1",
            listen_port=self.port,
            ssl_insecure=ssl_insecure,
            upstream_cert=False,
            # Ignore strict TLS websocket ports to prevent 502/Handshake errors
            ignore_hosts=["^.*:6002$"],
        )

        self.master = DumpMaster(opts)
        interceptor = RequestInterceptor(self.signals, self.db)
        interceptor.whitelist = set(self.db.get_proxy_whitelist())
        interceptor.intercept_enabled = (
            self.db.get_setting("intercept_enabled", "True") == "True"
        )
        interceptor.intercept_responses_enabled = (
            self.db.get_setting("intercept_responses_enabled", "False") == "True"
        )
        self.master.addons.add(interceptor)

        self._running = True
        self.signals.proxy_started.emit(self.port)

        await self.master.run()

    def stop(self):
        """Stop the proxy."""
        if self.master and self._running:
            try:
                self.master.shutdown()
            except Exception:
                pass
            self._running = False

    def set_port(self, port):
        """Set proxy port (must be called before start)."""
        self.port = port

    def set_intercept(self, enabled: bool):
        """Toggle interception on or off."""
        self.db.set_setting("intercept_enabled", str(enabled))
        if self.master and self._running:
            for addon in self.master.addons.chain:
                if isinstance(addon, RequestInterceptor):
                    addon.intercept_enabled = enabled
                    if not enabled:
                        for flow_id, (flow, event) in list(
                            addon.pending_intercepts.items()
                        ):
                            event.set()
                        addon.pending_intercepts.clear()
                    break

    def set_intercept_responses(self, enabled: bool):
        """Toggle response interception on or off."""
        self.db.set_setting("intercept_responses_enabled", str(enabled))
        if self.master and self._running:
            for addon in self.master.addons.chain:
                if isinstance(addon, RequestInterceptor):
                    addon.intercept_responses_enabled = enabled
                    if not enabled:
                        for flow_id, (flow, event) in list(
                            addon.pending_response_intercepts.items()
                        ):
                            event.set()
                        addon.pending_response_intercepts.clear()
                    break

    def add_whitelist_rule(self, rule_type: str, rule_val: str):
        """Add a rule to the auto-forward whitelist."""
        self.db.add_proxy_whitelist_rule(rule_type, rule_val)
        if self.master and self._running:
            for addon in self.master.addons.chain:
                if isinstance(addon, RequestInterceptor):
                    addon.whitelist.add((rule_type, rule_val))
                    break

    def get_whitelist(self):
        """Return a list of whitelist rules as (type, val)."""
        if self.master and self._running:
            for addon in self.master.addons.chain:
                if isinstance(addon, RequestInterceptor):
                    return list(addon.whitelist)
        return self.db.get_proxy_whitelist()

    def remove_whitelist_rule(self, rule_type: str, rule_val: str):
        """Remove a rule from the auto-forward whitelist."""
        self.db.remove_proxy_whitelist_rule(rule_type, rule_val)
        if self.master and self._running:
            for addon in self.master.addons.chain:
                if isinstance(addon, RequestInterceptor):
                    rule = (rule_type, rule_val)
                    if rule in addon.whitelist:
                        addon.whitelist.remove(rule)
                    break

    def clear_whitelist(self):
        """Clear all hosts from the whitelist."""
        self.db.clear_proxy_whitelist()
        if self.master and self._running:
            for addon in self.master.addons.chain:
                if isinstance(addon, RequestInterceptor):
                    addon.whitelist.clear()
                    break

    def forward_intercept(self, flow_id, raw_request=None):
        """Forward a paused request, optionally with modified data."""
        if not self._loop:
            return
        self._loop.call_soon_threadsafe(
            self._forward_intercept_sync, flow_id, raw_request
        )

    def _forward_intercept_sync(self, flow_id, raw_request):
        addon = next(
            (a for a in self.master.addons.chain if isinstance(a, RequestInterceptor)),
            None,
        )
        if not addon:
            return

        if flow_id in addon.pending_intercepts:
            flow, event = addon.pending_intercepts.pop(flow_id)
            if raw_request is not None:
                self._parse_raw_request(flow, raw_request)
            event.set()

    def drop_intercept(self, flow_id):
        """Drop a paused request."""
        if not self._loop:
            return
        self._loop.call_soon_threadsafe(self._drop_intercept_sync, flow_id)

    def _drop_intercept_sync(self, flow_id):
        addon = next(
            (a for a in self.master.addons.chain if isinstance(a, RequestInterceptor)),
            None,
        )
        if not addon:
            return

        if flow_id in addon.pending_intercepts:
            flow, event = addon.pending_intercepts.pop(flow_id)
            addon.dropped_intercepts.add(flow_id)
            event.set()

    def _parse_raw_request(self, flow, raw_request):
        try:
            raw_request = raw_request.replace("\r\n", "\n")
            parts = raw_request.split("\n\n", 1)
            header_part = parts[0]
            body_part = parts[1] if len(parts) > 1 else ""

            lines = header_part.split("\n")
            first_line = lines[0].strip().split()
            if len(first_line) >= 2:
                flow.request.method = first_line[0]
                flow.request.path = first_line[1]

            flow.request.headers.clear()
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip().lower() != "content-length":
                        flow.request.headers[k.strip()] = v.strip()

            flow.request.content = body_part.encode("utf-8")
        except Exception as e:
            logger.warning("Error parsing raw request: %s", e)

    def forward_response_intercept(self, flow_id, raw_response=None):
        if not self._loop:
            return
        self._loop.call_soon_threadsafe(
            self._forward_response_intercept_sync, flow_id, raw_response
        )

    def _forward_response_intercept_sync(self, flow_id, raw_response):
        addon = next(
            (a for a in self.master.addons.chain if isinstance(a, RequestInterceptor)),
            None,
        )
        if not addon:
            return

        if flow_id in addon.pending_response_intercepts:
            flow, event = addon.pending_response_intercepts.pop(flow_id)
            if raw_response is not None:
                self._parse_raw_response(flow, raw_response)
            event.set()

    def drop_response_intercept(self, flow_id):
        if not self._loop:
            return
        self._loop.call_soon_threadsafe(self._drop_response_intercept_sync, flow_id)

    def _drop_response_intercept_sync(self, flow_id):
        addon = next(
            (a for a in self.master.addons.chain if isinstance(a, RequestInterceptor)),
            None,
        )
        if not addon:
            return

        if flow_id in addon.pending_response_intercepts:
            flow, event = addon.pending_response_intercepts.pop(flow_id)
            addon.dropped_response_intercepts.add(flow_id)
            event.set()

    def _parse_raw_response(self, flow, raw_response):
        try:
            raw_response = raw_response.replace("\r\n", "\n")
            parts = raw_response.split("\n\n", 1)
            header_part = parts[0]
            body_part = parts[1] if len(parts) > 1 else ""

            lines = header_part.split("\n")
            first_line = lines[0].strip().split()
            if len(first_line) >= 2:
                flow.response.status_code = int(first_line[1])

            flow.response.headers.clear()
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    k_lower = k.strip().lower()
                    # Strip encoding and length since we are replacing with raw utf-8 content
                    if k_lower not in ["content-encoding", "content-length"]:
                        flow.response.headers[k.strip()] = v.strip()

            flow.response.content = body_part.encode("utf-8")
        except Exception as e:
            logger.warning("Error parsing raw response: %s", e)
