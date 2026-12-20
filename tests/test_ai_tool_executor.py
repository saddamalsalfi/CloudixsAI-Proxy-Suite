import json

from core.database import DatabaseManager
from ui.ai_tool_executor import AIToolExecutor


class DummyWindow:
    pass


class DummyButton:
    def __init__(self, checked=False):
        self._checked = checked

    def isChecked(self):
        return self._checked

    def click(self):
        self._checked = not self._checked


class DummyTabs:
    def __init__(self):
        self.current_widget = None

    def setCurrentWidget(self, widget):
        self.current_widget = widget


class DummyBrowserWindow:
    def __init__(self):
        self.urls = []

    def navigate_to(self, url):
        self.urls.append(url)


class DummyLoadTab:
    def __init__(self):
        self.loaded = None

    def load_request(self, raw_request):
        self.loaded = raw_request

    def load_text(self, text):
        self.loaded = text

    def load_request_for_scan(self, raw_request):
        self.loaded = raw_request

    def scan_entry(self, entry):
        self.loaded = entry


class DummyProxyEngine:
    def __init__(self):
        self.is_running = True
        self.port = 8080
        self.whitelist = []

    def get_whitelist(self):
        return list(self.whitelist)

    def add_whitelist_rule(self, rule_type, rule_value):
        self.whitelist.append((rule_type, rule_value))

    def remove_whitelist_rule(self, rule_type, rule_value):
        self.whitelist = [
            rule for rule in self.whitelist if rule != (rule_type, rule_value)
        ]

    def clear_whitelist(self):
        self.whitelist.clear()


class DummyProxyTab:
    def __init__(self):
        self.btn_toggle_intercept = DummyButton(True)
        self.btn_toggle_intercept_res = DummyButton(False)
        self.pending_intercepts_cache = {"101": {"id": 101}}
        self.pending_response_intercepts_cache = {"202": {"id": 202}}
        self.forwarded = []
        self.dropped = []
        self.refreshed_whitelist = False

    def get_pending_intercepts_snapshot(self, limit=None):
        items = [
            {
                "id": 101,
                "type": "request",
                "method": "GET",
                "host": "example.com",
                "path": "/login",
                "url": "https://example.com/login",
            },
            {
                "id": 202,
                "type": "response",
                "method": "GET",
                "host": "example.com",
                "path": "/login",
                "url": "https://example.com/login",
            },
        ]
        return items[:limit] if limit else items

    def get_pending_intercept_details(self, flow_id, flow_type=None):
        if str(flow_id) == "101":
            return {
                "id": 101,
                "type": "request",
                "url": "https://example.com/login",
                "request_raw": "GET /login HTTP/1.1\nHost: example.com\n",
                "response_raw": "",
                "method": "GET",
                "host": "example.com",
                "path": "/login",
            }
        if str(flow_id) == "202":
            return {
                "id": 202,
                "type": "response",
                "url": "https://example.com/login",
                "request_raw": "GET /login HTTP/1.1\nHost: example.com\n",
                "response_raw": "HTTP/1.1 200\nContent-Type: text/plain\n\nOK",
                "method": "GET",
                "host": "example.com",
                "path": "/login",
            }
        return None

    def forward_pending_intercept_by_id(self, flow_id, flow_type, edited_text=""):
        self.forwarded.append((int(flow_id), flow_type, edited_text))
        return True

    def drop_pending_intercept_by_id(self, flow_id, flow_type):
        self.dropped.append((int(flow_id), flow_type))
        return True

    def _refresh_whitelist(self):
        self.refreshed_whitelist = True


class DummyMainWindow:
    def __init__(self):
        self.proxy_engine = DummyProxyEngine()
        self.proxy_tab = DummyProxyTab()
        self.browser_window = DummyBrowserWindow()
        self.repeater_tab = DummyLoadTab()
        self.intruder_tab = DummyLoadTab()
        self.decoder_tab = DummyLoadTab()
        self.scanner_tab = DummyLoadTab()
        self.tabs = DummyTabs()
        self.browser_opened = False

    def _open_browser_window(self):
        self.browser_opened = True


def test_ai_tool_executor_saves_tool_result(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        messages = []
        session_id = db.create_ai_session("test")
        executor = AIToolExecutor(
            db,
            lambda role, content: messages.append((role, content)),
            lambda: DummyWindow(),
        )

        tool_calls = [
            {
                "id": "tool-1",
                "function": {
                    "name": "perform_crypto_operation",
                    "arguments": json.dumps(
                        {
                            "operation": "encode",
                            "format": "base64",
                            "text": "cloudixsai_proxy",
                        }
                    ),
                },
            }
        ]

        executor.execute_tool_calls(session_id, tool_calls)

        saved_messages = db.get_ai_messages(session_id)
        tool_messages = [m for m in saved_messages if m["role"] == "tool"]
        assert len(tool_messages) == 1

        payload = json.loads(tool_messages[0]["content"])
        assert payload["tool_call_id"] == "tool-1"
        assert payload["content"] == "Y2xvdWRpeHNhaV9wcm94eQ=="
        assert messages and messages[0][0] == "system"
    finally:
        db.close()


def test_ai_tool_executor_returns_latest_proxy_history_first(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        db.add_proxy_entry("GET", "https", "one.example", 443, "/first")
        db.add_proxy_entry("POST", "https", "two.example", 443, "/second")
        db.add_proxy_entry("PUT", "https", "three.example", 443, "/third")

        executor = AIToolExecutor(db, lambda role, content: None, lambda: DummyWindow())
        payload = executor._handle_get_proxy_history({"limit": 2})
        history = json.loads(payload)

        assert [item["host"] for item in history] == ["three.example", "two.example"]
    finally:
        db.close()


def test_ai_tool_executor_controls_proxy_intercepts_and_status(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        main_window = DummyMainWindow()
        executor = AIToolExecutor(db, lambda role, content: None, lambda: main_window)

        status = json.loads(executor._handle_get_proxy_status({}))
        assert status["proxy_running"] is True
        assert status["pending_request_count"] == 1
        assert status["pending_response_count"] == 1

        pending = json.loads(
            executor._handle_list_pending_proxy_intercepts({"limit": 1})
        )
        assert pending[0]["id"] == 101

        details = json.loads(
            executor._handle_inspect_pending_proxy_intercept(
                {"flow_id": 101, "flow_type": "request"}
            )
        )
        assert details["url"] == "https://example.com/login"
        assert "GET /login HTTP/1.1" in details["request_raw"]

        result = executor._handle_forward_pending_proxy_intercept(
            {"flow_id": 101, "flow_type": "request", "edited_raw": "GET /x HTTP/1.1"}
        )
        assert "Forwarded" in result
        assert main_window.proxy_tab.forwarded == [(101, "request", "GET /x HTTP/1.1")]

        result = executor._handle_drop_pending_proxy_intercept(
            {"flow_id": 202, "flow_type": "response"}
        )
        assert "Dropped" in result
        assert main_window.proxy_tab.dropped == [(202, "response")]
    finally:
        db.close()


def test_ai_tool_executor_opens_browser_and_sends_proxy_items_to_workspace(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        entry_id = db.add_proxy_entry(
            "GET",
            "https",
            "example.com",
            443,
            "/dashboard",
            request_headers="User-Agent: CloudixsAI-Proxy\n",
            response_headers="Content-Type: text/html\n",
            response_body="<html></html>",
            status_code=200,
        )
        main_window = DummyMainWindow()
        executor = AIToolExecutor(db, lambda role, content: None, lambda: main_window)

        result = executor._handle_open_proxy_item_in_browser(
            {"source": "history", "entry_id": entry_id}
        )
        assert "Opened https://example.com/dashboard" in result
        assert main_window.browser_opened is True
        assert main_window.browser_window.urls[-1] == "https://example.com/dashboard"

        result = executor._handle_send_proxy_item_to_workspace(
            {"destination": "repeater", "source": "history", "entry_id": entry_id}
        )
        assert "Repeater" in result
        assert (
            "GET https://example.com/dashboard HTTP/1.1"
            in main_window.repeater_tab.loaded
        )
        assert main_window.tabs.current_widget is main_window.repeater_tab

        result = executor._handle_add_proxy_whitelist_rule(
            {"rule_type": "Domain", "rule_value": "example.com"}
        )
        assert "Added proxy whitelist rule" in result
        rules = json.loads(executor._handle_list_proxy_whitelist({}))
        assert rules == [{"rule_type": "Domain", "rule_value": "example.com"}]
    finally:
        db.close()
