"""Tests for core/session_engine.py and core/session_utils.py"""

import threading

from core.session_engine import SessionEngine
from core.session_utils import (
    extract_with_regex,
    inject_into_body_text,
    inject_into_raw_request,
    inject_into_request_args,
)


class TestSessionUtilsExtract:
    """Test regex extraction from response bodies and headers."""

    def test_extract_from_body(self):
        body = '<input type="hidden" name="csrf_token" value="abc123token">'
        result = extract_with_regex(r'name="csrf_token"\s+value="([^"]+)"', body, "")
        assert result == "abc123token"

    def test_extract_from_headers(self):
        headers = "X-CSRF-Token: def456token\nContent-Type: text/html"
        result = extract_with_regex(r"X-CSRF-Token:\s*(\S+)", "", headers)
        assert result == "def456token"

    def test_extract_no_match(self):
        result = extract_with_regex(
            r'nonexistent="([^"]+)"', "<html>nothing</html>", ""
        )
        assert result is None

    def test_extract_first_match(self):
        body = 'value="first" value="second"'
        result = extract_with_regex(r'value="([^"]+)"', body, "")
        assert result == "first"

    def test_extract_complex_pattern(self):
        body = '{"session_id": "sess_xyz789", "user": "admin"}'
        result = extract_with_regex(r'"session_id":\s*"([^"]+)"', body, "")
        assert result == "sess_xyz789"

    def test_extract_from_header_with_colon_value(self):
        headers = "Set-Cookie: JSESSIONID=cookie123; Path=/"
        result = extract_with_regex(r"JSESSIONID=([^;]+)", "", headers)
        assert result == "cookie123"


class TestSessionUtilsInject:
    """Test token injection into various request formats."""

    def test_inject_into_body_form_data(self):
        body = "csrf_token=old_value&param=1"
        result = inject_into_body_text(body, "csrf_token", "abc123")
        assert "csrf_token=abc123" in result

    def test_inject_into_body_json(self):
        body = '{"token": ""}'
        result = inject_into_body_text(body, "token", "abc123")
        assert '"abc123"' in result

    def test_inject_into_raw_request_header(self):
        raw = "GET /api HTTP/1.1\nHost: example.com\n\n"
        result = inject_into_raw_request(
            raw, "Header", "Authorization", "Bearer token123"
        )
        assert "Authorization: Bearer token123" in result

    def test_inject_into_raw_request_query(self):
        raw = "GET /api?token=old HTTP/1.1\nHost: example.com\n\n"
        result = inject_into_raw_request(raw, "Query", "token", "abc123")
        assert "?token=abc123" in result

    def test_inject_into_request_args_header(self):
        headers = {"Host": "example.com"}
        url, new_headers, body = inject_into_request_args(
            "http://example.com/api",
            headers,
            None,
            "Header",
            "Authorization",
            "Bearer xyz",
        )
        assert new_headers["Authorization"] == "Bearer xyz"

    def test_inject_into_request_args_query(self):
        url, headers, body = inject_into_request_args(
            "http://example.com/api", {}, None, "Query", "token", "abc123"
        )
        assert "token=abc123" in url

    def test_inject_into_request_args_body_json(self):
        url, headers, body = inject_into_request_args(
            "http://example.com/api", {}, '{"token": ""}', "Body", "token", "abc123"
        )
        assert '"abc123"' in body


class TestSessionEngine:
    """Test SessionEngine rule management and processing."""

    def setup_method(self):
        # Reset singleton between tests
        SessionEngine._instance = None
        SessionEngine._lock = threading.Lock()
        self.engine = SessionEngine()

    def test_add_rule(self):
        rule = self.engine.add_rule(
            name="CSRF Token",
            enabled=True,
            extract_regex=r'csrf_token" value="([^"]+)"',
            inject_target="Body",
            target_name="csrf_token",
        )
        assert rule.name == "CSRF Token"
        assert rule.enabled is True
        assert len(self.engine.rules) == 1

    def test_update_rule(self):
        rule = self.engine.add_rule(
            name="Old Name",
            enabled=True,
            extract_regex=r"test",
            inject_target="Header",
            target_name="X-Test",
        )
        assert self.engine.update_rule(
            rule.id, "New Name", False, r"new", "Body", "new_param"
        )
        updated = self.engine.rules[0]
        assert updated.name == "New Name"
        assert updated.enabled is False

    def test_remove_rule(self):
        rule = self.engine.add_rule(
            name="Temp",
            enabled=True,
            extract_regex=r"t",
            inject_target="Header",
            target_name="T",
        )
        self.engine.remove_rule(rule.id)
        assert len(self.engine.rules) == 0

    def test_get_rules(self):
        self.engine.add_rule("R1", True, r"a", "Header", "H1")
        self.engine.add_rule("R2", True, r"b", "Body", "B1")
        assert len(self.engine.get_rules()) == 2

    def test_process_response_extraction(self):
        self.engine.add_rule(
            name="Token",
            enabled=True,
            extract_regex=r'window\.TOKEN\s*=\s*"([^"]+)"',
            inject_target="Header",
            target_name="X-Token",
        )
        body = '<script>window.TOKEN = "secret_value_123";</script>'
        self.engine.process_response(body)
        assert self.engine.rules[0].current_value == "secret_value_123"

    def test_process_response_disabled_rule(self):
        self.engine.add_rule(
            name="Disabled",
            enabled=False,
            extract_regex=r"token",
            inject_target="Header",
            target_name="X-Tok",
        )
        self.engine.process_response("token=abc123")
        assert self.engine.rules[0].current_value is None

    def test_process_request_injection(self):
        self.engine.add_rule(
            name="Auth",
            enabled=True,
            extract_regex=r"token=(\w+)",
            inject_target="Header",
            target_name="Authorization",
        )
        # Simulate extracting a value
        self.engine.rules[0].current_value = "Bearer extracted_token"
        raw = "POST /api HTTP/1.1\nHost: example.com\n\n"
        result = self.engine.process_request(raw)
        assert "Authorization: Bearer extracted_token" in result

    def test_singleton_pattern(self):
        engine1 = SessionEngine.get_instance()
        engine2 = SessionEngine.get_instance()
        assert engine1 is engine2
