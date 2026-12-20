"""Tests for core/repeater_engine.py"""

import pytest

from core.repeater_engine import RepeaterEngine


class TestRepeaterEngineParseRawRequest:
    """Test raw HTTP request parsing."""

    def setup_method(self):
        self.engine = RepeaterEngine()

    def test_parse_simple_get(self):
        raw = "GET /index.html HTTP/1.1\nHost: example.com\n"
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["method"] == "GET"
        assert parsed["url"].startswith("http")
        assert "example.com" in parsed["url"]
        assert "/index.html" in parsed["url"]
        assert parsed["headers"]["Host"] == "example.com"
        assert parsed["body"] == ""

    def test_parse_post_with_body(self):
        raw = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n"
            "Content-Type: application/json\n"
            "\n"
            '{"username": "admin", "password": "secret"}'
        )
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["method"] == "POST"
        assert parsed["headers"]["Content-Type"] == "application/json"
        assert "admin" in parsed["body"]

    def test_parse_multiple_headers(self):
        raw = (
            "GET /api/data HTTP/1.1\n"
            "Host: example.com\n"
            "Authorization: Bearer token123\n"
            "Accept: application/json\n"
            "User-Agent: TestAgent/1.0\n"
        )
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["headers"]["Authorization"] == "Bearer token123"
        assert parsed["headers"]["Accept"] == "application/json"
        assert parsed["headers"]["User-Agent"] == "TestAgent/1.0"

    def test_parse_https_port(self):
        raw = "GET /secure HTTP/1.1\nHost: example.com:443\n"
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["url"].startswith("https://")

    def test_parse_http_port(self):
        raw = "GET /page HTTP/1.1\nHost: example.com:80\n"
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["url"].startswith("http://")

    def test_parse_full_url(self):
        raw = "GET https://example.com/path HTTP/1.1\nHost: example.com\n"
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["url"] == "https://example.com/path"

    def test_parse_empty_request(self):
        with pytest.raises(ValueError, match="Invalid request line"):
            self.engine.parse_raw_request("")

    def test_parse_invalid_request_line(self):
        with pytest.raises(ValueError):
            self.engine.parse_raw_request("INVALID")

    def test_parse_query_params(self):
        raw = "GET /search?q=test&page=1 HTTP/1.1\nHost: example.com\n"
        parsed = self.engine.parse_raw_request(raw)
        assert "q=test" in parsed["url"]
        assert "page=1" in parsed["url"]

    def test_parse_cookie_header(self):
        raw = "GET /dashboard HTTP/1.1\nHost: example.com\nCookie: session=abc123\n"
        parsed = self.engine.parse_raw_request(raw)
        assert parsed["headers"]["Cookie"] == "session=abc123"


class TestRepeaterEngineSendRequest:
    """Test request sending (offline validation only)."""

    def setup_method(self):
        self.engine = RepeaterEngine()

    def test_send_request_connection_error(self):
        """Sending to non-existent host should return failure dict."""
        raw = "GET / HTTP/1.1\nHost: 192.0.2.1:9999\n"
        result = self.engine.send_request(raw)
        assert "success" in result
        assert "elapsed_ms" in result
        # Should fail since host doesn't exist
        assert result["success"] is False or result["status_code"] is not None

    def test_send_request_has_elapsed(self):
        raw = "GET / HTTP/1.1\nHost: 192.0.2.1:9999\n"
        result = self.engine.send_request(raw)
        assert result["elapsed_ms"] >= 0
