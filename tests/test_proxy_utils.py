from ui.proxy_utils import (
    build_absolute_url,
    build_intercept_request,
    build_intercept_response,
    build_raw_request,
    build_response_text,
)


def test_build_absolute_url_joins_scheme_host_and_path():
    data = {"scheme": "https", "host": "example.com", "path": "/login?q=1"}
    assert build_absolute_url(data) == "https://example.com/login?q=1"


def test_build_raw_request_supports_absolute_target():
    data = {
        "method": "POST",
        "scheme": "https",
        "host": "example.com",
        "path": "/api",
        "request_headers": "User-Agent: CloudixsAI-Proxy\n",
        "request_body": "x=1",
    }
    raw = build_raw_request(data, use_absolute_url=True)
    assert raw.startswith("POST https://example.com/api HTTP/1.1")
    assert "Host: example.com" in raw
    assert raw.endswith("\nx=1")


def test_build_intercept_helpers_format_expected_text():
    request_data = {
        "method": "GET",
        "path": "/test",
        "headers": "X-Test: 1",
        "body": "abc",
    }
    response_data = {
        "status_code": 200,
        "response_headers": "Content-Type: text/plain",
        "response_body": "ok",
    }

    assert (
        build_intercept_request(request_data) == "GET /test HTTP/1.1\nX-Test: 1\n\nabc"
    )
    assert (
        build_intercept_response(response_data)
        == "HTTP/1.1 200\nContent-Type: text/plain\n\nok"
    )


def test_build_response_text_truncates_large_body():
    data = {
        "status_code": 200,
        "response_headers": "Content-Type: text/plain",
        "response_body": "a" * 20,
    }
    text = build_response_text(data, truncate_at=10)
    assert "... [TRUNCATED] ..." in text
