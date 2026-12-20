from ui.target_utils import (
    build_entry_summary_html,
    build_host_summary_html,
    build_item_url,
    build_recon_section_html,
    build_request_html,
    build_response_html,
    child_matches_filter,
    escape_html_with_breaks,
)


def test_build_item_url_and_filter_match():
    assert (
        build_item_url("example.com", "/login", "https") == "https://example.com/login"
    )
    assert child_matches_filter("example.com", "/login", "200", "login") is True
    assert child_matches_filter("example.com", "/login", "200", "500") is False


def test_escape_and_recon_section_html():
    escaped = escape_html_with_breaks("<tag>\nline")
    assert escaped == "&lt;tag&gt;<br>line"
    html = build_recon_section_html("IP", "127.0.0.1")
    assert "127.0.0.1" in html
    assert "IP" in html


def test_summary_request_and_response_html():
    data = {
        "scheme": "https",
        "host": "example.com",
        "path": "/api",
        "method": "POST",
        "status_code": 201,
        "mime_type": "application/json",
        "content_length": 12,
        "request_headers": "User-Agent: CloudixsAI-Proxy",
        "request_body": "x=1",
        "response_headers": "Content-Type: application/json",
        "response_body": '{"ok":true}',
    }
    assert "example.com" in build_entry_summary_html(data)
    assert "POST" in build_request_html(data)
    assert "201" in build_response_html(data)


def test_build_host_summary_lists_paths():
    html = build_host_summary_html("example.com", ["/a", "/b"])
    assert "example.com" in html
    assert "/a" in html and "/b" in html
