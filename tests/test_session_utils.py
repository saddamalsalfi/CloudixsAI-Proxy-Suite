from core.session_utils import (
    extract_with_regex,
    inject_into_body_text,
    inject_into_raw_request,
    inject_into_request_args,
)


def test_extract_with_regex_reads_body_then_headers():
    assert (
        extract_with_regex(
            r'name="csrf" value="(.*?)"', '<input name="csrf" value="abc">'
        )
        == "abc"
    )
    assert extract_with_regex(r"X-CSRF:\s*(\w+)", "", "X-CSRF: token123") == "token123"


def test_inject_into_body_text_updates_form_and_json():
    assert inject_into_body_text("csrf=old&x=1", "csrf", "new") == "csrf=new&x=1"
    assert (
        inject_into_body_text('{"csrf":"old","x":1}', "csrf", "new")
        == '{"csrf":"new","x":1}'
    )


def test_inject_into_raw_request_updates_header_and_query():
    raw = "GET /path?csrf=old HTTP/1.1\nHost: example.com\nX-Test: a\n\n"
    updated_query = inject_into_raw_request(raw, "Query", "csrf", "new")
    updated_header = inject_into_raw_request(raw, "Header", "X-Test", "b")
    assert "/path?csrf=new" in updated_query
    assert "X-Test: b" in updated_header


def test_inject_into_request_args_updates_url_headers_and_body():
    url, headers, body = inject_into_request_args(
        "https://example.com?a=1", {}, "csrf=old", "Query", "csrf", "new"
    )
    assert "csrf=new" in url

    url, headers, body = inject_into_request_args(
        "https://example.com", {}, "csrf=old", "Header", "Authorization", "Bearer x"
    )
    assert headers["Authorization"] == "Bearer x"

    url, headers, body = inject_into_request_args(
        "https://example.com", {}, "csrf=old", "Body", "csrf", "new"
    )
    assert body == "csrf=new"
