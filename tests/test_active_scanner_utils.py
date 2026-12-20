from core.active_scanner_utils import (
    count_checks,
    find_injection_points,
    inject_payload,
    parse_raw_request,
)


def test_parse_raw_request_parses_form_and_cookies():
    raw = (
        "POST /submit?q=1 HTTP/1.1\n"
        "Host: example.com\n"
        "Content-Type: application/x-www-form-urlencoded\n"
        "Cookie: session=abc; theme=dark\n\n"
        "name=test&role=user"
    )
    parsed = parse_raw_request(raw)

    assert parsed["method"] == "POST"
    assert parsed["url"] == "http://example.com/submit?q=1"
    assert parsed["query_params"] == {"q": "1"}
    assert parsed["body_type"] == "form"
    assert parsed["body_params"]["name"] == "test"
    assert parsed["cookies"]["session"] == "abc"


def test_find_injection_points_collects_all_supported_locations():
    parsed = {
        "query_params": {"q": "1"},
        "body_type": "form",
        "body_params": {"name": "test"},
        "cookies": {"session": "abc"},
    }
    points = find_injection_points(parsed)
    assert ("q", "1", "query") in points
    assert ("name", "test", "body") in points
    assert ("session", "abc", "cookie") in points


def test_inject_payload_updates_query_location():
    parsed = {
        "method": "GET",
        "headers": {"Host": "example.com"},
        "url": "https://example.com/search?q=test",
        "body": "",
        "query_params": {"q": "test"},
        "body_params": {},
        "cookies": {},
    }
    method, url, headers, body = inject_payload(parsed, "q", "payload", "query")
    assert method == "GET"
    assert "q=payload" in url
    assert headers["Host"] == "example.com"
    assert body == ""


def test_count_checks_returns_expected_total():
    points = [("a", "1", "query"), ("b", "2", "body")]
    total = count_checks(
        points,
        {
            "sqli": True,
            "xss": True,
            "rce": False,
            "lfi": False,
            "ssti": False,
            "redirect": False,
            "crlf": False,
        },
    )
    assert total > len(points)
