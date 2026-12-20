from ui.browser_utils import format_cookies_text, normalize_browser_url, truncate_title


def test_normalize_browser_url_adds_https_when_missing():
    assert normalize_browser_url("example.com") == "https://example.com"
    assert normalize_browser_url("https://example.com") == "https://example.com"


def test_truncate_title_limits_length():
    assert truncate_title("short") == "short"
    assert truncate_title("a" * 30, max_length=10) == "aaaaaaaaaa..."


def test_format_cookies_text_formats_flags_and_empty_state():
    assert "No cookies captured yet." in format_cookies_text([])

    cookies = [
        {
            "name": "session",
            "value": "abc123",
            "domain": "example.com",
            "path": "/",
            "secure": True,
            "httponly": True,
        }
    ]
    text = format_cookies_text(cookies)
    assert "session" in text
    assert "example.com" in text
    assert "Secure" in text
    assert "HttpOnly" in text
