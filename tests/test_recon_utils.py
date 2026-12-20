from core.recon_utils import detect_tech_stack, extract_api_paths, format_dns_records


def test_format_dns_records_orders_and_formats_sections():
    text = format_dns_records(
        {
            "A": ["1.1.1.1"],
            "MX": ["mail.example.com"],
        }
    )
    assert "[A]" in text
    assert "1.1.1.1" in text
    assert "[MX]" in text
    assert "mail.example.com" in text


def test_extract_api_paths_filters_wayback_rows():
    rows = [
        ["original"],
        ["https://example.com/api/v1/users"],
        ["https://example.com/static/app.js"],
        ["https://example.com/config.json"],
    ]
    paths = extract_api_paths(rows)
    assert paths == [
        "https://example.com/api/v1/users",
        "https://example.com/config.json",
    ]


def test_detect_tech_stack_reads_headers_cookies_and_html():
    headers = {
        "Server": "nginx",
        "X-Powered-By": "PHP/8.2",
    }
    cookies = {"PHPSESSID": "abc"}
    html = '<html lang="en"><meta name="generator" content="WordPress">'

    stack = detect_tech_stack(headers, cookies, html)
    assert "Web Server: nginx" in stack
    assert "Framework / Language: PHP/8.2" in stack
    assert "Language: PHP" in stack
    assert "Site Language: en" in stack
    assert "CMS/Generator: WordPress" in stack
