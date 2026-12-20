"""Helper functions for reconnaissance workflows."""

import re

DNS_RECORD_TYPES = ["A", "AAAA", "NS", "MX", "TXT"]
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080, 8443]
HEADER_FINGERPRINTS = {
    "Server": "Web Server",
    "X-Powered-By": "Framework / Language",
    "X-AspNet-Version": "ASP.NET Version",
    "X-Generator": "CMS / Generator",
    "Via": "Proxy / CDN",
}


def format_dns_records(record_map):
    sections = []
    for record_type in DNS_RECORD_TYPES:
        records = record_map.get(record_type, [])
        if records:
            sections.append(f"[{record_type}]\n" + "\n".join(records))
    return "\n\n".join(sections)


def extract_api_paths(wayback_rows, limit=50):
    paths = []
    for row in wayback_rows[1:]:
        candidate = row[0]
        lowered = candidate.lower()
        if "api" in lowered or ".json" in lowered:
            paths.append(candidate)
    return paths[:limit]


def detect_tech_stack(headers, cookies, html):
    tech_stack = []

    for header, description in HEADER_FINGERPRINTS.items():
        if header in headers:
            tech_stack.append(f"{description}: {headers[header]}")

    if any("PHPSESSID" in cookie for cookie in cookies):
        tech_stack.append("Language: PHP")
    if any("JSESSIONID" in cookie for cookie in cookies):
        tech_stack.append("Language: Java/JSP")
    if any("ASP.NET_SessionId" in cookie for cookie in cookies):
        tech_stack.append("Language: ASP.NET")

    lang_match = re.search(r'<html[^>]*lang=["\']([^"\']+)["\']', html, re.IGNORECASE)
    if lang_match:
        tech_stack.append(f"Site Language: {lang_match.group(1)}")

    gen_match = re.search(
        r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']',
        html,
        re.IGNORECASE,
    )
    if gen_match:
        tech_stack.append(f"CMS/Generator: {gen_match.group(1)}")

    return tech_stack
