"""Payload and signature definitions for the active scanner."""

import re

SQLI_ERROR_PAYLOADS = [
    "'",
    '"',
    "')",
    '")',
    "' OR '1'='1",
    '" OR "1"="1',
    "1' ORDER BY 1--",
    "' OR 1=1#",
    "admin'--",
]

SQLI_ERROR_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [
        r"SQL syntax.*MySQL",
        r"Warning.*mysql_",
        r"MySQLSyntaxErrorException",
        r"check the manual that corresponds to your MySQL",
        r"Unknown column",
        r"PostgreSQL.*ERROR",
        r"Warning.*\Wpg_",
        r"PG::SyntaxError:",
        r"Driver.*SQL[\-\_\ ]*Server",
        r"OLE DB.*SQL Server",
        r"Unclosed quotation mark",
        r"\bORA-\d{5}",
        r"Oracle error",
        r"Warning.*\boci_",
        r"SQLite\.Exception",
        r"sqlite3\.OperationalError",
        r"\[SQLITE_ERROR\]",
        r"SQLException",
        r"Syntax error.*in query",
        r"You have an error in your SQL syntax",
    ]
]

SQLI_BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
    (" AND 1=1--", " AND 1=2--"),
    ("' AND 1=1--", "' AND 1=2--"),
    ("' OR 1=1--", "' OR 1=2--"),
    ("' OR '1'='1", "' OR '1'='2"),
]

SQLI_TIME_PAYLOADS = [
    "' AND SLEEP({delay})--",
    "' OR SLEEP({delay})--",
    "'; WAITFOR DELAY '0:0:{delay}'--",
    "' AND pg_sleep({delay})--",
]

XSS_PAYLOADS = [
    '<script>alert("XSS")</script>',
    '"><script>alert("XSS")</script>',
    "'><script>alert('XSS')</script>",
    '<img src=x onerror=alert("XSS")>',
    '"><img src=x onerror=alert("XSS")>',
    '<svg onload=alert("XSS")>',
    "' onfocus=alert('XSS') autofocus='",
]

XSS_DETECT = [
    re.compile(r'<script>alert\(["\']XSS["\']\)</script>', re.IGNORECASE),
    re.compile(r"<img\s+src=x\s+onerror=alert\(", re.IGNORECASE),
    re.compile(r"<svg\s+onload=alert\(", re.IGNORECASE),
    re.compile(r"onfocus=['\"]?alert\(", re.IGNORECASE),
]

RCE_CANARY = "cloudixsai_proxy_rce_7x7"
RCE_ECHO_PAYLOADS = [
    f"; echo {RCE_CANARY}",
    f"| echo {RCE_CANARY}",
    f"` echo {RCE_CANARY} `",
    f"$( echo {RCE_CANARY} )",
    f"& echo {RCE_CANARY}",
    f"&& echo {RCE_CANARY}",
]

RCE_TIME_PAYLOADS = [
    "; sleep {delay}",
    "| sleep {delay}",
    "`sleep {delay}`",
    "$(sleep {delay})",
]

LFI_PAYLOADS = [
    ("../../../../etc/passwd", re.compile(r"root:.*:0:0:", re.IGNORECASE)),
    ("....//....//....//etc/passwd", re.compile(r"root:.*:0:0:", re.IGNORECASE)),
    ("..\\..\\..\\..\\windows\\win.ini", re.compile(r"\[fonts\]", re.IGNORECASE)),
    ("/etc/passwd", re.compile(r"root:.*:0:0:", re.IGNORECASE)),
]

SSTI_PAYLOADS = [
    ("{{7*7}}", "49", "Jinja2/Twig"),
    ("${7*7}", "49", "Freemarker"),
    ("#{7*7}", "49", "Ruby ERB"),
    ("<%= 7*7 %>", "49", "EJS/ERB"),
    ("{{7*'7'}}", "7777777", "Jinja2"),
]

REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
]

CRLF_PAYLOADS = [
    ("%0d%0aX-Injected:CloudixsAI-Proxy", "X-Injected:CloudixsAI-Proxy"),
    ("%0aX-Injected:CloudixsAI-Proxy", "X-Injected:CloudixsAI-Proxy"),
]
