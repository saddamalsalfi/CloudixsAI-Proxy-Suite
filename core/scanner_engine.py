"""
SwiftProxy Security Suite - Scanner Engine
Passive and Active vulnerability scanner.
"""

import re
from PyQt6.QtCore import QObject, pyqtSignal, QThread


# ───────────────── Vulnerability Signatures ─────────────────

PASSIVE_CHECKS = [
    {
        "name": "Missing X-Frame-Options Header",
        "type": "header_missing",
        "header": "x-frame-options",
        "severity": "Medium",
        "description": "The X-Frame-Options header is not set, making the application potentially vulnerable to clickjacking attacks.",
        "remediation": "Add X-Frame-Options: DENY or SAMEORIGIN header."
    },
    {
        "name": "Missing Content-Security-Policy Header",
        "type": "header_missing",
        "header": "content-security-policy",
        "severity": "Medium",
        "description": "No Content-Security-Policy header found. CSP helps prevent XSS and data injection attacks.",
        "remediation": "Implement a Content-Security-Policy header with appropriate directives."
    },
    {
        "name": "Missing X-Content-Type-Options Header",
        "type": "header_missing",
        "header": "x-content-type-options",
        "severity": "Low",
        "description": "X-Content-Type-Options header is missing, allowing MIME-type sniffing.",
        "remediation": "Add X-Content-Type-Options: nosniff header."
    },
    {
        "name": "Missing Strict-Transport-Security Header",
        "type": "header_missing",
        "header": "strict-transport-security",
        "severity": "Medium",
        "description": "HSTS header is not set. The site may be vulnerable to SSL stripping attacks.",
        "remediation": "Add Strict-Transport-Security header with appropriate max-age."
    },
    {
        "name": "Server Version Disclosure",
        "type": "header_present",
        "header": "server",
        "severity": "Info",
        "description": "The server header discloses version information that could help attackers.",
        "remediation": "Remove or obfuscate the Server header."
    },
    {
        "name": "X-Powered-By Disclosure",
        "type": "header_present",
        "header": "x-powered-by",
        "severity": "Info",
        "description": "The X-Powered-By header reveals technology stack information.",
        "remediation": "Remove the X-Powered-By header."
    },
    {
        "name": "Cookie Without HttpOnly Flag",
        "type": "cookie_flag_missing",
        "flag": "httponly",
        "severity": "Medium",
        "description": "A cookie is set without the HttpOnly flag, making it accessible to JavaScript.",
        "remediation": "Set the HttpOnly flag on sensitive cookies."
    },
    {
        "name": "Cookie Without Secure Flag",
        "type": "cookie_flag_missing",
        "flag": "secure",
        "severity": "Medium",
        "description": "A cookie is set without the Secure flag, allowing transmission over HTTP.",
        "remediation": "Set the Secure flag on all cookies."
    },
]

BODY_PATTERNS = [
    {
        "name": "Potential SQL Error Disclosure",
        "pattern": r"(SQL syntax|mysql_fetch|ORA-\d{5}|Microsoft OLE DB|ODBC SQL Server|PostgreSQL.*ERROR|sqlite3\.OperationalError)",
        "severity": "High",
        "description": "SQL error messages detected in response, indicating potential SQL injection.",
        "remediation": "Implement proper error handling. Never expose database errors to users."
    },
    {
        "name": "Email Address Disclosure",
        "pattern": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "severity": "Info",
        "description": "Email addresses found in response body.",
        "remediation": "Review if email disclosure is intentional."
    },
    {
        "name": "Potential Path Disclosure",
        "pattern": r"(/var/www/|C:\\\\[Uu]sers|/home/[a-z]+/|/usr/local/)",
        "severity": "Low",
        "description": "Internal file paths disclosed in the response.",
        "remediation": "Remove internal path references from responses."
    },
    {
        "name": "Potential API Key/Token",
        "pattern": r"(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"][a-zA-Z0-9]{16,}['\"]",
        "severity": "High",
        "description": "Possible API key or token detected in response.",
        "remediation": "Remove hardcoded secrets from responses."
    },
]


class ScannerSignals(QObject):
    finding = pyqtSignal(dict)
    progress = pyqtSignal(str)
    finished = pyqtSignal()


class PassiveScanner:
    """Scans proxy traffic passively for security issues."""

    def __init__(self):
        self.signals = ScannerSignals()
        self.findings = []

    def scan_response(self, entry_data):
        """Scan a proxy history entry for passive vulnerabilities."""
        res_headers = entry_data.get("response_headers", "")
        res_body = entry_data.get("response_body", "")
        url = f"{entry_data.get('scheme', 'http')}://{entry_data.get('host', '')}{entry_data.get('path', '/')}"

        raw_req = f"{entry_data.get('method', 'GET')} {entry_data.get('path', '/')} HTTP/1.1\n"
        raw_req += f"Host: {entry_data.get('host', '')}\n"
        raw_req += entry_data.get("request_headers", "")
        if entry_data.get("request_body"):
            raw_req += f"\n{entry_data['request_body']}"

        headers_lower = {}
        for line in res_headers.split('\n'):
            if ':' in line:
                k, v = line.split(':', 1)
                headers_lower[k.strip().lower()] = v.strip()

        # Check header-based rules
        for check in PASSIVE_CHECKS:
            if check["type"] == "header_missing":
                if check["header"] not in headers_lower:
                    finding = {
                        "url": url, "name": check["name"],
                        "severity": check["severity"],
                        "confidence": "Certain",
                        "description": check["description"],
                        "evidence": f"Header '{check['header']}' is missing",
                        "remediation": check["remediation"],
                        "raw_request": raw_req
                    }
                    self.findings.append(finding)
                    self.signals.finding.emit(finding)

            elif check["type"] == "header_present":
                if check["header"] in headers_lower:
                    finding = {
                        "url": url, "name": check["name"],
                        "severity": check["severity"],
                        "confidence": "Certain",
                        "description": check["description"],
                        "evidence": f"{check['header']}: {headers_lower[check['header']]}",
                        "remediation": check["remediation"],
                        "raw_request": raw_req
                    }
                    self.findings.append(finding)
                    self.signals.finding.emit(finding)

            elif check["type"] == "cookie_flag_missing":
                set_cookie = headers_lower.get("set-cookie", "")
                if set_cookie and check["flag"] not in set_cookie.lower():
                    finding = {
                        "url": url, "name": check["name"],
                        "severity": check["severity"],
                        "confidence": "Certain",
                        "description": check["description"],
                        "evidence": f"Set-Cookie: {set_cookie}",
                        "remediation": check["remediation"],
                        "raw_request": raw_req
                    }
                    self.findings.append(finding)
                    self.signals.finding.emit(finding)

        # Check body patterns
        for pattern_check in BODY_PATTERNS:
            matches = re.findall(pattern_check["pattern"], res_body, re.IGNORECASE)
            if matches:
                finding = {
                    "url": url, "name": pattern_check["name"],
                    "severity": pattern_check["severity"],
                    "confidence": "Tentative",
                    "description": pattern_check["description"],
                    "evidence": str(matches[:3]),
                    "remediation": pattern_check["remediation"],
                    "raw_request": raw_req
                }
                self.findings.append(finding)
                self.signals.finding.emit(finding)
