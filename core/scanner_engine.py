"""
CloudixsAI Proxy Suite - Advanced Scanner Engine
Passive vulnerability scanner with deep response analysis.
Detects: Missing security headers, info disclosures, misconfigurations, CORS, JWT, cookies, cache, tech stack
"""

import re
from PyQt6.QtCore import QObject, pyqtSignal


# ═══════════════════════════════════════════════════════════════
# EXTENDED PASSIVE CHECKS
# ═══════════════════════════════════════════════════════════════

SECURITY_HEADERS = [
    {
        "name": "Missing X-Frame-Options Header",
        "header": "x-frame-options",
        "severity": "Medium",
        "cwe": "CWE-1021",
        "description": "The X-Frame-Options header is not set, making the application vulnerable to clickjacking attacks. An attacker could load your site in an iframe to trick users.",
        "remediation": "Add 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' header. For modern browsers, consider 'Content-Security-Policy: frame-ancestors' instead.",
    },
    {
        "name": "Missing Content-Security-Policy Header",
        "header": "content-security-policy",
        "severity": "Medium",
        "cwe": "CWE-1021",
        "description": "No Content-Security-Policy header found. CSP helps prevent XSS, data injection, and other code injection attacks by controlling which resources can be loaded.",
        "remediation": "Implement a Content-Security-Policy header. Start with: 'default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'.",
    },
    {
        "name": "Missing X-Content-Type-Options Header",
        "header": "x-content-type-options",
        "severity": "Low",
        "cwe": "CWE-693",
        "description": "X-Content-Type-Options header is missing, allowing MIME-type sniffing. Older browsers may interpret files as different MIME types than declared.",
        "remediation": "Add 'X-Content-Type-Options: nosniff' header to prevent MIME sniffing.",
    },
    {
        "name": "Missing Strict-Transport-Security Header",
        "header": "strict-transport-security",
        "severity": "Medium",
        "cwe": "CWE-523",
        "description": "HSTS header is not set. The site may be vulnerable to SSL stripping attacks and downgrade attacks.",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header.",
    },
    {
        "name": "Missing Referrer-Policy Header",
        "header": "referrer-policy",
        "severity": "Low",
        "cwe": "CWE-200",
        "description": "Referrer-Policy header is missing. The browser may leak the full URL (including sensitive parameters) in the Referer header to external sites.",
        "remediation": "Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'Referrer-Policy: no-referrer' for sensitive applications.",
    },
    {
        "name": "Missing Permissions-Policy Header",
        "header": "permissions-policy",
        "severity": "Info",
        "cwe": "CWE-693",
        "description": "Permissions-Policy (formerly Feature-Policy) header is missing. Browser features like camera, microphone, and geolocation are not restricted.",
        "remediation": "Add a Permissions-Policy header to restrict access to sensitive browser features.",
    },
    {
        "name": "Missing Cache-Control Header for Sensitive Content",
        "header": "cache-control",
        "severity": "Medium",
        "cwe": "CWE-525",
        "description": "Cache-Control header is missing or set to allow caching. Sensitive data might be stored in browser cache.",
        "remediation": "Add 'Cache-Control: no-store, no-cache, must-revalidate' for sensitive pages.",
    },
    {
        "name": "Missing X-Permitted-Cross-Domain-Policies Header",
        "header": "x-permitted-cross-domain-policies",
        "severity": "Low",
        "cwe": "CWE-200",
        "description": "X-Permitted-Cross-Domain-Policies header is missing. Flash/PDF documents may be allowed to make cross-domain requests.",
        "remediation": "Add 'X-Permitted-Cross-Domain-Policies: none' header.",
    },
]

HEADER_PRESENT_CHECKS = [
    {
        "name": "Server Version Disclosure",
        "header": "server",
        "severity": "Info",
        "cwe": "CWE-200",
        "description": "The server header discloses version information that could help attackers identify known vulnerabilities.",
        "remediation": "Remove or obfuscate the Server header. Use a generic value like 'Server: webserver' or remove it entirely.",
    },
    {
        "name": "X-Powered-By Disclosure",
        "header": "x-powered-by",
        "severity": "Info",
        "cwe": "CWE-200",
        "description": "The X-Powered-By header reveals technology stack information (PHP, ASP.NET, etc.).",
        "remediation": "Remove the X-Powered-By header in your web server configuration.",
    },
    {
        "name": "Via Header Present",
        "header": "via",
        "severity": "Low",
        "cwe": "CWE-200",
        "description": "The Via header reveals proxy server information.",
        "remediation": "Configure the proxy to not add the Via header or use a generic value.",
    },
    {
        "name": "X-AspNet-Version Disclosure",
        "header": "x-aspnet-version",
        "severity": "Info",
        "cwe": "CWE-200",
        "description": "ASP.NET version is disclosed, allowing attackers to target version-specific vulnerabilities.",
        "remediation": 'Remove X-AspNet-Version header in web.config: <httpRuntime enableVersionHeader="false" />',
    },
    {
        "name": "X-AspNetMvc-Version Disclosure",
        "header": "x-aspnetmvc-version",
        "severity": "Info",
        "cwe": "CWE-200",
        "description": "ASP.NET MVC version is disclosed.",
        "remediation": "Remove the X-AspNetMvc-Version header.",
    },
]

COOKIE_CHECKS = [
    {
        "name": "Cookie Without HttpOnly Flag",
        "flag": "httponly",
        "severity": "Medium",
        "cwe": "CWE-1004",
        "description": "Cookie is set without HttpOnly flag, making it accessible to JavaScript. This allows XSS attacks to steal session cookies.",
        "remediation": "Set the HttpOnly flag on all cookies containing session tokens or sensitive data.",
    },
    {
        "name": "Cookie Without Secure Flag",
        "flag": "secure",
        "severity": "Medium",
        "cwe": "CWE-614",
        "description": "Cookie is set without Secure flag, allowing transmission over unencrypted HTTP connections.",
        "remediation": "Set the Secure flag on all cookies to ensure they are only sent over HTTPS.",
    },
    {
        "name": "Cookie Without SameSite Flag",
        "flag": "samesite",
        "severity": "Medium",
        "cwe": "CWE-1275",
        "description": "Cookie is set without SameSite attribute, making it vulnerable to CSRF attacks.",
        "remediation": "Set 'SameSite=Lax' or 'SameSite=Strict' on all cookies.",
    },
    {
        "name": "Cookie Without Max-Age or Expires",
        "flag": "persistent_session",
        "severity": "Low",
        "cwe": "CWE-613",
        "description": "Cookie has no expiration or very long expiry, creating a persistent session.",
        "remediation": "Set appropriate Max-Age and ensure session cookies expire with the browser session.",
    },
]

CONTENT_CHECKS = [
    {
        "name": "Potential SQL Error Disclosure",
        "pattern": r"(SQL syntax|mysql_fetch|ORA-\d{5}|Microsoft OLE DB|ODBC SQL Server|PostgreSQL.*ERROR|sqlite3\.OperationalError|You have an error in your SQL syntax|Warning.*mysql|Uncaught.*SQL|PDOException|SQLSTATE)",
        "severity": "High",
        "cwe": "CWE-209",
        "description": "SQL error messages detected in response, indicating potential SQL injection vulnerability or debug mode enabled.",
        "remediation": "Implement proper error handling. Never expose database errors to users. Disable display_errors in production.",
    },
    {
        "name": "Email Address Disclosure",
        "pattern": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "severity": "Info",
        "cwe": "CWE-200",
        "description": "Email addresses found in response body.",
        "remediation": "Review if email disclosure is intentional. Consider obfuscating emails to prevent harvesting.",
    },
    {
        "name": "Potential Path Disclosure",
        "pattern": r"(/var/www/|C:\\[Uu]sers|/home/[a-z]+/|/usr/local/|/opt/|/app/|C:\\inetpub|/var/www/html)",
        "severity": "Low",
        "cwe": "CWE-200",
        "description": "Internal file paths disclosed in the response.",
        "remediation": "Remove internal path references from responses. Set 'display_errors=Off' in PHP.",
    },
    {
        "name": "Potential API Key/Token",
        "pattern": r"(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|bearer\s+[a-zA-Z0-9_\-]{20,}|ghp_[a-zA-Z0-9]{36}|sk-[a-zA-Z0-9]{32,})",
        "severity": "High",
        "cwe": "CWE-798",
        "description": "Possible API key or token detected in response. Hardcoded credentials are a critical security risk.",
        "remediation": "Remove hardcoded secrets from responses. Use environment variables or a secrets manager.",
    },
    {
        "name": "Internal IP Address Disclosure",
        "pattern": r"(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})",
        "severity": "Low",
        "cwe": "CWE-200",
        "description": "Internal IP addresses found in response body.",
        "remediation": "Remove internal IP addresses from client-facing responses.",
    },
    {
        "name": "Debug Mode/Verbose Error Message",
        "pattern": r"(debug|trace|stack trace|stacktrace|print_r|var_dump|dump\(|call_user_func|eval\(|assert\(|ini_set|error_reporting)",
        "severity": "Medium",
        "cwe": "CWE-489",
        "description": "Debug functions or verbose error messages detected. The application may have debug mode enabled in production.",
        "remediation": "Disable debug mode in production. Remove debug code and error dumping functions.",
    },
    {
        "name": "PHPInfo Detected",
        "pattern": r"(phpinfo\(\)|PHP Version|phpinfo_output|Zend Engine)",
        "severity": "Critical",
        "cwe": "CWE-200",
        "description": "PHP info page detected. This exposes extensive server configuration information.",
        "remediation": "Remove phpinfo() files immediately. Never expose PHP info in production.",
    },
    {
        "name": "Sensitive File Paths in Source",
        "pattern": r"(wp-config\.php|\.env|config\.php|dbconfig|database\.yml|secrets\.json|credentials\.json|service-account\.json)",
        "severity": "High",
        "cwe": "CWE-540",
        "description": "Sensitive file paths referenced in response body.",
        "remediation": "Ensure sensitive configuration files are not accessible from the web root.",
    },
    {
        "name": "JWT Token Found",
        "pattern": r"(eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)",
        "severity": "Info",
        "cwe": "CWE-200",
        "description": "JWT token detected in response body.",
        "remediation": "Review if JWT tokens should be exposed in responses. Ensure tokens have proper expiry.",
    },
    {
        "name": "Internal Hostname/Server Name Disclosure",
        "pattern": r"(ServerName|SERVER_NAME|SERVER_ADDR|LOCAL_ADDR|COMPUTERNAME|HOSTNAME)",
        "severity": "Low",
        "cwe": "CWE-200",
        "description": "Internal hostname or server name disclosed in response.",
        "remediation": "Remove internal server naming information from responses.",
    },
    {
        "name": "Credit Card Number Pattern",
        "pattern": r"\b(?:\d[ -]*?){13,16}\b",
        "severity": "Critical",
        "cwe": "CWE-359",
        "description": "Possible credit card number pattern detected. Payment card data exposure can lead to PCI DSS violations.",
        "remediation": "Implement proper data masking for payment card information. Ensure PCI DSS compliance.",
    },
    {
        "name": "XML External Entity (XXE) Pattern",
        "pattern": r"(<!DOCTYPE.*\[|<!ENTITY|<!ELEMENT|<!ATTLIST)",
        "severity": "Medium",
        "cwe": "CWE-611",
        "description": "XML DOCTYPE declaration found in response, potentially vulnerable to XXE attacks.",
        "remediation": "Disable external entity processing in XML parsers.",
    },
    {
        "name": "Social Security Number Pattern",
        "pattern": r"\b\d{3}-\d{2}-\d{4}\b",
        "severity": "Critical",
        "cwe": "CWE-359",
        "description": "Possible Social Security Number pattern detected. PII exposure is a serious compliance violation.",
        "remediation": "Implement data masking for SSNs. Ensure compliance with data protection regulations.",
    },
    {
        "name": "AWS Access Key Pattern",
        "pattern": r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})",
        "severity": "Critical",
        "cwe": "CWE-798",
        "description": "AWS Access Key ID pattern detected in response. Exposed cloud credentials are extremely dangerous.",
        "remediation": "Revoke the exposed key immediately. Use IAM roles instead of hardcoded keys.",
    },
]

CORS_ORIGIN_CHECKS = [
    {
        "name": "Wildcard CORS Origin",
        "header": "access-control-allow-origin",
        "value": "*",
        "severity": "Medium",
        "cwe": "CWE-942",
        "description": "CORS allows any origin (*) to access resources. This can lead to data theft via cross-origin requests.",
        "remediation": "Restrict CORS to specific trusted origins instead of using wildcard.",
    },
    {
        "name": "CORS Allows Credentials with Wildcard",
        "headers": ["access-control-allow-origin", "access-control-allow-credentials"],
        "values": ["*", "true"],
        "severity": "High",
        "cwe": "CWE-942",
        "description": "CORS allows credentials from any origin. This enables cross-origin attacks to include cookies/auth tokens.",
        "remediation": "Never combine 'Access-Control-Allow-Origin: *' with 'Access-Control-Allow-Credentials: true'. Specify exact origins.",
    },
    {
        "name": "CORS Allows All Methods",
        "header": "access-control-allow-methods",
        "value": "GET, POST, PUT, DELETE, PATCH, OPTIONS",
        "severity": "Low",
        "cwe": "CWE-942",
        "description": "CORS allows all HTTP methods. Consider restricting to only necessary methods.",
        "remediation": "Restrict CORS methods to only those needed (typically GET and POST).",
    },
    {
        "name": "CORS Exposes All Headers",
        "header": "access-control-expose-headers",
        "severity": "Low",
        "cwe": "CWE-942",
        "description": "CORS exposes all headers to the client. This may leak sensitive header information.",
        "remediation": "Only expose headers that are needed by the client application.",
    },
]


# ═══════════════════════════════════════════════════════════════
# CWE Severity Mapping for Scoring
# ═══════════════════════════════════════════════════════════════

CWE_MAPPING = {
    "CWE-79": "Cross-Site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-200": "Information Exposure",
    "CWE-209": "Information Exposure Through Error Messages",
    "CWE-352": "Cross-Site Request Forgery",
    "CWE-359": "Exposure of Private Information",
    "CWE-489": "Active Debug Code",
    "CWE-523": "Unprotected Transport of Credentials",
    "CWE-525": "Information Exposure Through Browser Caching",
    "CWE-540": "Information Exposure Through Source Code",
    "CWE-601": "Open Redirect",
    "CWE-613": "Insufficient Session Expiration",
    "CWE-614": "Sensitive Cookie in HTTPS Session Without Secure Attribute",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-798": "Use of Hardcoded Credentials",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-942": "CORS Misconfiguration",
    "CWE-1004": "Sensitive Cookie Without HttpOnly",
    "CWE-1021": "Restriction of Rendered UI Layers",
    "CWE-1275": "SameSite Cookie Attribute",
}


class ScannerSignals(QObject):
    finding = pyqtSignal(dict)
    progress = pyqtSignal(str)
    finished = pyqtSignal()


class PassiveScanner:
    """Advanced passive scanner with deep response analysis."""

    def __init__(self):
        self.signals = ScannerSignals()
        self.findings = []
        self._all_checks = (
            SECURITY_HEADERS
            + HEADER_PRESENT_CHECKS
            + CONTENT_CHECKS
            + CORS_ORIGIN_CHECKS
        )

    @property
    def total_checks(self) -> int:
        return (
            len(SECURITY_HEADERS)
            + len(HEADER_PRESENT_CHECKS)
            + len(COOKIE_CHECKS)
            + len(CONTENT_CHECKS)
            + len(CORS_ORIGIN_CHECKS)
        )

    def scan_response(self, entry_data):
        """Deep scan a proxy history entry for passive vulnerabilities."""
        res_headers = entry_data.get("response_headers", "")
        res_body = entry_data.get("response_body", "")
        req_body = entry_data.get("request_body", "")
        req_headers = entry_data.get("request_headers", "")
        status_code = entry_data.get("status_code", 0)
        mime_type = entry_data.get("mime_type", "")

        scheme = entry_data.get("scheme", "http")
        host = entry_data.get("host", "")
        path = entry_data.get("path", "/")
        url = f"{scheme}://{host}{path}"

        raw_req = f"{entry_data.get('method', 'GET')} {url} HTTP/1.1\n"
        raw_req += f"Host: {host}\n"
        raw_req += req_headers
        if req_body:
            raw_req += f"\n{req_body}"

        # Parse response headers into lowercase dict
        headers_lower = {}
        for line in res_headers.split("\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers_lower[k.strip().lower()] = v.strip()

        # 1. Check missing security headers
        for check in SECURITY_HEADERS:
            if check["header"] not in headers_lower:
                finding = self._make_finding(
                    check["name"],
                    check["severity"],
                    "Certain",
                    url,
                    f"Missing header: '{check['header']}'",
                    check["description"],
                    check["remediation"],
                    raw_request=raw_req,
                    cwe=check.get("cwe", ""),
                )
                self._emit_finding(finding)

            else:
                # Check if header value is insecure
                value = headers_lower[check["header"]].lower()
                if check["header"] == "content-security-policy":
                    if "unsafe-inline" in value and "script-src" in value:
                        finding = self._make_finding(
                            "CSP Allows Unsafe Inline Scripts",
                            "Medium",
                            "Firm",
                            url,
                            f"CSP allows unsafe-inline: {headers_lower[check['header']][:80]}",
                            "CSP allows 'unsafe-inline' which reduces XSS protection.",
                            "Use nonces or hashes instead of 'unsafe-inline' in your CSP.",
                            raw_request=raw_req,
                            cwe="CWE-1021",
                        )
                        self._emit_finding(finding)

        # 2. Check present headers (disclosures)
        for check in HEADER_PRESENT_CHECKS:
            if check["header"] in headers_lower:
                finding = self._make_finding(
                    check["name"],
                    check["severity"],
                    "Certain",
                    url,
                    f"{check['header']}: {headers_lower[check['header']]}",
                    check["description"],
                    check["remediation"],
                    raw_request=raw_req,
                    cwe=check.get("cwe", ""),
                )
                self._emit_finding(finding)

        # 3. Check cookies
        set_cookie = headers_lower.get("set-cookie", "")
        if set_cookie:
            cookies = set_cookie.split("\n")
            for cookie_str in cookies:
                cookie_lower = cookie_str.lower()
                for check in COOKIE_CHECKS:
                    if check["flag"] == "httponly" and "httponly" not in cookie_lower:
                        finding = self._make_finding(
                            check["name"],
                            check["severity"],
                            "Certain",
                            url,
                            cookie_str,
                            check["description"],
                            check["remediation"],
                            raw_request=raw_req,
                            cwe=check.get("cwe", ""),
                        )
                        self._emit_finding(finding)
                    elif check["flag"] == "secure" and "secure" not in cookie_lower:
                        finding = self._make_finding(
                            check["name"],
                            check["severity"],
                            "Certain",
                            url,
                            cookie_str,
                            check["description"],
                            check["remediation"],
                            raw_request=raw_req,
                            cwe=check.get("cwe", ""),
                        )
                        self._emit_finding(finding)
                    elif check["flag"] == "samesite" and "samesite" not in cookie_lower:
                        finding = self._make_finding(
                            check["name"],
                            check["severity"],
                            "Firm",
                            url,
                            cookie_str,
                            check["description"],
                            check["remediation"],
                            raw_request=raw_req,
                            cwe=check.get("cwe", ""),
                        )
                        self._emit_finding(finding)
                    elif check["flag"] == "persistent_session":
                        has_expires = "expires" in cookie_lower
                        has_max_age = "max-age" in cookie_lower
                        if not has_expires and not has_max_age:
                            finding = self._make_finding(
                                "Session Cookie Without Expiration",
                                "Info",
                                "Firm",
                                url,
                                cookie_str,
                                "Session cookie has no expiry. Session tokens may not rotate properly.",
                                "Set Max-Age and ensure session cookies expire appropriately.",
                                raw_request=raw_req,
                                cwe=check.get("cwe", ""),
                            )
                            self._emit_finding(finding)

        # 4. Check CORS headers
        for check in CORS_ORIGIN_CHECKS:
            if "headers" in check:
                if (
                    "access-control-allow-origin" in headers_lower
                    and "access-control-allow-credentials" in headers_lower
                ):
                    if (
                        headers_lower["access-control-allow-origin"] == "*"
                        and headers_lower["access-control-allow-credentials"] == "true"
                    ):
                        finding = self._make_finding(
                            check["name"],
                            check["severity"],
                            "Certain",
                            url,
                            "Origin: * + Credentials: true",
                            check["description"],
                            check["remediation"],
                            raw_request=raw_req,
                            cwe=check.get("cwe", ""),
                        )
                        self._emit_finding(finding)
            elif "value" in check and check["header"] in headers_lower:
                if (
                    headers_lower[check["header"]] == check["value"]
                    or "*" in headers_lower[check["header"]]
                ):
                    finding = self._make_finding(
                        check["name"],
                        check["severity"],
                        "Certain",
                        url,
                        f"{check['header']}: {headers_lower[check['header']]}",
                        check["description"],
                        check["remediation"],
                        raw_request=raw_req,
                        cwe=check.get("cwe", ""),
                    )
                    self._emit_finding(finding)

        # 5. Check response body for sensitive content
        if res_body and len(res_body) > 0:
            for check in CONTENT_CHECKS:
                matches = re.findall(check["pattern"], res_body, re.IGNORECASE)
                if matches:
                    if check["name"] == "Email Address Disclosure":
                        if (
                            "text" not in mime_type
                            and "json" not in mime_type
                            and "html" not in mime_type
                        ):
                            continue
                        unique_emails = list(set(matches))[:5]
                        evidence = str(unique_emails)
                    elif check["name"] == "Credit Card Number Pattern":
                        filtered = [
                            m
                            for m in matches
                            if len(m) >= 13 and len(m) <= 19 and m.isdigit()
                        ][:3]
                        if not filtered:
                            continue
                        evidence = str(filtered)
                    else:
                        evidence = str(matches[:3])

                    finding = self._make_finding(
                        check["name"],
                        check["severity"],
                        "Tentative",
                        url,
                        evidence,
                        check["description"],
                        check["remediation"],
                        raw_request=raw_req,
                        cwe=check.get("cwe", ""),
                    )
                    self._emit_finding(finding)

        # 6. Check for HTTPS on non-HTTPS
        if scheme == "http" and status_code not in (301, 302, 307, 308):
            finding = self._make_finding(
                "Non-HTTPS Connection",
                "Medium",
                "Certain",
                url,
                f"Scheme: {scheme}",
                "The application does not enforce HTTPS, allowing man-in-the-middle attacks.",
                "Redirect all HTTP traffic to HTTPS. Implement HSTS.",
                raw_request=raw_req,
                cwe="CWE-319",
            )
            self._emit_finding(finding)

        # 7. Check for CSRF in state-changing requests
        method = entry_data.get("method", "GET").upper()
        if method in ("POST", "PUT", "DELETE", "PATCH"):
            has_csrf_token = False
            csrf_pattern = r"(csrf|xsrf|authenticity_token|__requestverificationtoken)"
            if re.search(csrf_pattern, req_body, re.IGNORECASE) or any(
                re.search(csrf_pattern, k, re.IGNORECASE) for k in headers_lower.keys()
            ):
                has_csrf_token = True

            has_auth = "authorization" in headers_lower or "x-api-key" in headers_lower

            if (
                "application/x-www-form-urlencoded" in req_headers.lower()
                or "multipart/form-data" in req_headers.lower()
            ):
                if not has_csrf_token and not has_auth:
                    finding = self._make_finding(
                        "Potential Cross-Site Request Forgery (CSRF)",
                        "Medium",
                        "Tentative",
                        url,
                        f"Method: {method}, No CSRF token detected in body/headers.",
                        "State-changing request does not appear to include an anti-CSRF token.",
                        "Implement anti-CSRF tokens for all state-changing operations.",
                        raw_request=raw_req,
                        cwe="CWE-352",
                    )
                    self._emit_finding(finding)

        # 8. Check for potential IDOR (Insecure Direct Object Reference)
        path_only = path.split("?")[0] if "?" in path else path
        idor_path_pattern = (
            r"/(users|profile|account|order|invoice|doc|file|report)s?/\d+"
        )
        if re.search(idor_path_pattern, path_only, re.IGNORECASE):
            finding = self._make_finding(
                "Potential Insecure Direct Object Reference (IDOR) in Path",
                "Low",
                "Tentative",
                url,
                f"Path pattern matches IDOR candidate: {path_only}",
                "The URL contains predictable resource identifiers (e.g., numeric IDs). Ensure proper authorization is enforced.",
                "Implement strict access controls to verify the user has permission to access the requested resource.",
                raw_request=raw_req,
                cwe="CWE-284",
            )
            self._emit_finding(finding)

        if "?" in path:
            qs = path.split("?", 1)[1]
            idor_query_pattern = r"(id|uid|user_id|account_id|order_id|invoice_id)=\d+"
            if re.search(idor_query_pattern, qs, re.IGNORECASE):
                finding = self._make_finding(
                    "Potential Insecure Direct Object Reference (IDOR) in Query",
                    "Low",
                    "Tentative",
                    url,
                    f"Query parameter matches IDOR candidate: {qs}",
                    "The query string contains predictable resource identifiers.",
                    "Implement strict access controls to verify the user has permission to access the requested resource.",
                    raw_request=raw_req,
                    cwe="CWE-284",
                )
                self._emit_finding(finding)

        self.signals.progress.emit("Complete")
        self.signals.finished.emit()

    def _make_finding(
        self,
        name,
        severity,
        confidence,
        url,
        evidence,
        desc,
        remediation,
        raw_request="",
        parameter="",
        payload="",
        cwe="",
    ):
        """Create a standardized finding dictionary."""
        return {
            "name": name,
            "severity": severity,
            "confidence": confidence,
            "url": url,
            "parameter": parameter,
            "payload": payload,
            "evidence": evidence,
            "description": desc,
            "remediation": remediation,
            "raw_request": raw_request,
            "source": "Passive",
            "cwe": cwe,
        }

    def _emit_finding(self, finding):
        """Add finding and emit signal."""
        self.findings.append(finding)
        self.signals.finding.emit(finding)
