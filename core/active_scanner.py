"""
CloudixsAI Proxy Suite - Active Scanner Engine
Performs active vulnerability scanning by injecting payloads into HTTP requests.
Detects: SQLi, XSS, RCE, Path Traversal, SSTI, Open Redirect, CRLF
"""

import requests
import time
from enum import Enum
from PyQt6.QtCore import QObject, pyqtSignal, QThread
from core.active_scanner_signatures import (
    CRLF_PAYLOADS,
    LFI_PAYLOADS,
    RCE_CANARY,
    RCE_ECHO_PAYLOADS,
    RCE_TIME_PAYLOADS,
    REDIRECT_PAYLOADS,
    SQLI_BOOLEAN_PAIRS,
    SQLI_ERROR_PATTERNS,
    SQLI_ERROR_PAYLOADS,
    SQLI_TIME_PAYLOADS,
    SSTI_PAYLOADS,
    XSS_DETECT,
    XSS_PAYLOADS,
)
from core.active_scanner_utils import (
    count_checks,
    find_injection_points,
    inject_payload,
    parse_raw_request,
)

# Only suppress warnings if user explicitly opts in
# urllib3.disable_warnings is NOT called here - we respect SSL verification


class VerificationMode(Enum):
    """SSL certificate verification modes."""

    FULL = "full"  # Verify certificates (secure)
    DISABLED = "disabled"  # Skip verification (insecure - for testing only)


class RateLimiter:
    """Token bucket rate limiter for HTTP requests."""

    def __init__(self, requests_per_second: float = 10.0):
        self.rate = requests_per_second
        self.min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0
        self._last_request_time = 0.0

    def wait(self):
        """Wait if needed to maintain the rate limit."""
        if self.min_interval <= 0:
            return
        now = time.time()
        elapsed = now - self._last_request_time
        if elapsed < self.min_interval:
            sleep_time = self.min_interval - elapsed
            time.sleep(sleep_time)
        self._last_request_time = time.time()


# ═══════════════ SIGNALS ═══════════════


class ActiveScannerSignals(QObject):
    finding = pyqtSignal(dict)
    progress = pyqtSignal(str, int, int)  # stage, current, total
    log = pyqtSignal(str)
    finished = pyqtSignal(int)  # finding count
    error = pyqtSignal(str)


# ═══════════════ SCANNER WORKER ═══════════════


class ActiveScanWorker(QThread):
    """Background worker for active vulnerability scanning."""

    def __init__(self, raw_request, scan_config=None, parent=None):
        super().__init__(parent)
        self.raw_request = raw_request
        self.config = scan_config or {}
        self.signals = ActiveScannerSignals()
        self._cancelled = False
        self.session = requests.Session()
        self.timeout = self.config.get("timeout", 15)
        self.delay_ms = self.config.get("delay_ms", 100)
        self.time_delay = self.config.get("time_delay", 5)
        self.findings = []

        # SSL verification mode - default to FULL for security
        ssl_mode = self.config.get("ssl_verification", "full")
        self.verify_ssl = ssl_mode == VerificationMode.FULL.value

        # Rate limiting - default 10 req/s to prevent DoS
        self.rate_limiter = RateLimiter(
            requests_per_second=self.config.get("max_rps", 10.0)
        )

        self.checks = {
            "sqli": self.config.get("sqli", True),
            "xss": self.config.get("xss", True),
            "rce": self.config.get("rce", True),
            "lfi": self.config.get("lfi", True),
            "ssti": self.config.get("ssti", True),
            "redirect": self.config.get("redirect", True),
            "crlf": self.config.get("crlf", True),
            "oast": self.config.get("oast", False),
        }

    def cancel(self):
        self._cancelled = True

    @property
    def ssl_verification_mode(self) -> str:
        return (
            VerificationMode.FULL.value
            if self.verify_ssl
            else VerificationMode.DISABLED.value
        )

    def run(self):
        try:
            ssl_label = "enabled" if self.verify_ssl else "DISABLED (insecure)"
            self.signals.log.emit(f"[*] SSL verification: {ssl_label}")
            self.signals.log.emit(f"[*] Rate limit: {self.rate_limiter.rate} req/s")
            self.signals.log.emit("[*] Parsing request...")
            parsed = self._parse_request(self.raw_request)
            if not parsed:
                self.signals.error.emit("Failed to parse request")
                return

            self.signals.log.emit(f"[*] Target: {parsed['method']} {parsed['url']}")

            self.signals.log.emit("[*] Getting baseline response...")
            baseline = self._send(parsed)
            if not baseline:
                self.signals.error.emit("Cannot reach target")
                return
            self.signals.log.emit(
                f"[*] Baseline: HTTP {baseline['status']} | "
                f"Length: {baseline['length']} | Time: {baseline['time_ms']}ms"
            )

            points = self._find_injection_points(parsed)
            self.signals.log.emit(f"[*] Found {len(points)} injection points")
            if not points:
                self.signals.log.emit("[!] No injection points found")
                self.signals.finished.emit(0)
                return

            for name, value, location in points:
                self.signals.log.emit(f"  → [{location}] {name} = {value[:60]}")

            total = self._count_checks(points)
            done = 0

            for name, value, location in points:
                if self._cancelled:
                    break
                self.signals.log.emit(
                    f"\n{'─' * 40}\n[*] Testing [{location}] {name}\n{'─' * 40}"
                )

                if self.checks["sqli"]:
                    done = self._scan_sqli(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["xss"]:
                    done = self._scan_xss(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["rce"]:
                    done = self._scan_rce(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["lfi"]:
                    done = self._scan_lfi(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["ssti"]:
                    done = self._scan_ssti(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["redirect"]:
                    done = self._scan_redirect(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["crlf"]:
                    done = self._scan_crlf(
                        parsed, name, value, location, baseline, done, total
                    )
                if self.checks["oast"]:
                    done = self._scan_oast(
                        parsed, name, value, location, baseline, done, total
                    )

            self.signals.log.emit(f"\n{'═' * 40}")
            self.signals.log.emit(
                f"[✓] Scan complete — {len(self.findings)} vulnerabilities found"
            )
            self.signals.log.emit(f"{'═' * 40}")
        except Exception as e:
            self.signals.error.emit(f"Scanner error: {str(e)}")
        finally:
            self.signals.finished.emit(len(self.findings))

    # ─────────── Request Handling ───────────

    def _parse_request(self, raw):
        try:
            parsed = parse_raw_request(raw)
            if (
                parsed
                and self.config.get("force_https")
                and parsed["url"].startswith("http://")
            ):
                parsed["url"] = parsed["url"].replace("http://", "https://", 1)
            return parsed
        except Exception:
            return None

    def _find_injection_points(self, parsed):
        return find_injection_points(parsed)

    def _inject_payload(self, parsed, param_name, payload, location):
        """Create a modified request with payload injected."""
        return inject_payload(parsed, param_name, payload, location)

    def _send(self, parsed, method=None, url=None, headers=None, body=None):
        from core.session_engine import SessionEngine

        try:
            m = method or parsed["method"]
            u = url or parsed["url"]
            h = headers or parsed["headers"]
            b = body if body is not None else parsed.get("body", "")

            m, u, h, b = SessionEngine.get_instance().process_requests_args(m, u, h, b)

            # Remove content-length, let requests recalculate
            h = {k: v for k, v in h.items() if k.lower() != "content-length"}

            # Apply rate limiting before sending
            self.rate_limiter.wait()

            start = time.time()
            resp = self.session.request(
                method=m,
                url=u,
                headers=h,
                data=b if b else None,
                timeout=self.timeout,
                verify=self.verify_ssl,  # Use configurable SSL verification
                allow_redirects=False,
            )
            elapsed = int((time.time() - start) * 1000)

            headers_str = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
            SessionEngine.get_instance().process_response(resp.text, headers_str)

            return {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text,
                "length": len(resp.content),
                "time_ms": elapsed,
                "raw_headers": "\n".join(f"{k}: {v}" for k, v in resp.headers.items()),
            }
        except requests.exceptions.SSLError:
            if not self.verify_ssl:
                self.signals.error.emit(
                    f"SSL error for {u} - certificate verification failed"
                )
            else:
                self.signals.error.emit(
                    f"SSL error for {u} - try disabling SSL verification if this is a test environment"
                )
            return None
        except Exception:
            return None

    def _send_payload(self, parsed, param_name, payload, location):
        if self._cancelled:
            return None
        method, url, headers, body = self._inject_payload(
            parsed, param_name, payload, location
        )
        result = self._send(parsed, method, url, headers, body)
        if self.delay_ms > 0:
            time.sleep(self.delay_ms / 1000.0)
        return result

    def _report(
        self,
        name,
        severity,
        confidence,
        url,
        param,
        payload,
        evidence,
        desc,
        remediation,
    ):
        finding = {
            "name": name,
            "severity": severity,
            "confidence": confidence,
            "url": url,
            "parameter": param,
            "payload": payload,
            "evidence": evidence[:500],
            "description": desc,
            "remediation": remediation,
            "source": "Active",
        }
        self.findings.append(finding)
        self.signals.finding.emit(finding)
        self.signals.log.emit(
            f"  🔴 FOUND: [{severity}] {name} in '{param}' — {confidence}"
        )

    def _count_checks(self, points):
        return count_checks(points, self.checks)

    def _tick(self, done, total):
        done += 1
        self.signals.progress.emit("Scanning", done, total)
        return done

    # ─────────── SQLi ───────────

    def _scan_sqli(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]

        # Error-based
        for payload in SQLI_ERROR_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, value + payload, loc)
            done = self._tick(done, total)
            if resp:
                for pat in SQLI_ERROR_PATTERNS:
                    if pat.search(resp["body"]):
                        self._report(
                            "SQL Injection (Error-Based)",
                            "High",
                            "Firm",
                            url,
                            name,
                            payload,
                            pat.pattern[:80],
                            "SQL error message detected in response after injecting SQL metacharacters. "
                            "This indicates the application is vulnerable to SQL injection.",
                            "Use parameterized queries / prepared statements. Never concatenate user input into SQL.",
                        )
                        return done

        # Boolean-based
        for true_p, false_p in SQLI_BOOLEAN_PAIRS:
            if self._cancelled:
                return done
            resp_true = self._send_payload(parsed, name, value + true_p, loc)
            done = self._tick(done, total)
            if self._cancelled:
                return done
            resp_false = self._send_payload(parsed, name, value + false_p, loc)
            done = self._tick(done, total)
            if resp_true and resp_false:
                base_diff_true = abs(resp_true["length"] - baseline["length"])
                base_diff_false = abs(resp_false["length"] - baseline["length"])

                # Case 1: TRUE matches baseline, FALSE differs (e.g., AND 1=1)
                case1 = base_diff_true < (base_diff_false / 2) and base_diff_false > 100
                # Case 2: FALSE matches baseline, TRUE differs (e.g., OR 1=1)
                case2 = base_diff_false < (base_diff_true / 2) and base_diff_true > 100

                if (case1 or case2) and resp_true["status"] == baseline["status"]:
                    self._report(
                        "SQL Injection (Boolean-Based Blind)",
                        "High",
                        "Tentative",
                        url,
                        name,
                        f"TRUE: {true_p} | FALSE: {false_p}",
                        f"TRUE response length: {resp_true['length']}, FALSE: {resp_false['length']}, Baseline: {baseline['length']}",
                        "Different responses for boolean TRUE vs FALSE SQL conditions suggest blind SQL injection.",
                        "Use parameterized queries / prepared statements.",
                    )
                    return done

        # Time-based
        for tpl in SQLI_TIME_PAYLOADS:
            if self._cancelled:
                return done
            payload = tpl.format(delay=self.time_delay)
            resp = self._send_payload(parsed, name, value + payload, loc)
            done = self._tick(done, total)
            if resp and resp["time_ms"] >= (self.time_delay * 1000 - 500):
                verify = self._send_payload(
                    parsed, name, value + tpl.format(delay=0), loc
                )
                if verify and verify["time_ms"] < (self.time_delay * 1000 - 500):
                    self._report(
                        "SQL Injection (Time-Based Blind)",
                        "High",
                        "Firm",
                        url,
                        name,
                        payload,
                        f"Response time: {resp['time_ms']}ms (expected ≥{self.time_delay * 1000}ms), Verify: {verify['time_ms']}ms",
                        "Application response was significantly delayed when a time-based SQL payload was injected.",
                        "Use parameterized queries / prepared statements.",
                    )
                    return done
        return done

    # ─────────── XSS ───────────

    def _scan_xss(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]
        for payload in XSS_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, payload, loc)
            done = self._tick(done, total)
            if resp:
                for pat in XSS_DETECT:
                    if pat.search(resp["body"]):
                        self._report(
                            "Cross-Site Scripting (Reflected XSS)",
                            "High",
                            "Certain",
                            url,
                            name,
                            payload,
                            f"Payload reflected unescaped: {pat.pattern[:60]}",
                            "User input is reflected in the response without proper encoding, allowing script injection.",
                            "Encode all user output using context-aware encoding (HTML entity, JS, URL). Implement CSP headers.",
                        )
                        return done
                if payload in resp["body"]:
                    self._report(
                        "Cross-Site Scripting (Reflected XSS)",
                        "High",
                        "Firm",
                        url,
                        name,
                        payload,
                        "Exact payload found in response body",
                        "User input containing HTML/JS is reflected verbatim in the response.",
                        "Encode all user output. Implement Content-Security-Policy headers.",
                    )
                    return done
        return done

    # ─────────── RCE ───────────

    def _scan_rce(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]

        # Echo-based
        for payload in RCE_ECHO_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, value + payload, loc)
            done = self._tick(done, total)
            if (
                resp
                and RCE_CANARY in resp["body"]
                and f"echo {RCE_CANARY}" not in resp["body"]
            ):
                self._report(
                    "OS Command Injection (RCE)",
                    "Critical",
                    "Certain",
                    url,
                    name,
                    payload,
                    f"Canary '{RCE_CANARY}' found in response",
                    "The application executes OS commands with user-controllable input, allowing arbitrary command execution.",
                    "Never pass user input to OS commands. Use language-specific APIs instead of shell commands.",
                )
                return done

        # Time-based
        for tpl in RCE_TIME_PAYLOADS:
            if self._cancelled:
                return done
            payload = tpl.format(delay=self.time_delay)
            resp = self._send_payload(parsed, name, value + payload, loc)
            done = self._tick(done, total)
            if resp and resp["time_ms"] >= (self.time_delay * 1000 - 500):
                verify = self._send_payload(
                    parsed, name, value + tpl.format(delay=0), loc
                )
                if verify and verify["time_ms"] < (self.time_delay * 1000 - 500):
                    self._report(
                        "OS Command Injection (Time-Based)",
                        "Critical",
                        "Firm",
                        url,
                        name,
                        payload,
                        f"Response delayed: {resp['time_ms']}ms, Verify: {verify['time_ms']}ms",
                        "Response delay consistent with OS command execution (sleep/timeout).",
                        "Never pass user input to OS commands.",
                    )
                    return done
        return done

    # ─────────── LFI ───────────

    def _scan_lfi(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]
        for payload, pattern in LFI_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, payload, loc)
            done = self._tick(done, total)
            if resp and pattern.search(resp["body"]):
                self._report(
                    "Path Traversal / Local File Inclusion",
                    "High",
                    "Certain",
                    url,
                    name,
                    payload,
                    f"File content detected: {pattern.pattern[:60]}",
                    "The application allows reading arbitrary files from the server filesystem.",
                    "Validate and sanitize file paths. Use a whitelist of allowed files. Avoid user input in file operations.",
                )
                return done
        return done

    # ─────────── SSTI ───────────

    def _scan_ssti(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]
        for payload, expected, engine in SSTI_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, payload, loc)
            done = self._tick(done, total)
            if (
                resp
                and expected in resp["body"]
                and expected not in baseline.get("body", "")
            ):
                self._report(
                    "Server-Side Template Injection (SSTI)",
                    "Critical",
                    "Firm",
                    url,
                    name,
                    payload,
                    f"Expression evaluated: '{payload}' → '{expected}' (Engine: {engine})",
                    f"The template engine ({engine}) evaluates user input, potentially allowing RCE.",
                    "Never pass user input directly into template expressions. Use sandboxed template rendering.",
                )
                return done
        return done

    # ─────────── Open Redirect ───────────

    def _scan_redirect(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]
        for payload in REDIRECT_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, payload, loc)
            done = self._tick(done, total)
            if resp:
                location = resp["headers"].get("Location", "")
                if resp["status"] in (301, 302, 303, 307, 308):
                    if "evil.com" in location:
                        self._report(
                            "Open Redirect",
                            "Medium",
                            "Certain",
                            url,
                            name,
                            payload,
                            f"Redirect to: {location}",
                            "The application redirects to user-controlled URLs, enabling phishing attacks.",
                            "Validate redirect URLs against a whitelist of allowed domains.",
                        )
                        return done
        return done

    # ─────────── CRLF ───────────

    def _scan_crlf(self, parsed, name, value, loc, baseline, done, total):
        url = parsed["url"]
        for payload, marker in CRLF_PAYLOADS:
            if self._cancelled:
                return done
            resp = self._send_payload(parsed, name, value + payload, loc)
            done = self._tick(done, total)
            if resp and marker.lower() in resp["raw_headers"].lower():
                self._report(
                    "CRLF / HTTP Header Injection",
                    "Medium",
                    "Certain",
                    url,
                    name,
                    payload,
                    f"Injected header found: {marker}",
                    "The application allows injecting HTTP headers via CRLF characters.",
                    "Strip or encode CR/LF characters from user input used in HTTP headers.",
                )
                return done
        return done

    # ─────────── OAST ───────────

    def _scan_oast(self, parsed, name, value, loc, baseline, done, total):
        oast_url = self.config.get("oast_url", "").strip()
        if not oast_url:
            return done

        oast_host = oast_url.replace("https://", "").replace("http://", "").strip("/")
        if not oast_host:
            return done

        payloads = [
            f"http://{oast_host}",
            f"curl http://{oast_host}",
            f"wget http://{oast_host}",
            f"ping -c 1 {oast_host}",
            f"${{jndi:ldap://{oast_host}/a}}",
            f'"><script src=http://{oast_host}/xss></script>',
            f'<!DOCTYPE root [<!ENTITY % remote SYSTEM "http://{oast_host}/xxe"> %remote;]>',
        ]

        for payload in payloads:
            if self._cancelled:
                return done
            self._send_payload(parsed, name, value + payload, loc)
            done = self._tick(done, total)

            # Since it's OAST, we don't expect a synchronous reflection in the response.
            # We just log it.
            self.signals.log.emit(
                f"  [OAST] Sent out-of-band payload to {oast_host} via {name}"
            )

        return done
