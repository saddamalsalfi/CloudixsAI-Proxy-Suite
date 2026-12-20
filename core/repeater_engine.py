"""
CloudixsAI Proxy Suite - Repeater Engine
Parses raw HTTP requests, sends them, and returns formatted responses.
"""

import requests
import time
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class RepeaterEngine:
    def __init__(self):
        self.session = requests.Session()
        self.timeout = 30
        self.follow_redirects = True
        self.verify_ssl = False

    def parse_raw_request(self, raw_request):
        lines = raw_request.strip().split("\n")
        if not lines:
            raise ValueError("Empty request")
        first_line_parts = lines[0].strip().split()
        if len(first_line_parts) < 2:
            raise ValueError("Invalid request line")
        method = first_line_parts[0].upper()
        url = first_line_parts[1]
        headers = {}
        body = ""
        header_end = False
        body_lines = []
        for line in lines[1:]:
            line = line.rstrip("\r")
            if line == "" and not header_end:
                header_end = True
                continue
            if header_end:
                body_lines.append(line)
            elif ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip()] = value.strip()
        body = "\n".join(body_lines)
        if not url.startswith(("http://", "https://")):
            host = headers.get("Host", "")
            if host:
                scheme = "https" if "443" in host else "http"
                url = f"{scheme}://{host}{url}"
            else:
                url = f"http://{url}"
        return {"method": method, "url": url, "headers": headers, "body": body}

    def send_request(self, raw_request):
        parsed = self.parse_raw_request(raw_request)
        start_time = time.time()
        try:
            response = self.session.request(
                method=parsed["method"],
                url=parsed["url"],
                headers=parsed["headers"],
                data=parsed["body"] if parsed["body"] else None,
                timeout=self.timeout,
                allow_redirects=self.follow_redirects,
                verify=self.verify_ssl,
            )
            elapsed_ms = int((time.time() - start_time) * 1000)
            raw_response = f"HTTP/1.1 {response.status_code} {response.reason}\n"
            for k, v in response.headers.items():
                raw_response += f"{k}: {v}\n"
            raw_response += f"\n{response.text}"
            return {
                "success": True,
                "status_code": response.status_code,
                "reason": response.reason,
                "headers": dict(response.headers),
                "body": response.text,
                "elapsed_ms": elapsed_ms,
                "content_length": len(response.content),
                "raw_response": raw_response,
                "url": parsed["url"],
                "method": parsed["method"],
            }
        except requests.exceptions.Timeout:
            return {
                "success": False,
                "error": "Connection timed out",
                "elapsed_ms": int((time.time() - start_time) * 1000),
            }
        except requests.exceptions.ConnectionError as e:
            return {
                "success": False,
                "error": f"Connection failed: {e}",
                "elapsed_ms": int((time.time() - start_time) * 1000),
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "elapsed_ms": int((time.time() - start_time) * 1000),
            }
