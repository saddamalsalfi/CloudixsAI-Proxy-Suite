"""Formatting helpers for proxy views and actions."""
import json
import shlex
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


def build_absolute_url(data):
    scheme = data.get("scheme", "https")
    host = data.get("host", "")
    path = data.get("path", "/")
    return f"{scheme}://{host}{path}"


def build_raw_request(data, *, use_absolute_url=False, headers_key="request_headers", body_key="request_body"):
    request_target = build_absolute_url(data) if use_absolute_url else data.get("path", "/")
    method = data.get("method", "GET")
    raw = f"{method} {request_target} HTTP/1.1\n"
    raw += f"Host: {data.get('host', '')}\n"
    raw += data.get(headers_key, "")
    body = data.get(body_key, "")
    if body:
        raw += f"\n{body}"
    return raw


def build_intercept_request(data):
    raw = f"{data.get('method', 'GET')} {data.get('path', '/')} HTTP/1.1\n"
    raw += data.get("headers", "")
    body = data.get("body", "")
    if body:
        raw += f"\n\n{body}"
    return raw


def build_intercept_response(data):
    raw = f"HTTP/1.1 {data.get('status_code', '')}\n"
    raw += data.get("response_headers", "")
    body = data.get("response_body", "")
    if body:
        raw += f"\n\n{body}"
    return raw


def build_response_text(data, *, truncate_at=50000):
    body = data.get("response_body", "")
    if truncate_at and len(body) > truncate_at:
        body = body[:truncate_at] + "\n\n... [TRUNCATED] ..."
    return f"HTTP/1.1 {data.get('status_code', '')}\n{data.get('response_headers', '')}\n{body}"


def build_curl_command(data):
    """Convert a proxy history entry into a cURL command string."""
    method = data.get("method", "GET")
    scheme = data.get("scheme", "https")
    host = data.get("host", "")
    path = data.get("path", "/")
    qs = data.get("query_string", "")
    url = f"{scheme}://{host}{path}"
    if qs:
        url += f"?{qs}"

    # Parse headers from newline-separated "Key: Value" lines
    header_lines = data.get("request_headers", "").strip().splitlines()
    headers = []
    for line in header_lines:
        line = line.strip()
        if line:
            headers.append(line)

    body = data.get("request_body", "")

    parts = ["curl", "-k", "-X", shlex.quote(method)]
    for h in headers:
        parts.append("-H")
        parts.append(shlex.quote(h))

    if body:
        parts.append("--data")
        parts.append(shlex.quote(body))

    parts.append(shlex.quote(url))
    return " ".join(parts)


def build_har_export(entries):
    """Convert proxy history entries into a HAR format dictionary."""
    har = {
        "log": {
            "version": "1.2",
            "creator": {
                "name": "SwiftProxy Security Suite",
                "version": "1.0.0"
            },
            "entries": []
        }
    }

    for data in entries:
        method = data.get("method", "GET")
        scheme = data.get("scheme", "https")
        host = data.get("host", "")
        path = data.get("path", "/")
        qs = data.get("query_string", "")
        url = f"{scheme}://{host}{path}"
        if qs:
            url += f"?{qs}"

        # Request headers
        req_headers_raw = data.get("request_headers", "")
        req_headers = []
        for line in req_headers_raw.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                req_headers.append({"name": k.strip(), "value": v.strip()})

        # Response headers
        res_headers_raw = data.get("response_headers", "")
        res_headers = []
        for line in res_headers_raw.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                res_headers.append({"name": k.strip(), "value": v.strip()})

        timestamp = data.get("timestamp", datetime.now(timezone.utc).isoformat())
        try:
            # Convert basic string time to ISO if needed, or assume it's valid
            if not timestamp.endswith("Z") and "+" not in timestamp:
                dt = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
                timestamp = dt.replace(tzinfo=timezone.utc).isoformat()
        except:
            pass

        entry = {
            "startedDateTime": timestamp,
            "time": 0,
            "request": {
                "method": method,
                "url": url,
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": req_headers,
                "queryString": [],
                "headersSize": -1,
                "bodySize": len(data.get("request_body", "")),
                "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "text": data.get("request_body", "")
                } if data.get("request_body") else None
            },
            "response": {
                "status": int(data.get("status_code", 0)),
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": res_headers,
                "content": {
                    "size": data.get("content_length", len(data.get("response_body", ""))),
                    "mimeType": "text/html",
                    "text": data.get("response_body", "")
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": data.get("content_length", len(data.get("response_body", "")))
            },
            "cache": {},
            "timings": {
                "send": 0,
                "wait": 0,
                "receive": 0
            }
        }
        har["log"]["entries"].append(entry)

    return har
