"""Helper functions for active scanner request parsing and mutation."""

import json
import urllib.parse

from core.active_scanner_signatures import (
    CRLF_PAYLOADS,
    LFI_PAYLOADS,
    RCE_ECHO_PAYLOADS,
    RCE_TIME_PAYLOADS,
    REDIRECT_PAYLOADS,
    SQLI_BOOLEAN_PAIRS,
    SQLI_ERROR_PAYLOADS,
    SQLI_TIME_PAYLOADS,
    SSTI_PAYLOADS,
    XSS_PAYLOADS,
)


def parse_raw_request(raw):
    raw = raw.replace("\r\n", "\n")
    parts = raw.split("\n\n", 1)
    header_part = parts[0]
    body = parts[1].strip() if len(parts) > 1 else ""

    lines = header_part.split("\n")
    first_parts = lines[0].strip().split()
    if len(first_parts) < 2:
        return None

    method = first_parts[0].upper()
    path_raw = first_parts[1]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()

    host = headers.get("Host", "")
    if path_raw.startswith(("http://", "https://")):
        url = path_raw
    else:
        scheme = "https" if "443" in host else "http"
        url = f"{scheme}://{host}{path_raw}"

    query_params = {}
    path_only = path_raw
    if "?" in path_raw:
        path_only, qs = path_raw.split("?", 1)
        query_params = dict(urllib.parse.parse_qsl(qs, keep_blank_values=True))

    body_params = {}
    body_type = "raw"
    content_type = headers.get("Content-Type", "").lower()
    if body:
        if "urlencoded" in content_type:
            body_params = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))
            body_type = "form"
        elif "json" in content_type:
            try:
                body_params = json.loads(body)
                body_type = "json"
            except json.JSONDecodeError:
                pass

    cookies = {}
    cookie_header = headers.get("Cookie", "")
    if cookie_header:
        for part in cookie_header.split(";"):
            part = part.strip()
            if "=" in part:
                key, value = part.split("=", 1)
                cookies[key.strip()] = value.strip()

    return {
        "method": method,
        "url": url,
        "path_raw": path_raw,
        "path_only": path_only,
        "host": host,
        "headers": headers,
        "body": body,
        "body_type": body_type,
        "query_params": query_params,
        "body_params": body_params,
        "cookies": cookies,
    }


def find_injection_points(parsed):
    points = []
    for key, value in parsed["query_params"].items():
        points.append((key, value, "query"))
    if parsed["body_type"] == "form":
        for key, value in parsed["body_params"].items():
            points.append((key, value, "body"))
    elif parsed["body_type"] == "json":
        flatten_json(parsed["body_params"], "", points)
    for key, value in parsed["cookies"].items():
        points.append((key, value, "cookie"))
    return points


def flatten_json(obj, prefix, points):
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else key
            if isinstance(value, (dict, list)):
                flatten_json(value, path, points)
            else:
                points.append((path, str(value), "json"))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            path = f"{prefix}[{index}]"
            if isinstance(value, (dict, list)):
                flatten_json(value, path, points)
            else:
                points.append((path, str(value), "json"))


def inject_payload(parsed, param_name, payload, location):
    method = parsed["method"]
    headers = dict(parsed["headers"])
    url = parsed["url"]
    body = parsed["body"]

    if location == "query":
        query_params = dict(parsed["query_params"])
        query_params[param_name] = payload
        base = parsed["url"].split("?", 1)[0]
        url = base + "?" + urllib.parse.urlencode(query_params)
    elif location == "body":
        body_params = dict(parsed["body_params"])
        body_params[param_name] = payload
        body = urllib.parse.urlencode(body_params)
    elif location == "json":
        body_obj = json.loads(parsed["body"]) if parsed["body"] else {}
        set_json_value(body_obj, param_name, payload)
        body = json.dumps(body_obj)
    elif location == "cookie":
        cookies = dict(parsed["cookies"])
        cookies[param_name] = payload
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

    return method, url, headers, body


def set_json_value(obj, path, value):
    keys = path.replace("[", ".").replace("]", "").split(".")
    for key in keys[:-1]:
        if key.isdigit():
            obj = obj[int(key)]
        else:
            obj = obj[key]
    last = keys[-1]
    if last.isdigit():
        obj[int(last)] = value
    else:
        obj[last] = value


def count_checks(points, checks):
    n = len(points)
    total = 0
    if checks.get("sqli"):
        total += n * (
            len(SQLI_ERROR_PAYLOADS)
            + len(SQLI_BOOLEAN_PAIRS) * 2
            + len(SQLI_TIME_PAYLOADS)
        )
    if checks.get("xss"):
        total += n * len(XSS_PAYLOADS)
    if checks.get("rce"):
        total += n * (len(RCE_ECHO_PAYLOADS) + len(RCE_TIME_PAYLOADS))
    if checks.get("lfi"):
        total += n * len(LFI_PAYLOADS)
    if checks.get("ssti"):
        total += n * len(SSTI_PAYLOADS)
    if checks.get("redirect"):
        total += n * len(REDIRECT_PAYLOADS)
    if checks.get("crlf"):
        total += n * len(CRLF_PAYLOADS)
    if checks.get("oast"):
        total += n * 7
    return max(total, 1)
