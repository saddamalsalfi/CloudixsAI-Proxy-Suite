"""Formatting helpers for proxy views and actions."""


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
