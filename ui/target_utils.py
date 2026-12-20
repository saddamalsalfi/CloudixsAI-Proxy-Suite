"""Formatting and filtering helpers for the Target tab."""


def build_item_url(host, path, scheme="http"):
    return f"{scheme}://{host}{path}"


def escape_html_with_breaks(content):
    return str(content).replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>")


def build_host_summary_html(host, paths):
    html = f"<h3>Host: <span style='color:#58a6ff'>{host}</span></h3>"
    html += f"<b>Discovered paths:</b> {len(paths)}<br><br>"
    for path in paths:
        html += f"<li>{path}</li>"
    return html


def status_color(status_code):
    if 200 <= status_code < 300:
        return "#3fb950"
    if 300 <= status_code < 400:
        return "#d29922"
    return "#f85149"


def build_entry_summary_html(data):
    url = build_item_url(
        data.get("host", ""), data.get("path", "/"), data.get("scheme", "http")
    )
    sc = data.get("status_code", 0)
    sc_color = status_color(sc)
    html = f"<h3>URL: <span style='color:#58a6ff'>{url}</span></h3>"
    html += f"<b>Method:</b> {data.get('method', '')}<br>"
    html += f"<b>Status:</b> <span style='color:{sc_color}'>{sc}</span><br>"
    html += f"<b>Content-Type:</b> {data.get('mime_type', '')}<br>"
    html += f"<b>Content-Length:</b> {data.get('content_length', '')}<br>"
    return html


def build_request_html(data):
    html = f"<pre><b>{data.get('method', 'GET')}</b> {data.get('path', '/')} HTTP/1.1\n"
    html += f"<b>Host:</b> {data.get('host', '')}\n"
    html += f"{data.get('request_headers', '')}</pre>"
    if data.get("request_body"):
        html += f"<pre>{data.get('request_body')}</pre>"
    return html


def build_response_html(data):
    sc = data.get("status_code", 0)
    sc_color = status_color(sc)
    html = f"<pre>HTTP/1.1 <b><span style='color:{sc_color}'>{sc}</span></b>\n"
    html += f"{data.get('response_headers', '')}</pre>"
    if data.get("response_body"):
        html += f"<pre>{data.get('response_body')}</pre>"
    return html


def build_recon_section_html(info_type, content):
    escaped = escape_html_with_breaks(content)
    html = f"<h4 style='color:#ff7b00; margin-bottom: 2px;'>{info_type}</h4>"
    html += f"<div style='background-color:#161b22; padding:5px; border:1px solid #30363d;'>{escaped}</div><br>"
    return html


def child_matches_filter(host, path, status_text, search_text):
    if not search_text:
        return True
    url = build_item_url(host, path)
    query = search_text.lower()
    return query in url.lower() or query in str(status_text).lower()
