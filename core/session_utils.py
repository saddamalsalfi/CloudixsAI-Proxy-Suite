"""Helper functions for session extraction and injection."""

import re
import urllib.parse


def extract_with_regex(extract_regex, text_body, headers_str=""):
    match = re.search(extract_regex, text_body)
    if match and match.groups():
        return match.group(1)

    header_match = re.search(extract_regex, headers_str)
    if header_match and header_match.groups():
        return header_match.group(1)

    return None


def inject_into_body_text(body, target_name, value):
    form_pattern = rf"({target_name}=)[^&\n\r]*"
    if re.search(form_pattern, body):
        return re.sub(form_pattern, rf"\g<1>{value}", body)

    json_pattern = rf'("{target_name}"\s*:\s*")[^"]*(")'
    if re.search(json_pattern, body):
        return re.sub(json_pattern, rf"\g<1>{value}\g<2>", body)

    return body


def inject_into_raw_request(raw_req, inject_target, target_name, value):
    if inject_target == "Header":
        pattern = rf"(?i)^({target_name}:\s*)[^\r\n]*"
        if re.search(pattern, raw_req, flags=re.MULTILINE):
            return re.sub(pattern, rf"\g<1>{value}", raw_req, flags=re.MULTILINE)

        parts = raw_req.split("\n\n", 1)
        if len(parts) == 2:
            parts[0] += f"\n{target_name}: {value}"
            return "\n\n".join(parts)
        return raw_req

    if inject_target == "Body":
        return inject_into_body_text(raw_req, target_name, value)

    if inject_target == "Query":
        first_line_end = raw_req.find("\n")
        if first_line_end != -1:
            first_line = raw_req[:first_line_end]
            query_pattern = rf"([?&]{target_name}=)[^&\s]*"
            if re.search(query_pattern, first_line):
                new_first_line = re.sub(query_pattern, rf"\g<1>{value}", first_line)
                return new_first_line + raw_req[first_line_end:]

    return raw_req


def inject_into_request_args(url, headers, body, inject_target, target_name, value):
    if inject_target == "Header":
        headers[target_name] = value
        return url, headers, body

    if inject_target == "Query":
        if "?" in url:
            base, query = url.split("?", 1)
            parsed_query = urllib.parse.parse_qs(query)
            parsed_query[target_name] = [value]
            url = base + "?" + urllib.parse.urlencode(parsed_query, doseq=True)
        else:
            url = url + "?" + urllib.parse.urlencode({target_name: value})
        return url, headers, body

    if inject_target == "Body" and body and isinstance(body, str):
        body = inject_into_body_text(body, target_name, value)

    return url, headers, body
