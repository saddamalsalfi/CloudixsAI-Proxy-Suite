"""
CloudixsAI Proxy - Correlation & Session Handling Engine
Automatically extracts dynamic variables from responses and injects them into subsequent requests.
"""

import re
import threading
from core.logging_utils import get_logger
from core.session_utils import (
    extract_with_regex,
    inject_into_body_text,
    inject_into_raw_request,
    inject_into_request_args,
)


logger = get_logger("session_engine")


class SessionRule:
    def __init__(
        self, rule_id, name, enabled, extract_regex, inject_target, target_name
    ):
        self.id = rule_id
        self.name = name
        self.enabled = enabled
        self.extract_regex = extract_regex  # e.g. r'name="csrf_token" value="(.*?)"'
        self.inject_target = inject_target  # 'Header', 'Body', 'Query'
        self.target_name = target_name  # e.g. 'csrf_token' or 'Authorization'
        self.current_value = None


class SessionEngine:
    _instance = None
    _lock = threading.Lock()

    @classmethod
    def get_instance(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def __init__(self):
        self.rules = []
        self._next_id = 1
        self.db = None

    def initialize(self, db_manager):
        self.db = db_manager
        db_rules = self.db.get_session_rules()
        for r in db_rules:
            rule = SessionRule(
                r["id"],
                r["name"],
                bool(r["enabled"]),
                r["extract_regex"],
                r["inject_target"],
                r["target_name"],
            )
            self.rules.append(rule)

    def add_rule(self, name, enabled, extract_regex, inject_target, target_name):
        rule_id = self._next_id
        if self.db:
            rule_id = self.db.add_session_rule(
                name, enabled, extract_regex, inject_target, target_name
            )
        else:
            self._next_id += 1

        rule = SessionRule(
            rule_id, name, enabled, extract_regex, inject_target, target_name
        )
        self.rules.append(rule)
        return rule

    def update_rule(
        self, rule_id, name, enabled, extract_regex, inject_target, target_name
    ):
        for r in self.rules:
            if r.id == rule_id:
                r.name = name
                r.enabled = enabled
                r.extract_regex = extract_regex
                r.inject_target = inject_target
                r.target_name = target_name
                if self.db:
                    self.db.update_session_rule(
                        rule_id,
                        name,
                        enabled,
                        extract_regex,
                        inject_target,
                        target_name,
                    )
                return True
        return False

    def remove_rule(self, rule_id):
        self.rules = [r for r in self.rules if r.id != rule_id]
        if self.db:
            self.db.delete_session_rule(rule_id)

    def get_rules(self):
        return self.rules

    def process_response(self, text_body, headers_str=""):
        """Extract tokens from response."""
        for rule in self.rules:
            if not rule.enabled:
                continue

            if rule.extract_regex:
                try:
                    extracted = extract_with_regex(
                        rule.extract_regex, text_body, headers_str
                    )
                    if extracted is not None:
                        rule.current_value = extracted
                except re.error as exc:
                    logger.debug(
                        "Invalid session extraction regex for rule '%s': %s",
                        rule.name,
                        exc,
                    )

    def process_flow_response(self, flow):
        text_body = ""
        try:
            text_body = flow.response.content.decode("utf-8", errors="replace")
        except Exception as exc:
            logger.debug(
                "Failed to decode response body for session processing: %s", exc
            )
        headers_str = "\n".join(f"{k}: {v}" for k, v in flow.response.headers.items())
        self.process_response(text_body, headers_str)

    def process_flow_request(self, flow):
        for rule in self.rules:
            if not rule.enabled or not rule.current_value:
                continue
            if rule.inject_target == "Header":
                flow.request.headers[rule.target_name] = rule.current_value
            elif rule.inject_target == "Query":
                flow.request.query[rule.target_name] = rule.current_value
            elif rule.inject_target == "Body" and flow.request.content:
                try:
                    body = flow.request.content.decode("utf-8")
                    body = inject_into_body_text(
                        body, rule.target_name, rule.current_value
                    )
                    flow.request.content = body.encode("utf-8")
                except Exception as exc:
                    logger.debug(
                        "Failed to inject session value into flow request for rule '%s': %s",
                        rule.name,
                        exc,
                    )

    def process_request(self, raw_req):
        """Inject tokens into raw request text. Returns modified raw_req."""
        for rule in self.rules:
            if not rule.enabled or not rule.current_value:
                continue

            try:
                raw_req = inject_into_raw_request(
                    raw_req, rule.inject_target, rule.target_name, rule.current_value
                )
            except Exception as e:
                logger.warning("Error processing session rule '%s': %s", rule.name, e)

        return raw_req

    def process_requests_args(self, method, url, headers, body):
        for rule in self.rules:
            if not rule.enabled or not rule.current_value:
                continue
            try:
                url, headers, body = inject_into_request_args(
                    url,
                    headers,
                    body,
                    rule.inject_target,
                    rule.target_name,
                    rule.current_value,
                )
            except Exception as exc:
                logger.debug(
                    "Failed to inject session value into request args for rule '%s': %s",
                    rule.name,
                    exc,
                )
        return method, url, headers, body
