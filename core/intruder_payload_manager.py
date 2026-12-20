"""
CloudixsAI Proxy - Intruder Payload Manager
Smart wordlist selection, multiple wordlist files, custom variables, payload generation.
"""

import json
import os
import random

from core.intruder_processors import (
    PayloadProcessor,
    RawProcessor,
    get_processor_by_name,
)
from core.logging_utils import get_logger

logger = get_logger("intruder_payload_manager")


# ──────────────────────────────────────────────
# Wordlist Registry - Maps attack types to wordlists
# ──────────────────────────────────────────────

WORDLIST_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wordlists")

# Smart wordlist categories mapped to attack context
WORDLIST_REGISTRY = {
    "sqli": {
        "label": "SQL Injection",
        "files": ["sqli_payloads.txt", "common.txt"],
        "keywords": [
            "sql",
            "inject",
            "database",
            "mysql",
            "query",
            "select",
            "union",
            "db",
        ],
        "description": "SQL injection payloads for database testing",
    },
    "xss": {
        "label": "Cross-Site Scripting (XSS)",
        "files": ["xss_payloads.txt", "common.txt"],
        "keywords": ["xss", "script", "cross", "html", "dom", "alert", "cookie", "xss"],
        "description": "XSS payloads for reflected, stored, DOM-based testing",
    },
    "lfi_rfi": {
        "label": "File Inclusion (LFI/RFI)",
        "files": ["lfi_rfi.txt", "common.txt"],
        "keywords": [
            "file",
            "include",
            "path",
            "traversal",
            "lfi",
            "rfi",
            "read",
            "dir",
        ],
        "description": "Local/Remote file inclusion and path traversal payloads",
    },
    "rce": {
        "label": "Remote Code Execution",
        "files": ["rce.txt", "common.txt"],
        "keywords": [
            "command",
            "exec",
            "rce",
            "shell",
            "inject",
            "cmd",
            "code",
            "system",
        ],
        "description": "Command injection and code execution payloads",
    },
    "ssti": {
        "label": "Server-Side Template Injection",
        "files": ["ssti.txt", "common.txt"],
        "keywords": ["ssti", "template", "jinja", "twig", "freemarker", "velocity"],
        "description": "Template injection payloads for various engines",
    },
    "ssrf": {
        "label": "SSRF (Server-Side Request Forgery)",
        "files": ["ssrf.txt", "common.txt"],
        "keywords": ["ssrf", "internal", "localhost", "metadata", "cloud", "request"],
        "description": "SSRF payloads targeting internal services",
    },
    "open_redirect": {
        "label": "Open Redirect",
        "files": ["open_redirect.txt", "common.txt"],
        "keywords": ["redirect", "redirect", "open", "url", "forward", "goto"],
        "description": "Open redirect bypass and parameter injection payloads",
    },
    "crlf": {
        "label": "CRLF / Header Injection",
        "files": ["crlf.txt"],
        "keywords": ["crlf", "header", "inject", "response", "split", "smuggle"],
        "description": "CRLF injection and HTTP response splitting",
    },
    "jwt": {
        "label": "JWT Attacks",
        "files": ["jwt_attacks.txt"],
        "keywords": ["jwt", "token", "json", "web", "token", "auth", "jwk", "alg"],
        "description": "JWT algorithm confusion, none attack, key confusion",
    },
    "ldap": {
        "label": "LDAP Injection",
        "files": ["ldap.txt"],
        "keywords": ["ldap", "directory", "authenticate", "bind", "search", "filter"],
        "description": "LDAP injection for authentication bypass and filter manipulation",
    },
    "nosqli": {
        "label": "NoSQL Injection",
        "files": ["nosqli.txt"],
        "keywords": [
            "nosql",
            "mongodb",
            "couch",
            "dynamo",
            "json",
            "bson",
            "$gt",
            "$ne",
        ],
        "description": "NoSQL injection payloads for MongoDB and other NoSQL databases",
    },
    "xxe": {
        "label": "XXE (XML External Entity)",
        "files": ["xxe.txt"],
        "keywords": ["xxe", "xml", "entity", "dtd", "external", "soap", "svg"],
        "description": "XML External Entity injection for file read and SSRF",
    },
    "api": {
        "label": "API Endpoint Discovery",
        "files": ["api_endpoints.txt"],
        "keywords": ["api", "rest", "graphql", "endpoint", "route", "v1", "swagger"],
        "description": "Common API endpoint paths for discovery fuzzing",
    },
    "cors": {
        "label": "CORS Misconfiguration",
        "files": ["cors.txt"],
        "keywords": ["cors", "origin", "cross", "access-control", "preflight"],
        "description": "CORS misconfiguration testing payloads",
    },
    "prototype_pollution": {
        "label": "Prototype Pollution",
        "files": ["prototype_pollution.txt"],
        "keywords": ["prototype", "pollution", "__proto__", "constructor", "merge"],
        "description": "Client-side and server-side prototype pollution payloads",
    },
    "request_smuggling": {
        "label": "HTTP Request Smuggling",
        "files": ["request_smuggling.txt"],
        "keywords": ["smuggle", "cl.te", "te.cl", "http", "request", "transfer"],
        "description": "HTTP request smuggling payloads (CL.TE, TE.CL, TE.TE)",
    },
    "subdomains": {
        "label": "Subdomain Enumeration",
        "files": ["subdomains.txt"],
        "keywords": ["subdomain", "dns", "host", "virtual", "vhost", "server"],
        "description": "Common subdomains for virtual host discovery",
    },
    "credentials": {
        "label": "Credentials (Username/Password)",
        "files": ["passwords.txt", "usernames.txt", "common.txt"],
        "keywords": ["password", "login", "auth", "credential", "brute", "login"],
        "description": "Username and password lists for authentication testing",
    },
}


# ──────────────────────────────────────────────
# PayloadSet - Manages a single payload position
# ──────────────────────────────────────────────


class PayloadSet:
    """
    Represents one payload position (one § marker set).
    Can combine multiple wordlist files + manual payloads + custom variable references.
    Also has optional payload processor, prefix/suffix.
    """

    def __init__(self, set_id: int = 0, name: str = "Payload Set 1"):
        self.set_id = set_id
        self.name = name
        self.manual_payloads: list[str] = []  # Manually entered payloads
        self.wordlist_files: list[str] = []  # Paths to wordlist files
        self.custom_variable_names: list[str] = []  # Reference custom variables by name
        self.processor: PayloadProcessor = RawProcessor()
        self.prefix: str = ""
        self.suffix: str = ""

    def add_wordlist(self, filepath: str):
        if filepath not in self.wordlist_files:
            self.wordlist_files.append(filepath)

    def remove_wordlist(self, filepath: str):
        if filepath in self.wordlist_files:
            self.wordlist_files.remove(filepath)

    def set_manual_payloads(self, payloads: list[str]):
        self.manual_payloads = payloads

    def set_manual_payloads_from_text(self, text: str):
        self.manual_payloads = [p.strip() for p in text.split("\n") if p.strip()]

    def get_manual_payloads_text(self) -> str:
        return "\n".join(self.manual_payloads)

    def resolve_payloads(
        self, variable_registry: dict[str, list[str]] = None
    ) -> list[str]:
        """
        Resolve all payloads for this set, combining wordlist files,
        manual payloads, and expanded custom variables.
        Returns the full list of payload strings (before processing).
        """
        combined: list[str] = []

        # 1. Load wordlist files
        for fpath in self.wordlist_files:
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            combined.append(line)
            except Exception as e:
                logger.warning(f"Could not load wordlist {fpath}: {e}")

        # 2. Add manual payloads
        combined.extend(self.manual_payloads)

        # 3. Expand custom variables
        if variable_registry and self.custom_variable_names:
            for var_name in self.custom_variable_names:
                if var_name in variable_registry:
                    combined.extend(variable_registry[var_name])

        # 4. Remove duplicates (preserve order)
        seen = set()
        unique = []
        for item in combined:
            if item not in seen:
                seen.add(item)
                unique.append(item)

        return unique

    def process_payload(self, payload: str) -> str:
        """Apply processor + prefix + suffix to a raw payload."""
        # Apply prefix/suffix manually
        result = payload
        if self.prefix:
            result = self.prefix + result
        if self.suffix:
            result = result + self.suffix
        # Apply registered processor
        if self.processor:
            result = self.processor.process(result)
        return result

    def to_dict(self) -> dict:
        return {
            "set_id": self.set_id,
            "name": self.name,
            "manual_payloads": self.manual_payloads,
            "wordlist_files": self.wordlist_files,
            "custom_variable_names": self.custom_variable_names,
            "processor_name": self.processor.name if self.processor else "Raw",
            "prefix": self.prefix,
            "suffix": self.suffix,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PayloadSet":
        ps = cls(set_id=data.get("set_id", 0), name=data.get("name", "Payload Set 1"))
        ps.manual_payloads = data.get("manual_payloads", [])
        ps.wordlist_files = data.get("wordlist_files", [])
        ps.custom_variable_names = data.get("custom_variable_names", [])
        ps.processor = get_processor_by_name(data.get("processor_name", "Raw"))
        ps.prefix = data.get("prefix", "")
        ps.suffix = data.get("suffix", "")
        return ps

    def __repr__(self):
        return f"<PayloadSet#{self.set_id} '{self.name}' files={len(self.wordlist_files)} manual={len(self.manual_payloads)} vars={len(self.custom_variable_names)}>"


# ──────────────────────────────────────────────
# CustomVariable - Named variable that generates payload lists
# ──────────────────────────────────────────────


class CustomVariable:
    """
    A user-defined variable that expands to multiple payloads.
    Supports:
    - Static list: ["value1", "value2"]
    - Numeric range: {"type": "range", "start": 0, "end": 100, "step": 1}
    - String templates with substitution: {"type": "template", "template": "user{0}", "from": ["admin", "test"]}
    - File-based: path to a custom file
    - Random strings: {"type": "random", "length": 8, "count": 10}
    """

    def __init__(self, name: str = ""):
        self.name = name
        self._values: list[str] = []
        self._generator_config: dict | None = None

    def set_static_list(self, values: list[str]):
        self._values = values
        self._generator_config = None

    def set_range(self, start: int, end: int, step: int = 1):
        self._generator_config = {
            "type": "range",
            "start": start,
            "end": end,
            "step": step,
        }
        self._values = []

    def set_template(self, template: str, substitutions: list[str]):
        self._generator_config = {
            "type": "template",
            "template": template,
            "substitutions": substitutions,
        }
        self._values = []

    def set_random(
        self,
        length: int,
        count: int,
        charset: str = "abcdefghijklmnopqrstuvwxyz0123456789",
    ):
        self._generator_config = {
            "type": "random",
            "length": length,
            "count": count,
            "charset": charset,
        }
        self._values = []

    def set_file(self, filepath: str):
        self._generator_config = {"type": "file", "filepath": filepath}
        self._values = []

    def get_values(self) -> list[str]:
        """Generate/resolve variable values."""
        if self._values:
            return self._values

        if not self._generator_config:
            return []

        cfg = self._generator_config
        t = cfg.get("type", "")

        if t == "range":
            return [
                str(v) for v in range(cfg["start"], cfg["end"] + 1, cfg.get("step", 1))
            ]
        elif t == "template":
            return [cfg["template"].format(v) for v in cfg.get("substitutions", [])]
        elif t == "random":
            charset = cfg.get("charset", "abcdefghijklmnopqrstuvwxyz0123456789")
            count = cfg.get("count", 10)
            length = cfg.get("length", 8)
            return ["".join(random.choices(charset, k=length)) for _ in range(count)]
        elif t == "file":
            filepath = cfg.get("filepath", "")
            results = []
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            results.append(line)
            except Exception as e:
                logger.warning(f"Could not load variable file {filepath}: {e}")
            return results

        return []

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "values": self._values,
            "generator_config": self._generator_config,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CustomVariable":
        cv = cls(name=data.get("name", ""))
        cv._values = data.get("values", [])
        cv._generator_config = data.get("generator_config")
        return cv

    def __repr__(self):
        if self._generator_config:
            return (
                f"<CustomVar '{self.name}' generator={self._generator_config['type']}>"
            )
        return f"<CustomVar '{self.name}' static={len(self._values)} items>"


# ──────────────────────────────────────────────
# PayloadManager - Orchestrates everything
# ──────────────────────────────────────────────


class PayloadManager:
    """
    Central manager for all payload configuration.
    - Manages multiple PayloadSets
    - Holds CustomVariable registry
    - Provides smart wordlist suggestions based on request analysis
    - Serializes/deserializes entire config to JSON
    """

    def __init__(self):
        self.payload_sets: dict[int, PayloadSet] = {}
        self.custom_variables: dict[str, CustomVariable] = {}

    def get_or_create_set(self, set_id: int, name: str = None) -> PayloadSet:
        if set_id not in self.payload_sets:
            name = name or f"Payload Set {set_id + 1}"
            self.payload_sets[set_id] = PayloadSet(set_id=set_id, name=name)
        return self.payload_sets[set_id]

    def remove_set(self, set_id: int):
        if set_id in self.payload_sets:
            del self.payload_sets[set_id]

    def get_set(self, set_id: int) -> PayloadSet | None:
        return self.payload_sets.get(set_id)

    def add_custom_variable(self, name: str, variable: CustomVariable):
        self.custom_variables[name] = variable

    def remove_custom_variable(self, name: str):
        if name in self.custom_variables:
            del self.custom_variables[name]

    def get_variable(self, name: str) -> CustomVariable | None:
        return self.custom_variables.get(name)

    def resolve_all_payloads(self) -> dict[int, list[str]]:
        """
        Resolve payloads for all sets.
        Returns {set_id: [processed_payload_strings]}
        """
        variable_registry = {
            n: v.get_values() for n, v in self.custom_variables.items()
        }
        result = {}
        for set_id, pset in self.payload_sets.items():
            raw_payloads = pset.resolve_payloads(variable_registry)
            # Process each payload
            processed = [pset.process_payload(p) for p in raw_payloads]
            result[set_id] = processed
        return result

    def get_total_payload_count(self) -> int:
        """Estimate total payloads across all sets (not combining via attack type)."""
        resolved = self.resolve_all_payloads()
        return sum(len(v) for v in resolved.values())

    # ── Smart Wordlist Detection ──

    @staticmethod
    def get_wordlist_options() -> list[dict]:
        """Return all available wordlist categories with metadata."""
        options = []
        for key, info in WORDLIST_REGISTRY.items():
            options.append(
                {
                    "key": key,
                    "label": info["label"],
                    "files": info["files"],
                    "keywords": info["keywords"],
                    "description": info["description"],
                }
            )
        return options

    @staticmethod
    def smart_detect_wordlist(request_text: str) -> list[str]:
        """
        Analyze the request text and suggest relevant wordlist categories.
        Returns list of wordlist category keys ordered by relevance.
        """
        request_lower = request_text.lower()
        scores = {}

        for key, info in WORDLIST_REGISTRY.items():
            score = 0
            for kw in info["keywords"]:
                if kw in request_lower:
                    score += 1
            if score > 0:
                scores[key] = score

        # Sort by score descending
        sorted_keys = sorted(scores.keys(), key=lambda k: scores[k], reverse=True)
        return sorted_keys

    @staticmethod
    def get_wordlist_files_for_category(category_key: str) -> list[str]:
        """Get full paths to wordlist files for a given category."""
        info = WORDLIST_REGISTRY.get(category_key)
        if not info:
            return []
        full_paths = []
        for filename in info["files"]:
            fpath = os.path.join(WORDLIST_DIR, filename)
            if os.path.exists(fpath):
                full_paths.append(fpath)
        return full_paths

    # ── Serialization ──

    def to_dict(self) -> dict:
        return {
            "payload_sets": {str(k): v.to_dict() for k, v in self.payload_sets.items()},
            "custom_variables": {
                k: v.to_dict() for k, v in self.custom_variables.items()
            },
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def from_dict(self, data: dict):
        self.payload_sets = {}
        self.custom_variables = {}
        for set_id_str, set_data in data.get("payload_sets", {}).items():
            pset = PayloadSet.from_dict(set_data)
            self.payload_sets[pset.set_id] = pset
        for var_name, var_data in data.get("custom_variables", {}).items():
            self.custom_variables[var_name] = CustomVariable.from_dict(var_data)

    def from_json(self, json_str: str):
        data = json.loads(json_str)
        self.from_dict(data)
