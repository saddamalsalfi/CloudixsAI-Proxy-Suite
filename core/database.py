"""
CloudixsAI Proxy Suite - Database Engine
Handles persistent storage of proxy history, scan results, and project data.
Uses SQLite for fast local storage.
"""

import sqlite3
import os
import json
import threading
from datetime import datetime
from contextlib import contextmanager
from core.ai_env import (
    get_ai_provider_configs,
    merge_legacy_ai_records,
    normalize_model_id,
    update_ai_provider_config,
)
from core.prompt_presets import BUILTIN_PROMPT_PRESETS


class DatabaseManager:
    """Manages all database operations for the security suite.

    Thread-safe: uses a reentrant lock for all write operations.
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = os.path.join(
                os.path.dirname(os.path.dirname(__file__)),
                "data",
                "cloudixsai_proxy.db",
            )
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.db_path = db_path
        self._lock = threading.RLock()  # Reentrant lock for thread safety
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._create_tables()
        self._normalize_ai_model_ids()
        self._migrate_legacy_ai_tables_to_env()

    @contextmanager
    def _write_lock(self):
        """Context manager for thread-safe write operations."""
        self._lock.acquire()
        try:
            yield
        finally:
            self._lock.release()

    def _create_tables(self):
        """Create all required database tables."""
        cursor = self.conn.cursor()

        # Proxy history table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS proxy_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                method TEXT NOT NULL,
                scheme TEXT DEFAULT 'http',
                host TEXT NOT NULL,
                port INTEGER DEFAULT 80,
                path TEXT NOT NULL,
                query_string TEXT DEFAULT '',
                request_headers TEXT DEFAULT '',
                request_body TEXT DEFAULT '',
                status_code INTEGER DEFAULT 0,
                response_headers TEXT DEFAULT '',
                response_body TEXT DEFAULT '',
                content_length INTEGER DEFAULT 0,
                mime_type TEXT DEFAULT '',
                is_intercepted INTEGER DEFAULT 0,
                notes TEXT DEFAULT '',
                color_tag TEXT DEFAULT ''
            )
        """)

        # Scan results table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                target_url TEXT NOT NULL,
                vulnerability_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT DEFAULT 'Tentative',
                description TEXT DEFAULT '',
                evidence TEXT DEFAULT '',
                remediation TEXT DEFAULT '',
                request_id INTEGER,
                FOREIGN KEY (request_id) REFERENCES proxy_history(id)
            )
        """)

        # Target scope table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS target_scope (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                protocol TEXT DEFAULT 'Any',
                host TEXT NOT NULL,
                port TEXT DEFAULT '',
                file_path TEXT DEFAULT '',
                is_included INTEGER DEFAULT 1
            )
        """)

        # Recon data table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scope_recon (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                info_type TEXT NOT NULL,
                content TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Intruder payloads results
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS intruder_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_name TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload TEXT NOT NULL,
                status_code INTEGER DEFAULT 0,
                response_length INTEGER DEFAULT 0,
                response_time_ms INTEGER DEFAULT 0,
                error TEXT DEFAULT ''
            )
        """)

        # Proxy Whitelist table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS proxy_whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_type TEXT NOT NULL,
                rule_val TEXT NOT NULL,
                UNIQUE(rule_type, rule_val)
            )
        """)

        # User Settings table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        # Session Rules table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS session_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                enabled INTEGER DEFAULT 1,
                extract_regex TEXT NOT NULL,
                inject_target TEXT NOT NULL,
                target_name TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ai_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ai_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(session_id) REFERENCES ai_sessions(id) ON DELETE CASCADE
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ai_models (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_id TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                is_enabled BOOLEAN DEFAULT 1,
                is_working BOOLEAN DEFAULT 0
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS prompt_presets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                preset_key TEXT UNIQUE NOT NULL,
                module_name TEXT NOT NULL,
                preset_kind TEXT NOT NULL,
                title_en TEXT NOT NULL,
                title_ar TEXT NOT NULL,
                content_en TEXT NOT NULL,
                content_ar TEXT NOT NULL,
                tags TEXT DEFAULT '[]',
                sort_order INTEGER DEFAULT 0,
                is_builtin INTEGER DEFAULT 0,
                is_enabled INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        self.conn.commit()
        self._seed_default_ai_models()
        self._seed_default_prompt_presets()

    def _seed_default_ai_models(self):
        """Seed the database with AI models if missing."""
        cursor = self.conn.cursor()
        default_models = [
            ("gpt-4o", "GPT-4o (OpenAI)"),
            ("gpt-4-turbo", "GPT-4 Turbo (OpenAI)"),
            ("gpt-3.5-turbo", "GPT-3.5 Turbo (OpenAI)"),
            ("anthropic/claude-3-opus-20240229", "Claude 3 Opus (Anthropic)"),
            ("anthropic/claude-3-sonnet-20240229", "Claude 3 Sonnet (Anthropic)"),
            ("gemini/gemini-1.5-pro", "Gemini 1.5 Pro (Google)"),
            ("gemini/gemini-1.5-flash", "Gemini 1.5 Flash (Google)"),
            ("groq/llama3-70b-8192", "LLaMA3 70B (Groq)"),
            ("together_ai/meta-llama/Llama-3-70b-chat-hf", "LLaMA3 70B (Together)"),
            ("deepseek/deepseek-chat", "DeepSeek Chat"),
            ("zai_glm/glm-4.5", "GLM-4.5 (ZAI GLM)"),
            ("ollama/llama3", "LLaMA3 (Ollama Local)"),
        ]

        for m in default_models:
            cursor.execute("SELECT id FROM ai_models WHERE model_id=?", (m[0],))
            if not cursor.fetchone():
                cursor.execute(
                    "INSERT INTO ai_models (model_id, display_name, is_enabled, is_working) VALUES (?, ?, 1, 0)",
                    m,
                )

        self.conn.commit()

    def _table_exists(self, table_name):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            (table_name,),
        )
        return cursor.fetchone() is not None

    def _seed_default_prompt_presets(self):
        cursor = self.conn.cursor()
        for preset in BUILTIN_PROMPT_PRESETS:
            cursor.execute(
                """
                INSERT OR IGNORE INTO prompt_presets (
                    preset_key, module_name, preset_kind,
                    title_en, title_ar, content_en, content_ar,
                    tags, sort_order, is_builtin, is_enabled
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)
                """,
                (
                    preset["preset_key"],
                    preset["module_name"],
                    preset["preset_kind"],
                    preset["title_en"],
                    preset["title_ar"],
                    preset["content_en"],
                    preset["content_ar"],
                    json.dumps(preset.get("tags", []), ensure_ascii=False),
                    preset.get("sort_order", 0),
                ),
            )
        self.conn.commit()

    @staticmethod
    def _parse_prompt_tags(raw_tags):
        if not raw_tags:
            return []
        if isinstance(raw_tags, list):
            return raw_tags
        try:
            return json.loads(raw_tags)
        except json.JSONDecodeError:
            return []

    def _serialize_prompt_preset(self, row, language_code=None):
        language_code = language_code or self.get_setting("language", "en")
        title_field = "title_ar" if language_code == "ar" else "title_en"
        content_field = "content_ar" if language_code == "ar" else "content_en"

        return {
            "id": row["id"],
            "preset_key": row["preset_key"],
            "module_name": row["module_name"],
            "preset_kind": row["preset_kind"],
            "title_en": row["title_en"],
            "title_ar": row["title_ar"],
            "content_en": row["content_en"],
            "content_ar": row["content_ar"],
            "display_title": row[title_field],
            "display_content": row[content_field],
            "language_code": language_code,
            "tags": self._parse_prompt_tags(row["tags"]),
            "sort_order": row["sort_order"],
            "is_builtin": bool(row["is_builtin"]),
            "is_enabled": bool(row["is_enabled"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _normalize_ai_model_ids(self):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, model_id, display_name, is_enabled, is_working FROM ai_models"
        )
        rows = cursor.fetchall()

        for row in rows:
            raw_model_id = row["model_id"]
            normalized_model_id = normalize_model_id(raw_model_id)
            if normalized_model_id == raw_model_id:
                continue

            cursor.execute(
                "SELECT id FROM ai_models WHERE model_id=?", (normalized_model_id,)
            )
            existing = cursor.fetchone()
            if existing:
                cursor.execute("DELETE FROM ai_models WHERE id=?", (row["id"],))
                continue

            cursor.execute(
                "UPDATE ai_models SET model_id=?, display_name=? WHERE id=?",
                (normalized_model_id, row["display_name"], row["id"]),
            )

        self.conn.commit()

    def _migrate_legacy_ai_tables_to_env(self):
        legacy_records = []
        cursor = self.conn.cursor()

        if self._table_exists("ai_keys"):
            cursor.execute("SELECT provider_name, api_key, base_url FROM ai_keys")
            legacy_records.extend([dict(row) for row in cursor.fetchall()])

        if self._table_exists("ai_providers"):
            cursor.execute(
                "SELECT name AS provider_name, api_key, base_url FROM ai_providers"
            )
            legacy_records.extend([dict(row) for row in cursor.fetchall()])

        merge_legacy_ai_records(legacy_records)

        cursor.execute("DROP TABLE IF EXISTS ai_keys")
        cursor.execute("DROP TABLE IF EXISTS ai_providers")
        self.conn.commit()

    # ─────────────────────────── Proxy History ───────────────────────────

    def add_proxy_entry(
        self,
        method,
        scheme,
        host,
        port,
        path,
        query_string="",
        request_headers="",
        request_body="",
        status_code=0,
        response_headers="",
        response_body="",
        content_length=0,
        mime_type="",
        is_intercepted=0,
    ):
        """Add a new entry to proxy history."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO proxy_history 
            (timestamp, method, scheme, host, port, path, query_string,
             request_headers, request_body, status_code, response_headers,
             response_body, content_length, mime_type, is_intercepted)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                datetime.now().isoformat(),
                method,
                scheme,
                host,
                port,
                path,
                query_string,
                request_headers,
                request_body,
                status_code,
                response_headers,
                response_body,
                content_length,
                mime_type,
                is_intercepted,
            ),
        )
        self.conn.commit()
        return cursor.lastrowid

    def get_all_proxy_history(self):
        """Retrieve all proxy history entries."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM proxy_history ORDER BY id DESC")
        return cursor.fetchall()

    def get_proxy_entry(self, entry_id):
        """Retrieve a specific proxy history entry."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM proxy_history WHERE id = ?", (entry_id,))
        return cursor.fetchone()

    def clear_proxy_history(self):
        """Clear all proxy history."""
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM proxy_history")
        self.conn.commit()

    # ─────────────────────────── Scan Results ───────────────────────────

    def add_scan_result(
        self,
        target_url,
        vuln_type,
        severity,
        confidence="Tentative",
        description="",
        evidence="",
        remediation="",
        request_id=None,
    ):
        """Add a new scan finding."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO scan_results
            (timestamp, target_url, vulnerability_type, severity, confidence,
             description, evidence, remediation, request_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                datetime.now().isoformat(),
                target_url,
                vuln_type,
                severity,
                confidence,
                description,
                evidence,
                remediation,
                request_id,
            ),
        )
        self.conn.commit()
        return cursor.lastrowid

    def get_all_scan_results(self):
        """Retrieve all scan results."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM scan_results ORDER BY id DESC")
        return cursor.fetchall()

    def clear_scan_results(self):
        """Clear all scan results."""
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM scan_results")
        self.conn.commit()

    # ─────────────────────────── Target Scope ───────────────────────────

    def add_scope_entry(
        self, host, protocol="Any", port="", file_path="", is_included=1
    ):
        """Add a target to scope."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO target_scope (protocol, host, port, file_path, is_included)
            VALUES (?, ?, ?, ?, ?)
        """,
            (protocol, host, port, file_path, is_included),
        )
        self.conn.commit()
        return cursor.lastrowid

    def get_scope(self):
        """Retrieve all scope entries."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM target_scope")
        return cursor.fetchall()

    def remove_scope_entry(self, entry_id):
        """Remove a scope entry."""
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM target_scope WHERE id = ?", (entry_id,))
        self.conn.commit()

    # ─────────────────────────── Intruder Results ───────────────────────────

    def add_intruder_result(
        self,
        session_name,
        payload,
        status_code=0,
        response_length=0,
        response_time_ms=0,
        error="",
    ):
        """Add an intruder result."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO intruder_results
            (session_name, timestamp, payload, status_code, response_length, response_time_ms, error)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
            (
                session_name,
                datetime.now().isoformat(),
                payload,
                status_code,
                response_length,
                response_time_ms,
                error,
            ),
        )
        self.conn.commit()
        return cursor.lastrowid

    def get_intruder_results(self, session_name):
        """Retrieve intruder results for a session."""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM intruder_results WHERE session_name = ? ORDER BY id DESC",
            (session_name,),
        )
        return cursor.fetchall()

    # ─────────────────────────── Proxy Whitelist ───────────────────────────

    def get_proxy_whitelist(self):
        cursor = self.conn.cursor()
        cursor.execute("SELECT rule_type, rule_val FROM proxy_whitelist")
        return [(row["rule_type"], row["rule_val"]) for row in cursor.fetchall()]

    def add_proxy_whitelist_rule(self, rule_type, rule_val):
        cursor = self.conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO proxy_whitelist (rule_type, rule_val) VALUES (?, ?)",
            (rule_type, rule_val),
        )
        self.conn.commit()

    def remove_proxy_whitelist_rule(self, rule_type, rule_val):
        cursor = self.conn.cursor()
        cursor.execute(
            "DELETE FROM proxy_whitelist WHERE rule_type = ? AND rule_val = ?",
            (rule_type, rule_val),
        )
        self.conn.commit()

    def clear_proxy_whitelist(self):
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM proxy_whitelist")
        self.conn.commit()

    # --- Session Rules Operations ---
    def get_session_rules(self):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, name, enabled, extract_regex, inject_target, target_name FROM session_rules ORDER BY id ASC"
        )
        return [dict(r) for r in cursor.fetchall()]

    def add_session_rule(
        self, name, enabled, extract_regex, inject_target, target_name
    ):
        cursor = self.conn.cursor()
        cursor.execute(
            "INSERT INTO session_rules (name, enabled, extract_regex, inject_target, target_name) VALUES (?, ?, ?, ?, ?)",
            (name, 1 if enabled else 0, extract_regex, inject_target, target_name),
        )
        self.conn.commit()
        return cursor.lastrowid

    def update_session_rule(
        self, rule_id, name, enabled, extract_regex, inject_target, target_name
    ):
        cursor = self.conn.cursor()
        cursor.execute(
            """
            UPDATE session_rules 
            SET name=?, enabled=?, extract_regex=?, inject_target=?, target_name=? 
            WHERE id=?
        """,
            (
                name,
                1 if enabled else 0,
                extract_regex,
                inject_target,
                target_name,
                rule_id,
            ),
        )
        self.conn.commit()

    # ─────────────────────────── AI Integration ───────────────────────────

    def get_ai_keys(self):
        return get_ai_provider_configs()

    def update_ai_key(self, key_id, api_key, base_url="", api_key_id=""):
        update_ai_provider_config(key_id, api_key, base_url, api_key_id=api_key_id)

    def get_ai_models(self):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, model_id, display_name, is_enabled, is_working FROM ai_models ORDER BY model_id"
        )
        return [
            {
                "id": r[0],
                "model_id": r[1],
                "display_name": r[2],
                "is_enabled": bool(r[3]),
                "is_working": bool(r[4]),
            }
            for r in cursor.fetchall()
        ]

    def add_ai_model(self, model_id, display_name):
        model_id = normalize_model_id(model_id)
        cursor = self.conn.cursor()
        cursor.execute(
            "INSERT INTO ai_models (model_id, display_name, is_enabled, is_working) VALUES (?, ?, 1, 0)",
            (model_id, display_name),
        )
        self.conn.commit()
        return cursor.lastrowid

    def add_ai_models_bulk(self, models_to_add):
        """Adds a list of (model_id, display_name) tuples if they don't exist, disabled by default."""
        cursor = self.conn.cursor()
        normalized_models = [
            (normalize_model_id(model_id), display_name)
            for model_id, display_name in models_to_add
        ]
        cursor.executemany(
            "INSERT OR IGNORE INTO ai_models (model_id, display_name, is_enabled, is_working) VALUES (?, ?, 0, 0)",
            normalized_models,
        )
        self.conn.commit()

    def update_ai_model_status(self, model_id_pk, is_enabled=None, is_working=None):
        cursor = self.conn.cursor()
        if is_enabled is not None:
            cursor.execute(
                "UPDATE ai_models SET is_enabled=? WHERE id=?",
                (1 if is_enabled else 0, model_id_pk),
            )
        if is_working is not None:
            cursor.execute(
                "UPDATE ai_models SET is_working=? WHERE id=?",
                (1 if is_working else 0, model_id_pk),
            )
        self.conn.commit()

    def delete_ai_model(self, model_id_pk):
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM ai_models WHERE id=?", (model_id_pk,))
        self.conn.commit()

    def get_ai_sessions(self):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, title, created_at, updated_at FROM ai_sessions ORDER BY updated_at DESC"
        )
        return [
            {"id": r[0], "title": r[1], "created_at": r[2], "updated_at": r[3]}
            for r in cursor.fetchall()
        ]

    def create_ai_session(self, title):
        cursor = self.conn.cursor()
        cursor.execute("INSERT INTO ai_sessions (title) VALUES (?)", (title,))
        self.conn.commit()
        return cursor.lastrowid

    def delete_ai_session(self, session_id):
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM ai_sessions WHERE id=?", (session_id,))
        cursor.execute("DELETE FROM ai_messages WHERE session_id=?", (session_id,))
        self.conn.commit()

    def get_ai_messages(self, session_id):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, role, content, timestamp FROM ai_messages WHERE session_id=? ORDER BY id ASC",
            (session_id,),
        )
        return [
            {"id": r[0], "role": r[1], "content": r[2], "timestamp": r[3]}
            for r in cursor.fetchall()
        ]

    def add_ai_message(self, session_id, role, content):
        cursor = self.conn.cursor()
        cursor.execute(
            "INSERT INTO ai_messages (session_id, role, content) VALUES (?, ?, ?)",
            (session_id, role, content),
        )
        cursor.execute(
            "UPDATE ai_sessions SET updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (session_id,),
        )
        self.conn.commit()

    def delete_session_rule(self, rule_id):
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM session_rules WHERE id=?", (rule_id,))
        self.conn.commit()

    # ─────────────────────────── Prompt Presets Library ───────────────────────────

    def get_prompt_presets(
        self, module_name=None, preset_kind=None, language_code=None, enabled_only=True
    ):
        cursor = self.conn.cursor()
        query = "SELECT * FROM prompt_presets WHERE 1=1"
        params = []

        if module_name:
            query += " AND module_name = ?"
            params.append(module_name)
        if preset_kind:
            query += " AND preset_kind = ?"
            params.append(preset_kind)
        if enabled_only:
            query += " AND is_enabled = 1"

        query += " ORDER BY module_name ASC, preset_kind ASC, sort_order ASC, id ASC"
        cursor.execute(query, params)
        return [
            self._serialize_prompt_preset(row, language_code)
            for row in cursor.fetchall()
        ]

    def get_prompt_preset_by_key(self, preset_key, language_code=None):
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM prompt_presets WHERE preset_key = ?", (preset_key,)
        )
        row = cursor.fetchone()
        return self._serialize_prompt_preset(row, language_code) if row else None

    def add_prompt_preset(
        self,
        preset_key,
        module_name,
        preset_kind,
        title_en,
        title_ar,
        content_en,
        content_ar,
        tags=None,
        sort_order=0,
        is_builtin=False,
        is_enabled=True,
    ):
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO prompt_presets (
                preset_key, module_name, preset_kind,
                title_en, title_ar, content_en, content_ar,
                tags, sort_order, is_builtin, is_enabled, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """,
            (
                preset_key,
                module_name,
                preset_kind,
                title_en,
                title_ar,
                content_en,
                content_ar,
                json.dumps(tags or [], ensure_ascii=False),
                sort_order,
                1 if is_builtin else 0,
                1 if is_enabled else 0,
            ),
        )
        self.conn.commit()
        return cursor.lastrowid

    def update_prompt_preset(self, preset_id, **fields):
        if not fields:
            return False

        allowed_fields = {
            "preset_key",
            "module_name",
            "preset_kind",
            "title_en",
            "title_ar",
            "content_en",
            "content_ar",
            "tags",
            "sort_order",
            "is_builtin",
            "is_enabled",
        }
        updates = []
        params = []

        for key, value in fields.items():
            if key not in allowed_fields:
                continue
            if key == "tags":
                value = json.dumps(value or [], ensure_ascii=False)
            if key in {"is_builtin", "is_enabled"}:
                value = 1 if value else 0
            updates.append(f"{key} = ?")
            params.append(value)

        if not updates:
            return False

        updates.append("updated_at = CURRENT_TIMESTAMP")
        params.append(preset_id)

        cursor = self.conn.cursor()
        cursor.execute(
            f"UPDATE prompt_presets SET {', '.join(updates)} WHERE id = ?",
            params,
        )
        self.conn.commit()
        return cursor.rowcount > 0

    def delete_prompt_preset(self, preset_id):
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM prompt_presets WHERE id = ?", (preset_id,))
        self.conn.commit()
        return cursor.rowcount > 0

    # ─────────────────────────── User Settings ───────────────────────────

    def get_setting(self, key, default=None):
        cursor = self.conn.cursor()
        cursor.execute("SELECT value FROM user_settings WHERE key = ?", (key,))
        row = cursor.fetchone()
        return row["value"] if row else default

    def set_setting(self, key, value):
        cursor = self.conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO user_settings (key, value) VALUES (?, ?)",
            (key, str(value)),
        )
        self.conn.commit()

    def close(self):
        """Close the database connection."""
        self.conn.close()
