from core.database import DatabaseManager
from core.recon_engine import ReconEngine


def test_database_creates_scope_recon_table(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        tables = {
            row[0]
            for row in db.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "scope_recon" in tables
    finally:
        db.close()


def test_recon_engine_can_store_and_load_recon_info(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        engine = ReconEngine(db)
        engine._save_and_emit("example.com", "IP", "127.0.0.1")

        rows = engine.get_saved_recon("example.com")
        assert len(rows) == 1
        assert rows[0]["info_type"] == "IP"
        assert rows[0]["content"] == "127.0.0.1"
    finally:
        db.close()


def test_database_migrates_and_drops_legacy_ai_tables(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("# test env\n", encoding="utf-8")
    monkeypatch.setenv("CLOUDIXSAI_PROXY_ENV_FILE", str(env_file))

    db_path = tmp_path / "cloudixsai_proxy.db"

    import sqlite3

    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE ai_keys (provider_name TEXT, env_var_name TEXT, api_key TEXT, base_url TEXT)"
    )
    conn.execute(
        "INSERT INTO ai_keys VALUES (?, ?, ?, ?)",
        ("OpenAI", "OPENAI_API_KEY", "legacy-openai", ""),
    )
    conn.execute(
        "CREATE TABLE ai_providers (name TEXT, api_key TEXT, model_name TEXT, base_url TEXT, is_active INTEGER)"
    )
    conn.execute(
        "INSERT INTO ai_providers VALUES (?, ?, ?, ?, ?)",
        ("ZAI GLM", "legacy-glm", "glm-4.5", "https://glm.example.com", 1),
    )
    conn.commit()
    conn.close()

    db = DatabaseManager(str(db_path))
    try:
        tables = {
            row[0]
            for row in db.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "ai_keys" not in tables
        assert "ai_providers" not in tables

        env_content = env_file.read_text(encoding="utf-8")
        assert "OPENAI_API_KEY=legacy-openai" in env_content
        assert "ZAI_GLM_API_KEY=legacy-glm" in env_content
        assert "ZAI_GLM_API_BASE=https://glm.example.com" in env_content
    finally:
        db.close()


def test_database_normalizes_bare_gemini_model_ids(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        db.add_ai_model("gemini-2.5-flash", "Gemini 2.5 Flash")

        rows = db.get_ai_models()
        assert any(row["model_id"] == "gemini/gemini-2.5-flash" for row in rows)
        assert not any(row["model_id"] == "gemini-2.5-flash" for row in rows)
    finally:
        db.close()


def test_database_seeds_bilingual_prompt_presets_and_localizes_display(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        presets = db.get_prompt_presets(
            module_name="proxy", preset_kind="command", language_code="ar"
        )
        assert presets

        proxy_preset = next(
            p for p in presets if p["preset_key"] == "proxy_latest_requests_triage"
        )
        assert proxy_preset["display_title"] == "فرز أحدث طلبات البروكسي"
        assert "سجل البروكسي" in proxy_preset["display_content"]
        assert proxy_preset["is_builtin"] is True
        assert "proxy" in proxy_preset["tags"]
    finally:
        db.close()


def test_database_supports_prompt_preset_crud(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        preset_id = db.add_prompt_preset(
            preset_key="custom_decoder_helper",
            module_name="decoder",
            preset_kind="prompt",
            title_en="Custom decoder helper",
            title_ar="مساعد فك ترميز مخصص",
            content_en="Decode this suspicious value step by step.",
            content_ar="افكك هذه القيمة المشبوهة خطوة بخطوة.",
            tags=["custom", "decoder"],
            sort_order=999,
        )

        preset = db.get_prompt_preset_by_key(
            "custom_decoder_helper", language_code="en"
        )
        assert preset["id"] == preset_id
        assert preset["display_title"] == "Custom decoder helper"

        updated = db.update_prompt_preset(
            preset_id, title_en="Updated decoder helper", is_enabled=False
        )
        assert updated is True

        disabled_preset = db.get_prompt_preset_by_key(
            "custom_decoder_helper", language_code="en"
        )
        assert disabled_preset["title_en"] == "Updated decoder helper"
        assert disabled_preset["is_enabled"] is False

        visible_presets = db.get_prompt_presets(
            module_name="decoder", enabled_only=True
        )
        assert all(p["preset_key"] != "custom_decoder_helper" for p in visible_presets)

        deleted = db.delete_prompt_preset(preset_id)
        assert deleted is True
        assert db.get_prompt_preset_by_key("custom_decoder_helper") is None
    finally:
        db.close()


def test_recon_engine_saved_results_are_newest_first(tmp_path):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        engine = ReconEngine(db)
        engine._save_and_emit("example.com", "IP", "127.0.0.1")
        engine._save_and_emit("example.com", "WHOIS", "whois-data")

        rows = engine.get_saved_recon("example.com")
        assert rows[0][0] == "WHOIS"
        assert rows[1][0] == "IP"
    finally:
        db.close()
