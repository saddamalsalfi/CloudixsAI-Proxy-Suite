from core.ai_env import (
    detect_model_provider,
    format_ai_provider_error,
    get_ai_provider_configs,
    get_model_provider_overrides,
    load_env_map,
    normalize_model_id,
    update_ai_provider_config,
)


def test_load_env_map_parses_values(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENAI_API_KEY=test-key\nQWEN_API_BASE=https://example.com\n", encoding="utf-8"
    )

    env_map = load_env_map(str(env_file))
    assert env_map["OPENAI_API_KEY"] == "test-key"
    assert env_map["QWEN_API_BASE"] == "https://example.com"


def test_get_ai_provider_configs_reads_env_backed_values(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENAI_API_KEY=openai-key\nOPENROUTER_API_KEY=openrouter-key\nOPENROUTER_API_BASE=https://openrouter.ai/api/v1\nZAI_GLM_API_KEY_ID=glm-id\nZAI_GLM_API_KEY=glm-key\nZAI_GLM_API_BASE=https://glm.example.com\n",
        encoding="utf-8",
    )

    providers = get_ai_provider_configs(str(env_file))
    openai = next(p for p in providers if p["provider_name"] == "OpenAI")
    openrouter = next(p for p in providers if p["provider_name"] == "OpenRouter")
    glm = next(p for p in providers if p["provider_name"] == "ZAI GLM")

    assert openai["api_key"] == "openai-key"
    assert openrouter["api_key"] == "openrouter-key"
    assert openrouter["base_url"] == "https://openrouter.ai/api/v1"
    assert glm["api_key_id"] == "glm-id"
    assert glm["api_key"] == "glm-key"
    assert glm["base_url"] == "https://glm.example.com"


def test_update_ai_provider_config_writes_back_to_env(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("# test\nOPENAI_API_KEY=old\n", encoding="utf-8")

    update_ai_provider_config(1, "new-key", "", env_path=str(env_file))
    update_ai_provider_config(
        11,
        "glm-secret",
        "https://api.z.ai/api/paas/v4",
        api_key_id="glm-id",
        env_path=str(env_file),
    )

    content = env_file.read_text(encoding="utf-8")
    assert "OPENAI_API_KEY=new-key" in content
    assert "ZAI_GLM_API_KEY_ID=glm-id" in content
    assert "ZAI_GLM_API_KEY=glm-secret" in content
    assert "ZAI_GLM_API_BASE=https://api.z.ai/api/paas/v4" in content


def test_get_ai_provider_configs_uses_new_zai_default_base_url(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_API_KEY=openai-key\n", encoding="utf-8")

    providers = get_ai_provider_configs(str(env_file))
    glm = next(p for p in providers if p["provider_name"] == "ZAI GLM")

    assert glm["default_base_url"] == "https://api.z.ai/api/paas/v4"
    assert glm["base_url"] == "https://api.z.ai/api/paas/v4"


def test_get_ai_provider_configs_uses_openrouter_default_base_url(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_API_KEY=openai-key\n", encoding="utf-8")

    providers = get_ai_provider_configs(str(env_file))
    openrouter = next(p for p in providers if p["provider_name"] == "OpenRouter")

    assert openrouter["default_base_url"] == "https://openrouter.ai/api/v1"
    assert openrouter["base_url"] == "https://openrouter.ai/api/v1"


def test_get_ai_provider_configs_uses_gemini_default_base_url(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("GEMINI_API_KEY=gemini-key\n", encoding="utf-8")

    providers = get_ai_provider_configs(str(env_file))
    gemini = next(p for p in providers if p["provider_name"] == "Google Gemini")

    assert (
        gemini["default_base_url"]
        == "https://generativelanguage.googleapis.com/v1beta/openai/"
    )
    assert (
        gemini["base_url"] == "https://generativelanguage.googleapis.com/v1beta/openai/"
    )


def test_get_model_provider_overrides_supports_zai_aliases(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "ZAI_GLM_API_KEY=glm-key\nZAI_GLM_API_BASE=https://glm.example.com\n",
        encoding="utf-8",
    )
    providers = get_ai_provider_configs(str(env_file))

    override = get_model_provider_overrides("zai/glm-4.5", providers)
    assert override["model"] == "openai/glm-4.5"
    assert override["api_key"] == "glm-key"
    assert override["api_base"] == "https://glm.example.com"


def test_get_model_provider_overrides_supports_gemini_openai_compatible_endpoint(
    tmp_path,
):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "GEMINI_API_KEY=gemini-key\nGEMINI_API_BASE=https://generativelanguage.googleapis.com/v1beta/openai/\n",
        encoding="utf-8",
    )
    providers = get_ai_provider_configs(str(env_file))

    override = get_model_provider_overrides("gemini/gemini-2.5-pro", providers)
    assert override["model"] == "openai/gemini-2.5-pro"
    assert override["api_key"] == "gemini-key"
    assert (
        override["api_base"]
        == "https://generativelanguage.googleapis.com/v1beta/openai/"
    )


def test_get_model_provider_overrides_supports_bare_gemini_ids(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "GEMINI_API_KEY=gemini-key\nGEMINI_API_BASE=https://generativelanguage.googleapis.com/v1beta/openai/\n",
        encoding="utf-8",
    )
    providers = get_ai_provider_configs(str(env_file))

    override = get_model_provider_overrides("gemini-2.5-flash", providers)
    assert override["model"] == "openai/gemini-2.5-flash"
    assert override["api_key"] == "gemini-key"
    assert (
        override["api_base"]
        == "https://generativelanguage.googleapis.com/v1beta/openai/"
    )


def test_detect_model_provider_handles_openrouter_and_openai_ids():
    assert detect_model_provider("openrouter/openai/gpt-5") == "OpenRouter"
    assert detect_model_provider("gpt-5") == "OpenAI"


def test_normalize_model_id_handles_bare_gemini_ids():
    assert normalize_model_id("gemini-2.5-flash") == "gemini/gemini-2.5-flash"
    assert normalize_model_id("gemini/gemini-2.5-flash") == "gemini/gemini-2.5-flash"


def test_format_ai_provider_error_explains_zai_quota_issue():
    text = format_ai_provider_error(
        "RateLimitError: OpenAIException - 余额不足或无可用资源包,请充值。",
        model_id="zai/glm-4.5",
    )
    assert "no available balance or resource package" in text
    assert "Provider message" in text


def test_format_ai_provider_error_explains_openai_quota_and_openrouter_hint(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENROUTER_API_KEY=openrouter-key\nOPENROUTER_API_BASE=https://openrouter.ai/api/v1\n",
        encoding="utf-8",
    )
    providers = get_ai_provider_configs(str(env_file))

    text = format_ai_provider_error(
        "RateLimitError: OpenAIException - You exceeded your current quota, please check your plan and billing details.",
        model_id="gpt-5",
        keys=providers,
    )

    assert "OpenAI rejected the request" in text
    assert "openrouter/openai/gpt-5" in text
    assert "ZAI GLM accepted the request" not in text


def test_format_ai_provider_error_explains_missing_gemini_google_sdk():
    text = format_ai_provider_error(
        "litellm.APIConnectionError: Google Cloud SDK not found. Install it with: pip install 'litellm[google]' or pip install google-cloud-aiplatform\nModuleNotFoundError: No module named 'google'",
        model_id="gemini/gemini-2.5-pro",
    )

    assert "OpenAI-compatible Gemini endpoint" in text
    assert "gemini/gemini-2.5-flash" in text
    assert "Provider message" in text
