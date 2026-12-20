"""Environment-backed AI provider configuration helpers."""

from __future__ import annotations

import os
import re
from typing import Any

PROVIDER_SPECS = [
    {
        "provider_name": "OpenAI",
        "api_key_env": "OPENAI_API_KEY",
        "base_url_env": "OPENAI_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Anthropic",
        "api_key_env": "ANTHROPIC_API_KEY",
        "base_url_env": "ANTHROPIC_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Google Gemini",
        "api_key_env": "GEMINI_API_KEY",
        "base_url_env": "GEMINI_API_BASE",
        "default_base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
    },
    {
        "provider_name": "Groq",
        "api_key_env": "GROQ_API_KEY",
        "base_url_env": "GROQ_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Together AI",
        "api_key_env": "TOGETHERAI_API_KEY",
        "base_url_env": "TOGETHERAI_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "DeepSeek",
        "api_key_env": "DEEPSEEK_API_KEY",
        "base_url_env": "DEEPSEEK_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Cohere",
        "api_key_env": "COHERE_API_KEY",
        "base_url_env": "COHERE_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Perplexity",
        "api_key_env": "PERPLEXITY_API_KEY",
        "base_url_env": "PERPLEXITY_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Mistral",
        "api_key_env": "MISTRAL_API_KEY",
        "base_url_env": "MISTRAL_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "Qwen (Alibaba)",
        "api_key_env": "QWEN_API_KEY",
        "base_url_env": "QWEN_API_BASE",
        "default_base_url": "",
    },
    {
        "provider_name": "ZAI GLM",
        "api_key_id_env": "ZAI_GLM_API_KEY_ID",
        "api_key_env": "ZAI_GLM_API_KEY",
        "base_url_env": "ZAI_GLM_API_BASE",
        "default_base_url": "https://api.z.ai/api/paas/v4",
    },
    {
        "provider_name": "Ollama",
        "api_key_env": "",
        "base_url_env": "OLLAMA_API_BASE",
        "default_base_url": "http://localhost:11434",
    },
    {
        "provider_name": "OpenRouter",
        "api_key_env": "OPENROUTER_API_KEY",
        "base_url_env": "OPENROUTER_API_BASE",
        "default_base_url": "https://openrouter.ai/api/v1",
    },
]


def _provider_spec_by_name(
    provider_name: str,
) -> tuple[int, dict[str, Any]] | tuple[None, None]:
    for idx, spec in enumerate(PROVIDER_SPECS, start=1):
        if spec["provider_name"] == provider_name:
            return idx, spec
    return None, None


def get_env_file_path() -> str:
    custom = os.getenv("CLOUDIXSAI_PROXY_ENV_FILE")
    if custom:
        return custom
    return os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env")


def _normalize_value(value: str) -> str:
    value = (value or "").strip()
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        value = value[1:-1]
    if re.match(r"^your_[a-z0-9_]+_here$", value, re.IGNORECASE):
        return ""
    return value


def load_env_map(env_path: str | None = None) -> dict[str, str]:
    env_path = env_path or get_env_file_path()
    env_map: dict[str, str] = {}
    if not os.path.exists(env_path):
        return env_map

    with open(env_path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            env_map[key.strip()] = _normalize_value(value)
    return env_map


def _write_env_updates(updates: dict[str, str], env_path: str | None = None) -> None:
    env_path = env_path or get_env_file_path()
    existing_lines: list[str] = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            existing_lines = f.readlines()

    seen_keys = set()
    new_lines: list[str] = []
    for line in existing_lines:
        if "=" in line and not line.lstrip().startswith("#"):
            key = line.split("=", 1)[0].strip()
            if key in updates:
                new_lines.append(f"{key}={updates[key]}\n")
                seen_keys.add(key)
                continue
        new_lines.append(line)

    if new_lines and new_lines[-1] and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"

    missing = [key for key in updates if key not in seen_keys]
    if missing and new_lines and new_lines[-1].strip():
        new_lines.append("\n")
    for key in missing:
        new_lines.append(f"{key}={updates[key]}\n")

    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(new_lines)


def get_ai_provider_configs(env_path: str | None = None) -> list[dict[str, Any]]:
    env_map = load_env_map(env_path)
    providers: list[dict[str, Any]] = []
    for idx, spec in enumerate(PROVIDER_SPECS, start=1):
        api_key_env = spec.get("api_key_env", "")
        base_url_env = spec.get("base_url_env", "")
        api_key_id_env = spec.get("api_key_id_env", "")

        providers.append(
            {
                "id": idx,
                "provider_name": spec["provider_name"],
                "env_var_name": api_key_env or base_url_env,
                "api_key_env_name": api_key_env,
                "api_key_id_env_name": api_key_id_env,
                "base_url_env_name": base_url_env,
                "api_key": env_map.get(api_key_env, "") if api_key_env else "",
                "api_key_id": env_map.get(api_key_id_env, "") if api_key_id_env else "",
                "base_url": env_map.get(base_url_env, spec.get("default_base_url", ""))
                if base_url_env
                else spec.get("default_base_url", ""),
                "default_base_url": spec.get("default_base_url", ""),
            }
        )
    return providers


def update_ai_provider_config(
    provider_id: int,
    api_key: str,
    base_url: str = "",
    api_key_id: str = "",
    env_path: str | None = None,
) -> None:
    spec = PROVIDER_SPECS[provider_id - 1]
    updates: dict[str, str] = {}

    api_key_env = spec.get("api_key_env", "")
    base_url_env = spec.get("base_url_env", "")
    api_key_id_env = spec.get("api_key_id_env", "")

    if api_key_env:
        updates[api_key_env] = api_key.strip()
    if base_url_env:
        updates[base_url_env] = (base_url or spec.get("default_base_url", "")).strip()
    if api_key_id_env:
        updates[api_key_id_env] = api_key_id.strip()

    _write_env_updates(updates, env_path=env_path)


def merge_legacy_ai_records(
    records: list[dict[str, Any]], env_path: str | None = None
) -> None:
    if not records:
        return

    current = load_env_map(env_path)
    updates: dict[str, str] = {}

    for record in records:
        provider_name = record.get("provider_name") or record.get("name")
        if not provider_name:
            continue

        _, spec = _provider_spec_by_name(provider_name)
        if not spec:
            continue

        api_key_env = spec.get("api_key_env", "")
        base_url_env = spec.get("base_url_env", "")
        api_key_id_env = spec.get("api_key_id_env", "")

        api_key = _normalize_value(str(record.get("api_key", "")))
        base_url = _normalize_value(
            str(record.get("base_url", spec.get("default_base_url", "")))
        )
        api_key_id = _normalize_value(str(record.get("api_key_id", "")))

        if api_key_env and api_key and not current.get(api_key_env):
            updates[api_key_env] = api_key
        if base_url_env and base_url and not current.get(base_url_env):
            updates[base_url_env] = base_url
        if api_key_id_env and api_key_id and not current.get(api_key_id_env):
            updates[api_key_id_env] = api_key_id

    if updates:
        _write_env_updates(updates, env_path=env_path)


def apply_ai_env_to_os(keys: list[dict[str, Any]]) -> None:
    for key in keys:
        api_key_env = key.get("api_key_env_name") or key.get("env_var_name")
        if api_key_env and key.get("api_key"):
            os.environ[api_key_env] = key["api_key"]

        api_key_id_env = key.get("api_key_id_env_name")
        if api_key_id_env and key.get("api_key_id"):
            os.environ[api_key_id_env] = key["api_key_id"]

        base_url_env = key.get("base_url_env_name")
        if base_url_env and key.get("base_url"):
            os.environ[base_url_env] = key["base_url"]


def normalize_model_id(model_id: str) -> str:
    normalized = (model_id or "").strip()
    lowered = normalized.lower()

    if lowered.startswith("gemini-"):
        return f"gemini/{normalized}"

    return normalized


def get_model_provider_overrides(
    model_id: str, keys: list[dict[str, Any]]
) -> dict[str, Any]:
    normalized_model_id = normalize_model_id(model_id)

    if normalized_model_id.startswith("gemini/"):
        gemini_key = next(
            (k for k in keys if k["provider_name"] == "Google Gemini"), None
        )
        if gemini_key and gemini_key.get("api_key") and gemini_key.get("base_url"):
            return {
                "model": "openai/" + normalized_model_id.split("/", 1)[-1],
                "api_key": gemini_key["api_key"],
                "api_base": gemini_key["base_url"],
            }

    if normalized_model_id.startswith("qwen/"):
        qwen_key = next(
            (k for k in keys if k["provider_name"] == "Qwen (Alibaba)"), None
        )
        if qwen_key and qwen_key.get("api_key") and qwen_key.get("base_url"):
            return {
                "model": "openai/" + normalized_model_id.split("/", 1)[-1],
                "api_key": qwen_key["api_key"],
                "api_base": qwen_key["base_url"],
            }

    if normalized_model_id.startswith(("zai_glm/", "zai/")):
        glm_key = next((k for k in keys if k["provider_name"] == "ZAI GLM"), None)
        if glm_key and glm_key.get("api_key") and glm_key.get("base_url"):
            return {
                "model": "openai/" + normalized_model_id.split("/", 1)[-1],
                "api_key": glm_key["api_key"],
                "api_base": glm_key["base_url"],
            }

    return {}


def detect_model_provider(model_id: str) -> str:
    normalized = normalize_model_id(model_id).lower()

    if normalized.startswith("openrouter/"):
        return "OpenRouter"
    if normalized.startswith(("zai_glm/", "zai/", "z-ai/")):
        return "ZAI GLM"
    if normalized.startswith("qwen/"):
        return "Qwen (Alibaba)"
    if normalized.startswith(("ollama/", "ollama_chat/")):
        return "Ollama"
    if normalized.startswith(("gemini/", "google/")):
        return "Google Gemini"
    if normalized.startswith(("anthropic/", "claude")):
        return "Anthropic"
    if normalized.startswith("groq/"):
        return "Groq"
    if normalized.startswith("deepseek/"):
        return "DeepSeek"
    if normalized.startswith(("perplexity/", "sonar")):
        return "Perplexity"
    if normalized.startswith(
        ("mistral", "mistral/", "ministral", "codestral", "pixtral")
    ):
        return "Mistral"
    if normalized.startswith(
        (
            "openai/",
            "gpt-",
            "chatgpt",
            "o1",
            "o3",
            "o4",
            "dall-e",
            "whisper-",
            "tts-",
            "text-embedding",
        )
    ):
        return "OpenAI"
    return "Unknown"


def _has_provider_key(keys: list[dict[str, Any]] | None, provider_name: str) -> bool:
    if not keys:
        return False
    return any(
        k.get("provider_name") == provider_name and k.get("api_key") for k in keys
    )


def _get_openrouter_model_hint(
    model_id: str, keys: list[dict[str, Any]] | None, provider_name: str
) -> str:
    if provider_name != "OpenAI" or not _has_provider_key(keys, "OpenRouter"):
        return ""

    normalized = (model_id or "").strip()
    if not normalized or normalized.lower().startswith("openrouter/"):
        return ""

    if normalized.lower().startswith("openai/"):
        slug = normalized.split("/", 1)[-1]
    elif detect_model_provider(normalized) == "OpenAI":
        slug = normalized
    else:
        return ""

    return (
        f" The model `{normalized}` is currently being tested through OpenAI directly, not OpenRouter. "
        f"If you intended to use your OpenRouter key, add or test it as `openrouter/openai/{slug}` instead."
    )


def format_ai_provider_error(
    error: Exception | str, model_id: str = "", keys: list[dict[str, Any]] | None = None
) -> str:
    text = str(error)
    lowered = text.lower()
    provider_name = detect_model_provider(model_id)

    if provider_name == "Google Gemini" and (
        "google cloud sdk not found" in lowered
        or "no module named 'google'" in lowered
        or "pip install 'litellm[google]'" in lowered
    ):
        return (
            "This Gemini model was routed through LiteLLM's native Google/Vertex integration, which needs extra Google SDK packages. "
            "CloudixsAI Proxy is now configured to prefer the OpenAI-compatible Gemini endpoint when `GEMINI_API_KEY` and `GEMINI_API_BASE` are set. "
            "If this error still appears, verify that the model ID uses a Gemini slug (for example `gemini/gemini-2.5-flash` or `gemini-2.5-flash`) and that your Gemini base URL is valid.\n\n"
            f"Provider message: {text}"
        )

    zai_quota_markers = [
        "余额不足",
        "无可用资源包",
        "请充值",
    ]
    generic_quota_markers = [
        "ratelimiterror",
        "rate limit",
        "rate-limit",
        "insufficient_quota",
        "exceeded your current quota",
        "billing",
        "429",
    ]

    if any(marker in text for marker in zai_quota_markers) or (
        provider_name == "ZAI GLM" and ("z.ai" in lowered or "bigmodel" in lowered)
    ):
        return (
            "ZAI GLM accepted the request, but the account appears to have no available balance or resource package. "
            "Please verify billing/quota in the ZAI console, then retry.\n\n"
            f"Provider message: {text}"
        )

    if any(marker in lowered for marker in generic_quota_markers):
        if provider_name == "OpenAI":
            return (
                "OpenAI rejected the request because the configured OpenAI API key appears to have no available quota, "
                "billing access, or remaining rate-limit capacity."
                f"{_get_openrouter_model_hint(model_id, keys, provider_name)}\n\n"
                f"Provider message: {text}"
            )

        if provider_name == "OpenRouter":
            return (
                "OpenRouter rejected the request because the configured router key appears to have no available credits, "
                "billing access, or remaining rate-limit capacity.\n\n"
                f"Provider message: {text}"
            )

        return (
            "The AI provider rejected the request because of quota, billing, or rate-limit restrictions.\n\n"
            f"Provider message: {text}"
        )

    return text
