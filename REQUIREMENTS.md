# Requirements

This document separates runtime, development, CI, and optional requirements for **CloudixsAI-Proxy-Suite**. Dependency manifests are [requirements.txt](requirements.txt) and [requirements-dev.txt](requirements-dev.txt). No lockfile is currently committed in the repository.

## 1. Platform and Runtime

| Component | Declared / CI Range | Locally Tested Version | Purpose | Evidence |
| --- | --- | --- | --- | --- |
| Python | 3.11–3.14 (CI matrix); `3.14.6` in `.python-version` | `3.14.11` (Windows AMD64) | Application runtime and CLI | [.github/workflows/ci.yml](.github/workflows/ci.yml), [.python-version](.python-version) |
| Operating System | Windows and Ubuntu (CI test matrix); Windows recommended for desktop workflow | Windows (local run) | Desktop GUI and proxy engine | [.github/workflows/ci.yml](.github/workflows/ci.yml), [README.md](README.md) |
| SQLite (stdlib) | Bundled with Python | Python stdlib `sqlite3` | Local persistence (`data/cloudixsai_proxy.db`) | [core/database.py](core/database.py) |

## 2. Runtime Dependencies

Declared in [requirements.txt](requirements.txt):

| Package | Declared Range | Locally Tested Version | Purpose |
| --- | --- | --- | --- |
| `PyQt6` | `>=6.6.0` | `6.11.0` | Desktop GUI framework and Qt signals/threads |
| `PyQt6-WebEngine` | `>=6.6.0` | `6.11.0` | Embedded Chromium browser (`BrowserWindow`) |
| `mitmproxy` | `>=10.0.0` | `12.2.3` | Intercepting HTTP/HTTPS proxy (`DumpMaster`) |
| `requests` | `>=2.31.0` | `2.34.2` | HTTP client for scanning, crawling, and replay |
| `urllib3` | `>=2.0.0` | `2.7.0` | Underlying HTTP connection pooling/TLS helpers |
| `dnspython` | `>=2.0.0` | `2.8.0` | DNS reconnaissance lookups |
| `python-whois` | `>=0.9.0` | `0.9.6` | WHOIS domain reconnaissance |
| `markdown` | `>=3.3.0` | `3.10.2` | Markdown rendering in UI/AI views |
| `litellm` | `>=1.0.0` | `1.83.7` | Multi-provider LLM client integration |
| `openai` | `>=1.0.0` | `2.30.0` | OpenAI-compatible API client integration |

## 3. Development and CI Dependencies

Declared in [requirements-dev.txt](requirements-dev.txt) and [.github/workflows/ci.yml](.github/workflows/ci.yml):

| Package / Tool | Declared Range | Locally Tested Version | Purpose |
| --- | --- | --- | --- |
| `pytest` | `>=8.3.0` | `9.0.3` | Automated unit and UI regression tests |
| `pytest-cov` | `>=5.0.0` | `7.1.0` | Coverage reporting in CI (`--cov=core --cov=ui`) |
| `ruff` | `>=0.5.0` | `0.15.17` | Linting and formatting checks in CI |

## 4. Optional Requirements

| Component | Configuration / Requirement | Purpose |
| --- | --- | --- |
| AI provider API keys | Set in `.env` (see [.env.example](.env.example)) | Enables cloud AI models in the AI Assistant tab (OpenAI, Anthropic, Gemini, Groq, Together AI, DeepSeek, Cohere, Perplexity, Mistral, Qwen, ZAI GLM, OpenRouter) |
| Ollama local server | `OLLAMA_API_BASE` (default `http://localhost:11434`) | Optional local LLM backend without a cloud API key |
| mitmproxy CA certificate | Installed into OS trust store via UI or `http://mitm.it` | Required for inspecting HTTPS traffic without browser TLS warnings |

## 5. Storage, Network, and Hardware Sizing

- **Storage:** Creates `data/cloudixsai_proxy.db` locally at runtime. Disk usage grows with captured HTTP/HTTPS proxy history, scan findings, and saved AI sessions.
- **Network:**
  - Local listener on `127.0.0.1:8080` by default (configurable via `--port` in CLI proxy mode or UI settings).
  - Outbound HTTP/HTTPS access only to targets you explicitly authorize and scan, plus any configured AI provider endpoint.
- **Hardware sizing:** No formal benchmarked minimum RAM/CPU specification is published in this repository. To measure resource usage on your machine, launch the GUI with `.venv\Scripts\python.exe main.py` (or `python main.py proxy --port 8080` headless) and monitor process memory/CPU in Task Manager (Windows) or `htop`/`ps` (Linux) under your expected tab count and proxy traffic volume. Note that `PyQt6-WebEngine` embeds Chromium and accounts for most idle memory consumption.
