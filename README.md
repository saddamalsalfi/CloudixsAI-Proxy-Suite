# CloudixsAI Proxy Suite

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11-3.14](https://img.shields.io/badge/Python-3.11%E2%80%933.14-3776AB.svg)](REQUIREMENTS.md)
[![CI](https://github.com/saddamalsalfi/CloudixsAI-Proxy-Suite/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

Desktop and headless web application security testing toolkit built with Python, PyQt6, QtWebEngine, and mitmproxy. It combines an intercepting HTTP/HTTPS proxy, embedded Chromium browser, crawler, passive and active scanners, Repeater/Intruder workflows, decoder, session correlation, reporting, and an optional AI assistant.

> **Authorized Use Only:** Use CloudixsAI Proxy Suite exclusively on systems you own or have explicit written permission to test. See [SECURITY.md](SECURITY.md) for disclosure guidance and safety precautions.

## Overview and Features

Built for security testers, penetration testers, and AppSec engineers who want a local-first Python testing suite with both a PyQt6 GUI and a scriptable CLI.

- **Intercepting HTTP/HTTPS Proxy** (`127.0.0.1:8080` default) powered by `mitmproxy` with request/response interception, whitelist rules, and SQLite history persistence.
- **Embedded Chromium Browser** via `PyQt6-WebEngine` routed through the local proxy workspace.
- **Passive & Active Scanning** with crawling, signature-based checks, Force HTTPS option, and JSON, SARIF 2.1.0, and HTML reporting.
- **Repeater, Intruder & Decoder** for manual request replay, payload fuzzing with bundled wordlists, and smart encoding/decoding.
- **Target Scope, Recon & Session Rules** including DNS/WHOIS helpers and automated correlation rules.
- **Optional AI Assistant** (**CloudixsAI Assistant**) integrating with OpenAI-compatible APIs via `litellm`/`openai` or a local Ollama server.
- **Bilingual UI** supporting English and Arabic (RTL) via `data/locales/`.
- **Known Limitations:** Formal GitHub releases are not yet published; Windows is the primary desktop workflow tested locally; `ruff check .` currently carries pre-existing lint warnings (see [Development and Troubleshooting](#development-and-troubleshooting)).

**Guides:** [Requirements](REQUIREMENTS.md) · [Architecture](docs/ARCHITECTURE.md) · [Repository Map](docs/REPOSITORY_MAP.md) · [Development](docs/DEVELOPMENT.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## 🚀 Quick start

> *Note:* The remote repository URL below is the intended GitHub destination (pending publication).

```bash
git clone https://github.com/saddamalsalfi/CloudixsAI-Proxy-Suite.git
cd CloudixsAI-Proxy-Suite
```

### Prerequisites

- Python **3.11–3.14** (`.python-version` targets `3.14.6`; locally tested on `3.14.11` Windows AMD64).
- Virtual environment support (`venv`).

### Install, Configure, and Verify

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 2. Install runtime dependencies (or requirements-dev.txt for tests/lint)
pip install -r requirements.txt

# 3. Optional: copy environment template for AI provider keys
Copy-Item .env.example .env

# 4. First safe offline check (no network target required)
python main.py --version
python main.py decoder --text "aGVsbG8=" --encoding smart
```

**Expected output:**

```text
CloudixsAI Proxy Suite 1.0.0
... | INFO | cloudixsai_proxy.cli_runner | [Smart Decode - Base64] hello
```

### Start the Desktop GUI

```powershell
python main.py
```

Close the main window (or press `Ctrl+C` in the terminal) to shut down cleanly. On Linux/macOS, activate the venv with `source .venv/bin/activate` and copy `.env.example` using `cp .env.example .env`.

## ⚙️ Configuration

Application runtime settings are optional and read from environment variables or a `.env` file loaded by [core/ai_env.py](core/ai_env.py). Full template: [.env.example](.env.example).

| Variable | Purpose | Secret? | Default |
| --- | --- | --- | --- |
| `CLOUDIXSAI_PROXY_ENV_FILE` | Override path to the `.env` file | No | `<repo>/.env` |
| `CLOUDIXSAI_PROXY_LOG_LEVEL` | Root logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`) | No | `INFO` |
| `OLLAMA_API_BASE` | Local Ollama endpoint for offline AI models | No | `http://localhost:11434` |
| `OPENAI_API_KEY` / `OPENAI_API_BASE` | OpenAI credentials and optional base URL | Key: **Yes** | Unset |
| `OPENROUTER_API_KEY` / `OPENROUTER_API_BASE` | OpenRouter credentials and endpoint | Key: **Yes** | `https://openrouter.ai/api/v1` |
| `ANTHROPIC_API_KEY` / `ANTHROPIC_API_BASE` | Anthropic credentials and optional base URL | Key: **Yes** | Unset |
| `GEMINI_API_KEY` / `GEMINI_API_BASE` | Google Gemini OpenAI-compatible credentials | Key: **Yes** | `https://generativelanguage.googleapis.com/v1beta/openai/` |
| `GROQ_API_KEY` / `GROQ_API_BASE` | Groq credentials and optional base URL | Key: **Yes** | Unset |
| `TOGETHERAI_API_KEY` / `TOGETHERAI_API_BASE` | Together AI credentials and optional base URL | Key: **Yes** | Unset |
| `DEEPSEEK_API_KEY` / `DEEPSEEK_API_BASE` | DeepSeek credentials and optional base URL | Key: **Yes** | Unset |
| `COHERE_API_KEY` / `COHERE_API_BASE` | Cohere credentials and optional base URL | Key: **Yes** | Unset |
| `PERPLEXITY_API_KEY` / `PERPLEXITY_API_BASE` | Perplexity credentials and optional base URL | Key: **Yes** | Unset |
| `MISTRAL_API_KEY` / `MISTRAL_API_BASE` | Mistral credentials and optional base URL | Key: **Yes** | Unset |
| `QWEN_API_KEY` / `QWEN_API_BASE` | Qwen (Alibaba) credentials and optional base URL | Key: **Yes** | Unset |
| `ZAI_GLM_API_KEY_ID` / `ZAI_GLM_API_KEY` / `ZAI_GLM_API_BASE` | ZAI GLM credentials and endpoint | Keys: **Yes** | `https://api.z.ai/api/paas/v4` |

Proxy settings (`proxy_ssl_insecure`, `intercept_enabled`, `intercept_responses_enabled`, and whitelist rules) are stored locally in `data/cloudixsai_proxy.db` and managed from the UI.

## Usage

### Minimal CLI Example (Smart Decoder)

```bash
python main.py decoder --text "aGVsbG8=" --encoding smart
```

Output *(observed locally)*:

```text
2026-12-20 04:45:55,921 | INFO | cloudixsai_proxy.cli_runner | [Smart Decode - Base64] hello
```

### Headless Scan Workflow (Authorized Targets Only)

```bash
python main.py scan --target https://example.com --report-format sarif --out report.sarif
```

Other implemented subcommands in [main.py](main.py):

```bash
python main.py proxy --port 8080
python main.py recon --target example.com
python main.py intruder --request-file request.txt --wordlist wordlists/common.txt
```

## 🏗️ Architecture and Repository Map

```mermaid
flowchart LR
    Entry["main.py<br/>(GUI / CLI)"] --> UI["ui/<br/>PyQt6 + QtWebEngine"]
    Entry --> CLI["core/cli_runner.py"]
    UI --> Proxy["core/proxy_engine.py<br/>(mitmproxy)"]
    CLI --> Proxy
    CLI --> Scan["core/active_scanner.py<br/>core/crawler_engine.py"]
    Proxy --> DB[("data/cloudixsai_proxy.db")]
    Scan --> Report["core/report_engine.py<br/>(JSON / SARIF / HTML)"]
    UI --> AI["core/ai_engine.py<br/>(litellm / openai)"]
```

- Detailed component and request-flow diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Complete directory tree and change locations: [docs/REPOSITORY_MAP.md](docs/REPOSITORY_MAP.md)

## Development and Troubleshooting

```bash
pip install -r requirements-dev.txt
pytest --cov=core --cov=ui tests/
ruff check .
ruff format --check .
python test_proxy.py
python test_proxy_thread.py
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for debugging, release verification, and the baseline lint status.

| Symptom | Likely Cause | Remedy |
| --- | --- | --- |
| `Port 8080 is already in use` | Another proxy or process is bound to `127.0.0.1:8080` | Stop the other process or pass `--port <free-port>` |
| `PyQt6-WebEngine not found` warning | Browser extra missing in the active environment | Install with `pip install PyQt6-WebEngine` |
| TLS warnings in browser through proxy | mitmproxy CA certificate is not trusted by the OS | Install the CA via **Proxy → Install mitmproxy SSL Certificate** or visit `http://mitm.it` |
| AI Assistant returns no providers | No keys configured in `.env` or Ollama is not running | Copy `.env.example` to `.env` and fill the provider you use |

## Cite this repository

Citation metadata is maintained in [CITATION.cff](CITATION.cff).

> Al-Slfi, S. *CloudixsAI-Proxy-Suite* [Computer software]. https://github.com/saddamalsalfi/CloudixsAI-Proxy-Suite

## Project information

- [Requirements](REQUIREMENTS.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [Authors](AUTHORS.md)
- [Citation (CFF)](CITATION.cff)
- [License (MIT)](LICENSE)

**Saddam Al-Slfi** — Project developer and corresponding author.  
Email: [saddamalsalfi@qau.edu.ye](mailto:saddamalsalfi@qau.edu.ye) · ORCID: [0000-0002-4006-0193](https://orcid.org/0000-0002-4006-0193)