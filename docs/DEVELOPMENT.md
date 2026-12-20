# Development Guide

This guide covers setting up a development environment, running checks, extending **CloudixsAI-Proxy-Suite**, and preparing releases.

## 1. Environment Setup

```bash
git clone https://github.com/saddamalsalfi/CloudixsAI-Proxy-Suite.git
cd CloudixsAI-Proxy-Suite
python -m venv .venv
```

Activate the virtual environment:

- **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`
- **Linux / macOS:** `source .venv/bin/activate`

Install development dependencies (includes runtime requirements, `pytest`, `pytest-cov`, and `ruff`):

```bash
pip install -r requirements-dev.txt
```

Optional: copy `.env.example` to `.env` if developing AI Assistant features. Never commit `.env`.

## 2. Running the Application

| Mode | Command |
| --- | --- |
| Desktop GUI | `python main.py` (or `python main.py gui`) |
| Check version | `python main.py --version` |
| Headless proxy | `python main.py proxy --port 8080` |
| Smart decoder | `python main.py decoder --text "aGVsbG8=" --encoding smart` |
| Domain recon | `python main.py recon --target example.com` |
| Headless scan | `python main.py scan --target https://example.com --report-format sarif --out report.sarif` |
| CLI intruder | `python main.py intruder --request-file req.txt --wordlist wordlists/common.txt` |

## 3. Debugging and Logging

Set `CLOUDIXSAI_PROXY_LOG_LEVEL=DEBUG` to increase verbosity in [core/logging_utils.py](../core/logging_utils.py). To isolate configuration tests from your local `.env`, set `CLOUDIXSAI_PROXY_ENV_FILE` to a temporary file path.

## 4. Testing and Linting

Run the same checks configured in [.github/workflows/ci.yml](../.github/workflows/ci.yml):

```bash
# Lint and formatting check
ruff check .
ruff format --check .

# Unit and UI regression tests with coverage
pytest --cov=core --cov=ui tests/

# Proxy initialization smoke tests
python test_proxy.py
python test_proxy_thread.py
```

**Baseline note:** As of the latest local audit, `pytest` passes (112 tests), while `ruff check .` reports 135 pre-existing style/lint issues (`F401`, `E701`, `E722`, `E741`, `F841`, `E402`, `F541`, `F823`). Avoid introducing new lint errors when editing files.

## 5. Canonical Version Source and Release Verification

The single canonical source of the application name and version is [core/\_\_about\_\_.py](../core/__about__.py):

- `__app_name__ = "CloudixsAI Proxy Suite"`
- `__version__ = "1.0.0"`

Before cutting a release or tagging a commit (Semantic Versioning is proposed once public releases begin):

1. Update `__version__` in [core/\_\_about\_\_.py](../core/__about__.py).
2. Move entries from `[Unreleased]` to a dated version section in [CHANGELOG.md](../CHANGELOG.md).
3. Run `python main.py --version` and confirm it matches `__version__`.
4. Run `pytest --cov=core --cov=ui tests/`, `python test_proxy.py`, and `python test_proxy_thread.py`.
5. Validate `CITATION.cff` and confirm no `.env`, `*.db`, or unredacted reports are staged.
