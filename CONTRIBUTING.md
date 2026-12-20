# Contributing to CloudixsAI-Proxy-Suite

Thank you for your interest in contributing to **CloudixsAI-Proxy-Suite**.

> **Security issues:** Do not open public issues for vulnerabilities or exposed credentials. Follow the private reporting steps in [SECURITY.md](SECURITY.md).

## Local Development Setup

1. Clone the repository and enter the directory:

   ```bash
   git clone https://github.com/saddamalsalfi/CloudixsAI-Proxy-Suite.git
   cd CloudixsAI-Proxy-Suite
   ```

2. Create and activate a virtual environment (Python 3.11–3.14; 3.14 recommended).
3. Install development dependencies:

   ```bash
   pip install -r requirements-dev.txt
   ```

4. Optionally copy `.env.example` to `.env` if working on AI Assistant features (use dummy keys in tests; never commit `.env`).

## Code Style and Conventions

- Follow the repository's existing layout: engines and storage in `core/`, PyQt6 interface modules in `ui/`, schemas in `ai_schemas/`, translations in `data/locales/`, and tests in `tests/`.
- Source the application name and version from [core/\_\_about\_\_.py](core/__about__.py) (`__app_name__`, `__version__`).
- Use [core/logging_utils.py](core/logging_utils.py) (`get_logger`) rather than ad-hoc `print()` calls in library/engine modules.
- Update both [data/locales/en.json](data/locales/en.json) and [data/locales/ar.json](data/locales/ar.json) when adding user-facing UI strings.
- Check code style with `ruff check .` and `ruff format --check .` (note: the repository currently has pre-existing lint warnings; avoid introducing new ones).

## Testing

Run the test suite and smoke scripts before opening a pull request:

```bash
pytest --cov=core --cov=ui tests/
python test_proxy.py
python test_proxy_thread.py
```

For AI and database tests, use temporary SQLite databases (`tmp_path`) and mocked responses—never make live billable API calls in automated tests.

## Documentation Changes

- Keep [README.md](README.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/REPOSITORY_MAP.md](docs/REPOSITORY_MAP.md), and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) synchronized with any CLI, configuration, or module-path changes.
- Verify that relative links resolve and Mermaid diagrams render cleanly on GitHub.

## Bug Reports and Feature Requests

- **Bug reports:** Include OS, Python version, exact command or UI steps to reproduce, expected vs. actual behavior, and sanitized logs (remove API keys, cookies, tokens, and private target data).
- **Feature requests:** Describe the use case, affected module (`core/` or `ui/`), and whether the change affects headless CLI mode, desktop GUI mode, or both.

## Pull Request Checklist

- Keep changes focused and scoped to a single concern.
- Add or update focused tests in `tests/` for new behavior or bug fixes.
- Ensure no `.env`, `*.db`, `report*.sarif`, `intruder_*.json`, or credentials are staged.
- Document user-facing changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
- Respect the authorized-testing scope of the project.
