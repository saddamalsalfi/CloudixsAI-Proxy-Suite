# SwiftProxy Security Suite

SwiftProxy is a desktop web application security testing toolkit built with Python, PyQt6, QtWebEngine, and mitmproxy.

> **Warning**
> Use this tool only for authorized security testing.

## Features

- Intercepting HTTP/HTTPS proxy
- Embedded Chromium browser workspace
- Passive and active vulnerability scanning
- Repeater and intruder-style request replay/fuzzing
- Target scope, sitemap, crawling, and recon
- AI-assisted operator workflows
- Headless scan mode with JSON and SARIF output

## Requirements

- Python 3.14 recommended
- Windows recommended for the current desktop workflow
- A virtual environment in `.venv`

## Setup

1. Create or activate the virtual environment.
2. Copy `.env-simple` to `.env` if you need a fresh AI provider template.
3. Configure AI provider secrets and optional base URLs in `.env`.
4. Install runtime dependencies:

   `.venv\\Scripts\\python.exe -m pip install -r requirements.txt`

5. For development and tests:

   `.venv\\Scripts\\python.exe -m pip install -r requirements-dev.txt`

## Run the GUI

`.venv\\Scripts\\python.exe main.py`

## Run a headless scan

`.venv\\Scripts\\python.exe main.py --mode headless --target https://example.com --report-format sarif --out report.sarif`

## Run tests

`.venv\\Scripts\\python.exe -m pytest -q`

## Run smoke tests

`.venv\\Scripts\\python.exe test_proxy.py`

`.venv\\Scripts\\python.exe test_proxy_thread.py`

## Project layout

- `core/` — engines, storage, scanning, and CLI logic
- `ui/` — PyQt6 interface tabs and windows
- `ai_schemas/` — AI tool schema definitions
- `data/locales/` — i18n translation files
- `wordlists/` — payload and fuzzing sources

## Current engineering baseline

- Smoke tests for proxy initialization
- Regression test coverage for database recon schema and scope UI behavior
- CI workflow for compile, pytest validation, and proxy smoke tests
- AI provider configuration is loaded from `.env` (`.env-simple` template included)
