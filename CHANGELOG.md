# Changelog

All notable changes to **CloudixsAI-Proxy-Suite** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Current version metadata (`1.0.0`) is defined in [core/\_\_about\_\_.py](core/__about__.py). Formal GitHub releases and Semantic Versioning tags have not yet been published.

## [Unreleased]

### Changed
- Rebranded the project from `SwiftProxy Security Suite` to **CloudixsAI Proxy Suite** (`cloudixsai_proxy` technical slug, `CloudixsAI-Proxy/1.0` `User-Agent`, `CLOUDIXSAI_PROXY_ENV_FILE`, `CLOUDIXSAI_PROXY_LOG_LEVEL`, `data/cloudixsai_proxy.db`, `run_cloudixsai_proxy_scan`).
- Updated AI Assistant display strings in `ui/ai_tab.py`, `core/ai_engine.py`, `data/locales/en.json`, and `data/locales/ar.json` to **CloudixsAI Assistant**.
- Updated the expected Base64 assertion in `tests/test_ai_tool_executor.py` to match the normalized test input.
- Rewrote `README.md` with accurate CLI subcommands (`gui`, `scan`, `recon`, `proxy`, `decoder`, `intruder`) and complete navigation.
- Updated `.gitignore` to remove trailing UTF-16 null bytes and ignore local runtime files (`intruder_auto_config.json`, `intruder_config.json`, `intruder_results.csv`, `graphify-out/`, `.qwen/`).

### Added
- Added `.env.example`, `LICENSE` (MIT), `CITATION.cff`, `AUTHORS.md`, `REQUIREMENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `CHANGELOG.md`.
- Added `docs/ARCHITECTURE.md`, `docs/REPOSITORY_MAP.md`, and `docs/DEVELOPMENT.md`.

### Note on Pending Working-Tree Features
- Additional Intruder, Repeater, Scanner, and Exploitation modules present in the local working tree are uncommitted work in progress and are preserved intact.

## History Reconstructed from Git Log

No tagged releases exist yet. Earlier milestones are summarized below from commit history:

### 2026-06-15
- **Added** advanced Intruder attack types and multithreading (`a4ec707`).
- **Fixed** RCE false positives from URL-encoded reflection and tightened SQLi boolean length comparison (`9735054`, `dc25994`).
- **Added** Force HTTPS option to the active scanner (`8e3caa1`).
- **Fixed** OR-based blind SQLi detection (`5188e23`).
- **Added** OAST active scans and CSRF/IDOR passive checks (`ca22f28`).
- **Added** GitHub Actions CI workflow (`lint` with ruff, `test` matrix across Ubuntu/Windows and Python 3.11–3.14) (`6df774c`).
- **Added** HAR export for proxy history (`c0ea893`).
- **Added** major platform enhancements across scanner, AI engine, CLI, reporting, and wordlists (`574dd13`, `837ee71`).

### 2026-06-14
- **Added** initial project commit (`7a80a42`).
