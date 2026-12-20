# Repository Map

This map reflects the publication layout of **CloudixsAI-Proxy-Suite** (local caches, virtual environments, private databases, and generated graphs are excluded). See [ARCHITECTURE.md](ARCHITECTURE.md) for component interactions and [DEVELOPMENT.md](DEVELOPMENT.md) for contributor workflows.

## 1. Directory Tree

```text
CloudixsAI-Proxy-Suite/
├── .env.example                 # Sanitized environment template (all keys)
├── .env-simple                  # Legacy simple environment template
├── .github/
│   └── workflows/
│       └── ci.yml               # GitHub Actions: ruff lint + pytest matrix
├── .gitignore
├── .python-version              # Local Python version pin (3.14.6)
├── AUTHORS.md
├── CHANGELOG.md
├── CITATION.cff
├── CONTRIBUTING.md
├── LICENSE                      # MIT License
├── README.md
├── REQUIREMENTS.md
├── SECURITY.md
├── main.py                      # GUI and CLI entry point
├── pytest.ini                   # pytest discovery and warning filters
├── requirements.txt             # Runtime dependencies
├── requirements-dev.txt         # Dev, lint, and test dependencies
├── test_proxy.py                # Proxy DumpMaster smoke test
├── test_proxy_thread.py         # Threaded proxy smoke test
├── ai_schemas/                  # AI tool schema JSON and shared enums
├── core/                        # Engines, CLI runner, DB, i18n, logging
├── data/
│   └── locales/                 # en.json and ar.json UI translations
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DEVELOPMENT.md
│   └── REPOSITORY_MAP.md
├── tests/                       # Automated pytest suite
├── ui/                          # PyQt6 main window, tabs, dialogs, styles
└── wordlists/                   # Built-in fuzzing and discovery wordlists
```

## 2. Module Responsibilities and Tests

| Path | Responsibility | Key Files | Related Tests |
| --- | --- | --- | --- |
| [main.py](../main.py) | CLI argument parsing (`gui`, `scan`, `recon`, `proxy`, `decoder`, `intruder`) and GUI startup | `main.py` | Smoke-tested via `main.py --version` and `decoder` |
| [core/](../core/) | Proxy, crawler, active/passive scanner, repeater, intruder, decoder, recon, session rules, reporting, AI env/engine, SQLite storage | `__about__.py`, `cli_runner.py`, `proxy_engine.py`, `active_scanner.py`, `scanner_engine.py`, `database.py`, `ai_env.py`, `ai_engine.py`, `report_engine.py`, `logging_utils.py`, `i18n.py` | [tests/test_active_scanner_utils.py](../tests/test_active_scanner_utils.py), [tests/test_ai_env.py](../tests/test_ai_env.py), [tests/test_database.py](../tests/test_database.py), [tests/test_decoder_engine.py](../tests/test_decoder_engine.py), [tests/test_recon_utils.py](../tests/test_recon_utils.py), [tests/test_repeater_engine.py](../tests/test_repeater_engine.py), [tests/test_session_engine.py](../tests/test_session_engine.py), [tests/test_session_utils.py](../tests/test_session_utils.py) |
| [ui/](../ui/) | PyQt6 desktop tabs, embedded Chromium browser, settings dialogs, dark theme styles | `main_window.py`, `proxy_tab.py`, `browser_tab.py`, `target_tab.py`, `repeater_tab.py`, `intruder_tab.py`, `scanner_tab.py`, `decoder_tab.py`, `session_tab.py`, `ai_tab.py`, `ai_tool_executor.py`, `styles.py` | [tests/test_ai_tool_executor.py](../tests/test_ai_tool_executor.py), [tests/test_browser_utils.py](../tests/test_browser_utils.py), [tests/test_proxy_utils.py](../tests/test_proxy_utils.py), [tests/test_target_tab.py](../tests/test_target_tab.py), [tests/test_target_utils.py](../tests/test_target_utils.py) |
| [ai_schemas/](../ai_schemas/) | Tool-calling schema for headless scans and shared enums | `scan_tool_schema.json`, `scan_tool_schema_enums.py` | Indirectly via `tests/test_ai_tool_executor.py` |
| [data/locales/](../data/locales/) | Bilingual UI translations (English and Arabic RTL) | `en.json`, `ar.json` | Verified manually via GUI language switcher |
| [wordlists/](../wordlists/) | Fuzzing and enumeration payloads (SQLi, XSS, LFI, RCE, SSRF, CRLF, subdomains, etc.) | `README.md`, `common.txt`, `sqli_payloads.txt`, `xss_payloads.txt`, ... | Used by Intruder and CLI `--wordlist` |
| [docs/](../docs/) | Architecture, repository layout, and development documentation | `ARCHITECTURE.md`, `REPOSITORY_MAP.md`, `DEVELOPMENT.md` | Checked for broken links and diagram syntax |
| [.github/workflows/](../.github/workflows/) | CI linting and cross-platform pytest matrix | `ci.yml` | Runs on push and PR to `main` |

## 3. Where to Make Changes

1. **Add or modify a vulnerability check:**
   - Update payload definitions in [core/active_scanner_signatures.py](../core/active_scanner_signatures.py).
   - Implement detection logic in [core/active_scanner.py](../core/active_scanner.py) (or passive rules in [core/scanner_engine.py](../core/scanner_engine.py)).
   - Add unit tests in [tests/test_active_scanner_utils.py](../tests/test_active_scanner_utils.py).
2. **Add or update an AI provider:**
   - Add the provider spec (`provider_name`, `api_key_env`, `base_url_env`, `default_base_url`) to `PROVIDER_SPECS` in [core/ai_env.py](../core/ai_env.py).
   - Document the environment variable names in [.env.example](../.env.example) and [README.md](../README.md).
   - Add tests in [tests/test_ai_env.py](../tests/test_ai_env.py) using `tmp_path` and dummy values.
3. **Add a CLI subcommand or flag:**
   - Register the subparser and arguments in `main()` inside [main.py](../main.py).
   - Implement the handler method in `CLIRunner` inside [core/cli_runner.py](../core/cli_runner.py).
   - Document the invocation in [README.md](../README.md).
