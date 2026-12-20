# Architecture Guide

This document describes the verified architecture of **CloudixsAI-Proxy-Suite** as implemented in the repository. See [REPOSITORY_MAP.md](REPOSITORY_MAP.md) for the directory layout and [README.md](../README.md) for setup and usage.

## 1. Component Overview

```mermaid
flowchart TB
    User([Security Tester]) --> Entry["main.py<br/>CLI / GUI Entry Point"]

    Entry -->|gui / no subcommand| GUI["ui/main_window.py<br/>MainWindow (PyQt6)"]
    Entry -->|scan, recon, proxy,<br/>decoder, intruder| CLI["core/cli_runner.py<br/>CLIRunner"]

    subgraph UILayer["UI Layer (ui/)"]
        GUI --> Browser["browser_tab.py<br/>BrowserWindow (QtWebEngine)"]
        GUI --> ProxyTab["proxy_tab.py"]
        GUI --> TargetTab["target_tab.py"]
        GUI --> RepeaterTab["repeater_tab.py"]
        GUI --> IntruderTab["intruder_tab.py"]
        GUI --> ScannerTab["scanner_tab.py"]
        GUI --> DecoderTab["decoder_tab.py"]
        GUI --> SessionTab["session_tab.py"]
        GUI --> AITab["ai_tab.py / ai_tool_executor.py"]
    end

    subgraph CoreLayer["Core Engines (core/)"]
        ProxyEngine["proxy_engine.py<br/>ProxyEngine + RequestInterceptor"]
        SessionEngine["session_engine.py<br/>SessionEngine"]
        Scanner["scanner_engine.py<br/>active_scanner.py"]
        Crawler["crawler_engine.py<br/>CrawlerWorker"]
        Recon["recon_engine.py<br/>ReconEngine"]
        Repeater["repeater_engine.py"]
        Intruder["intruder_engine.py<br/>IntruderWorker"]
        Decoder["decoder_engine.py<br/>DecoderEngine"]
        Report["report_engine.py<br/>JSON / SARIF / HTML"]
        AIEngine["ai_engine.py<br/>+ ai_env.py helpers"]
        DB["database.py<br/>DatabaseManager (SQLite)"]
    end

    CLI --> Crawler
    CLI --> Scanner
    CLI --> Recon
    CLI --> ProxyEngine
    CLI --> Decoder
    CLI --> Intruder
    CLI --> Report

    Browser -.->|HTTP/HTTPS via 127.0.0.1:8080| ProxyEngine
    ProxyTab <-->|Qt Signals| ProxyEngine
    ProxyEngine --> SessionEngine
    ProxyEngine --> DB
    Scanner --> DB
    TargetTab --> DB
    AITab --> AIEngine
    AITab --> DB

    ProxyEngine -->|Outbound HTTP/HTTPS| TargetApp([Authorized Target App])
    Scanner --> TargetApp
    Crawler --> TargetApp
    AIEngine -->|litellm / openai SDK| LLM([Configured AI Provider<br/>or Local Ollama])
    DB --> SQLiteFile[("data/cloudixsai_proxy.db")]
```

## 2. Traced Proxy Request Workflow

The core workflow traced from entry point to UI update is an HTTP/HTTPS flow passing through `ProxyEngine` and `RequestInterceptor` in [core/proxy_engine.py](../core/proxy_engine.py).

```mermaid
sequenceDiagram
    participant Client as Browser / HTTP Client
    participant PE as ProxyEngine (DumpMaster)
    participant RI as RequestInterceptor
    participant SE as SessionEngine
    participant DB as DatabaseManager
    participant UI as ProxyTab (Qt UI)
    participant Target as Authorized Target

    Client->>PE: HTTP/HTTPS request (127.0.0.1:8080)
    PE->>RI: request(flow)
    alt Intercept enabled & not whitelisted
        RI->>SE: process_flow_request(flow)
        RI-->>UI: emit intercepted_request(flow_data)
        Note over RI,UI: Awaits asyncio.Event until user<br/>forwards or drops flow
        alt User drops request
            RI->>PE: flow.kill()
        end
    end
    RI->>Target: Forward request
    alt Upstream / flow processing succeeds
        Target-->>RI: HTTP response
        RI->>RI: flow.response.decode(strict=False)
        RI->>SE: process_flow_response(flow)
        RI->>DB: add_proxy_entry(...)
        DB-->>RI: entry_id
        RI-->>UI: emit new_request(entry_data)
        opt Response intercept enabled
            RI-->>UI: emit intercepted_response(res_data)
            Note over RI,UI: Awaits asyncio.Event; may call flow.kill()
        end
        RI-->>Client: Return response
    else Exception during flow handling
        RI-->>UI: emit proxy_error("Flow error: ...")
    end
```

### Plain-Text Summary

1. **Startup:** `ProxyEngine.start()` spawns a background daemon thread executing `_run_proxy()`, which creates a dedicated `asyncio` event loop and runs mitmproxy's `DumpMaster` bound to `127.0.0.1:<port>`.
2. **Request path:** `RequestInterceptor.request(flow)` checks `intercept_enabled` and `_is_whitelisted(flow)`. When paused for inspection, it emits `intercepted_request` to the Qt UI thread and waits on an `asyncio.Event`. If the user drops the request, `flow.kill()` aborts the flow.
3. **Response path:** `RequestInterceptor.response(flow)` decodes compressed content, passes the flow through `SessionEngine`, persists the entry via `DatabaseManager.add_proxy_entry()`, emits `new_request` to update the UI history table, and optionally pauses for response interception.
4. **Error path:** If binding the port fails with `OSError` (e.g., port already in use / Windows `10048`), `_run_proxy()` emits `proxy_error` and resets `_running = False` before emitting `proxy_stopped`. Exceptions inside `response(flow)` are caught and surfaced via `proxy_error`.

## 3. Component-to-Source Mapping

| Component | Source Path | Key Symbols |
| --- | --- | --- |
| Entry point & splash | [main.py](../main.py) | `main`, `run_gui`, `create_splash` |
| Version & app identity | [core/\_\_about\_\_.py](../core/__about__.py) | `__version__`, `__app_name__` |
| Main desktop window | [ui/main_window.py](../ui/main_window.py) | `MainWindow`, `_build_tabs`, `_build_menu` |
| Headless CLI runner | [core/cli_runner.py](../core/cli_runner.py) | `CLIRunner`, `_run_scan`, `_run_recon`, `_run_proxy`, `_run_decoder`, `_run_intruder` |
| Intercepting proxy | [core/proxy_engine.py](../core/proxy_engine.py) | `ProxyEngine`, `RequestInterceptor`, `ProxySignals` |
| Certificate utilities | [core/cert_utils.py](../core/cert_utils.py) | `get_mitmproxy_config_dir`, `is_mitmproxy_installed` |
| Session correlation | [core/session_engine.py](../core/session_engine.py) | `SessionEngine` |
| Persistence | [core/database.py](../core/database.py) | `DatabaseManager`, `_write_lock`, `add_proxy_entry` |
| Crawler & active scanner | [core/crawler_engine.py](../core/crawler_engine.py), [core/active_scanner.py](../core/active_scanner.py) | `CrawlerWorker`, `ActiveScanWorker` |
| Scan signatures | [core/active_scanner_signatures.py](../core/active_scanner_signatures.py) | `RCE_CANARY`, `CRLF_PAYLOADS`, `SSTI_PAYLOADS` |
| Reporting | [core/report_engine.py](../core/report_engine.py) | JSON, SARIF 2.1.0, and HTML report generators |
| AI configuration | [core/ai_env.py](../core/ai_env.py) | `PROVIDER_SPECS`, `get_env_file_path` |
| AI engine & tools | [core/ai_engine.py](../core/ai_engine.py), [ui/ai_tool_executor.py](../ui/ai_tool_executor.py) | AI agent orchestration & tool dispatch |
| Logging | [core/logging_utils.py](../core/logging_utils.py) | `configure_logging`, `get_logger` |
| Localization (EN/AR) | [core/i18n.py](../core/i18n.py), [data/locales/](../data/locales/) | `translator`, `en.json`, `ar.json` |

## 4. Cross-Cutting Concerns (Observed vs. Recommended)

### Configuration and Sensitive Data Handling
- **Observed:** AI provider API keys and optional base URL overrides are read from `.env` (or the path in `CLOUDIXSAI_PROXY_ENV_FILE`) by [core/ai_env.py](../core/ai_env.py). Proxy settings (`proxy_ssl_insecure`, `intercept_enabled`, `intercept_responses_enabled`, whitelist) are stored in SQLite via `DatabaseManager.get_setting()`.
- **Recommendation:** Keep `.env` untracked, prefer scoped API keys, and avoid enabling `proxy_ssl_insecure` outside isolated labs.

### Persistence
- **Observed:** A single local SQLite file at `data/cloudixsai_proxy.db` stores proxy history, settings, AI chat sessions, and scan data. `DatabaseManager` uses `threading.RLock()` (`_write_lock`) for thread-safe writes with `check_same_thread=False`.

### Logging and Error Propagation
- **Observed:** [core/logging_utils.py](../core/logging_utils.py) configures root logging once using `CLOUDIXSAI_PROXY_LOG_LEVEL` (default `INFO`) and namespaces module loggers as `cloudixsai_proxy.<module>`. Background threads communicate errors to the UI via Qt signals (such as `ProxySignals.proxy_error`). CLI fatal errors log the exception and exit with status code `2`.
- **Recommendation:** Before publishing binary releases, review the pre-existing `ruff` findings (bare `except` blocks and unused imports) to tighten error visibility.
