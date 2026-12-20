# Security Policy

## Authorized Use Scope

**CloudixsAI-Proxy-Suite** is a web application security testing toolkit intended **solely for authorized security testing, research, and education**. Only run scanning, crawling, interception, or fuzzing workflows against systems for which you have explicit permission.

## Supported Versions

This project has not yet published formal versioned releases on GitHub. The current development line tracks `1.0.0` in [core/\_\_about\_\_.py](core/__about__.py). Security fixes will target the latest commit on the default branch.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Until GitHub Private Vulnerability Reporting is enabled on the repository, please report vulnerabilities privately by email:

- **Contact:** Saddam Al-Slfi — [saddamalsalfi@qau.edu.ye](mailto:saddamalsalfi@qau.edu.ye)
- **Subject line:** `[SECURITY] CloudixsAI-Proxy-Suite: <short summary>`

No formal SLA or response deadline is promised while the project is independently maintained.

### What to Include in a Report

- Affected file path, module, or CLI/UI flow.
- Clear reproduction steps or a minimal proof of concept using a local dummy target.
- Impact assessment (e.g., local code execution, credential leak, TLS bypass, SSRF, or unsafe deserialization).
- Suggested remediation if available.

### Redaction Guidance

Before sending logs, screenshots, or request captures:

- Strip API keys, bearer tokens, session cookies, and `.env` contents.
- Replace internal hostnames, client identifiers, and real target URLs with placeholders such as `example.com`.
- Do not attach live `data/*.db` databases or unredacted scan reports.

## Security Precautions When Running the Tool

- **Proxy binding:** The intercepting proxy binds to `127.0.0.1` by default ([core/proxy_engine.py](core/proxy_engine.py)). Avoid exposing it on untrusted networks.
- **TLS verification:** Keep `proxy_ssl_insecure` disabled (`False`, the default) outside isolated test labs. Enabling it disables upstream SSL certificate verification and emits a warning.
- **CA certificate trust:** Installing the `mitmproxy` CA certificate into your operating system trust store grants trust to traffic intercepted by your local mitmproxy key material. Remove it when you no longer need HTTPS interception.
- **Secrets management:** Store AI provider keys in `.env` (gitignored) rather than in source code or shared configs.
