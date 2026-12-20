"""
CloudixsAI Proxy Suite - Professional Report Engine
Generates comprehensive security reports in multiple formats (JSON, SARIF, HTML, Text).
Uses wordlists for CVSS scoring, CWE mapping, and remediation guidance.
"""

import json
import os
from datetime import datetime
from enum import Enum

from core.__about__ import __version__
from core.logging_utils import get_logger

logger = get_logger("report_engine")

# ───────────────── CWE & CVSS Mappings ─────────────────
# Maps vulnerability types to CWE IDs and base CVSS scores

CWE_MAPPING = {
    "SQL Injection": {"cwe": "CWE-89", "cvss": 9.8, "owasp": "A03:2021"},
    "SQL Injection (Error-Based)": {"cwe": "CWE-89", "cvss": 9.8, "owasp": "A03:2021"},
    "SQL Injection (Boolean-Based Blind)": {
        "cwe": "CWE-89",
        "cvss": 8.5,
        "owasp": "A03:2021",
    },
    "SQL Injection (Time-Based Blind)": {
        "cwe": "CWE-89",
        "cvss": 8.5,
        "owasp": "A03:2021",
    },
    "Cross-Site Scripting (Reflected XSS)": {
        "cwe": "CWE-79",
        "cvss": 6.1,
        "owasp": "A03:2021",
    },
    "Cross-Site Scripting (Stored XSS)": {
        "cwe": "CWE-79",
        "cvss": 8.2,
        "owasp": "A03:2021",
    },
    "Cross-Site Scripting (DOM-Based XSS)": {
        "cwe": "CWE-79",
        "cvss": 6.1,
        "owasp": "A03:2021",
    },
    "Cross-Site Scripting (Blind XSS)": {
        "cwe": "CWE-79",
        "cvss": 6.1,
        "owasp": "A03:2021",
    },
    "OS Command Injection (RCE)": {"cwe": "CWE-78", "cvss": 10.0, "owasp": "A03:2021"},
    "OS Command Injection (Time-Based)": {
        "cwe": "CWE-78",
        "cvss": 9.0,
        "owasp": "A03:2021",
    },
    "Path Traversal / Local File Inclusion": {
        "cwe": "CWE-22",
        "cvss": 7.5,
        "owasp": "A01:2021",
    },
    "Remote File Inclusion (RFI)": {"cwe": "CWE-98", "cvss": 8.5, "owasp": "A01:2021"},
    "Server-Side Template Injection (SSTI)": {
        "cwe": "CWE-1336",
        "cvss": 9.0,
        "owasp": "A03:2021",
    },
    "Open Redirect": {"cwe": "CWE-601", "cvss": 4.3, "owasp": "A01:2021"},
    "CRLF / HTTP Header Injection": {"cwe": "CWE-93", "cvss": 5.3, "owasp": "A03:2021"},
    "Server-Side Request Forgery (SSRF)": {
        "cwe": "CWE-918",
        "cvss": 8.2,
        "owasp": "A10:2021",
    },
    "NoSQL Injection": {"cwe": "CWE-943", "cvss": 9.0, "owasp": "A03:2021"},
    "XML External Entity (XXE)": {"cwe": "CWE-611", "cvss": 7.5, "owasp": "A05:2021"},
    "LDAP Injection": {"cwe": "CWE-90", "cvss": 7.5, "owasp": "A03:2021"},
    "Prototype Pollution": {"cwe": "CWE-1321", "cvss": 6.8, "owasp": "A03:2021"},
    "Missing X-Frame-Options Header": {
        "cwe": "CWE-1021",
        "cvss": 5.3,
        "owasp": "A04:2021",
    },
    "Missing Content-Security-Policy Header": {
        "cwe": "CWE-1021",
        "cvss": 5.3,
        "owasp": "A04:2021",
    },
    "Missing X-Content-Type-Options Header": {
        "cwe": "CWE-693",
        "cvss": 4.3,
        "owasp": "A04:2021",
    },
    "Missing Strict-Transport-Security Header": {
        "cwe": "CWE-523",
        "cvss": 5.9,
        "owasp": "A04:2021",
    },
    "Missing Referrer-Policy Header": {
        "cwe": "CWE-200",
        "cvss": 3.1,
        "owasp": "A01:2021",
    },
    "Missing Permissions-Policy Header": {
        "cwe": "CWE-693",
        "cvss": 2.1,
        "owasp": "A04:2021",
    },
    "Server Version Disclosure": {"cwe": "CWE-200", "cvss": 2.7, "owasp": "A01:2021"},
    "X-Powered-By Disclosure": {"cwe": "CWE-200", "cvss": 2.7, "owasp": "A01:2021"},
    "Cookie Without HttpOnly Flag": {
        "cwe": "CWE-1004",
        "cvss": 4.3,
        "owasp": "A04:2021",
    },
    "Cookie Without Secure Flag": {"cwe": "CWE-614", "cvss": 4.3, "owasp": "A04:2021"},
    "Missing Cache-Control Header": {
        "cwe": "CWE-525",
        "cvss": 2.1,
        "owasp": "A04:2021",
    },
    "Potential SQL Error Disclosure": {
        "cwe": "CWE-209",
        "cvss": 5.3,
        "owasp": "A04:2021",
    },
    "Email Address Disclosure": {"cwe": "CWE-200", "cvss": 2.5, "owasp": "A01:2021"},
    "Potential Path Disclosure": {"cwe": "CWE-200", "cvss": 3.5, "owasp": "A01:2021"},
    "Potential API Key/Token": {"cwe": "CWE-798", "cvss": 7.5, "owasp": "A05:2021"},
    "JWT None Algorithm": {"cwe": "CWE-345", "cvss": 8.0, "owasp": "A02:2021"},
    "JWT Weak Secret": {"cwe": "CWE-330", "cvss": 7.5, "owasp": "A02:2021"},
    "CORS Misconfiguration": {"cwe": "CWE-942", "cvss": 5.1, "owasp": "A01:2021"},
}


SEVERITY_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}
SEVERITY_COLORS = {
    "Critical": "#ff4040",
    "High": "#f85149",
    "Medium": "#d29922",
    "Low": "#58a6ff",
    "Info": "#8b949e",
}


class ReportFormat(Enum):
    JSON = "json"
    SARIF = "sarif"
    HTML = "html"
    TEXT = "text"


class ReportEngine:
    """Generates professional security reports from scan findings."""

    def __init__(self, scan_target: str = "", tool_version: str = __version__):
        self.scan_target = scan_target
        self.tool_name = "CloudixsAI Proxy Suite"
        self.tool_version = tool_version
        self.start_time = datetime.now()
        self.end_time = None

    def generate(
        self, findings: list[dict], output_format: str = "html", output_path: str = ""
    ) -> str:
        """Generate a report and save to file.

        Args:
            findings: List of finding dictionaries
            output_format: 'json', 'sarif', 'html', or 'text'
            output_path: File path to save. Auto-generated if empty.

        Returns:
            Path to the generated report file.
        """
        self.end_time = datetime.now()

        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = (
                self.scan_target.replace("https://", "")
                .replace("http://", "")
                .replace("/", "_")[:30]
            )
            output_path = f"report_{safe_target}_{timestamp}.{output_format}"

        generators = {
            "json": self._generate_json,
            "sarif": self._generate_sarif,
            "html": self._generate_html,
            "text": self._generate_text,
        }

        generator = generators.get(output_format)
        if not generator:
            raise ValueError(
                f"Unsupported format: {output_format}. Use: json, sarif, html, text"
            )

        content = generator(findings)

        os.makedirs(
            os.path.dirname(output_path) if os.path.dirname(output_path) else ".",
            exist_ok=True,
        )
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)

        logger.info("Report saved to: %s", output_path)
        return output_path

    def get_summary(self, findings: list[dict]) -> dict:
        """Generate a summary of findings."""
        summary = {
            "total": 0,
            "by_severity": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "by_type": {},
            "by_source": {"Active": 0, "Passive": 0},
            "score": 0,
            "max_score": 0,
        }

        for f in findings:
            summary["total"] += 1
            sev = f.get("severity", "Info")
            vuln_type = f.get("name", "Unknown")
            source = f.get("source", "Passive")

            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1
            summary["by_type"][vuln_type] = summary["by_type"].get(vuln_type, 0) + 1
            summary["by_source"][source] = summary["by_source"].get(source, 0) + 1

            # CVSS-based scoring
            cwe_data = CWE_MAPPING.get(vuln_type, {})
            cvss = cwe_data.get("cvss", SEVERITY_ORDER.get(sev, 1) * 2)
            summary["score"] += cvss
            summary["max_score"] += 10

        return summary

    def _generate_json(self, findings: list[dict]) -> str:
        """Generate JSON report."""
        summary = self.get_summary(findings)
        report = {
            "report_metadata": {
                "tool": self.tool_name,
                "version": self.tool_version,
                "target": self.scan_target,
                "scan_start": self.start_time.isoformat(),
                "scan_end": self.end_time.isoformat() if self.end_time else "",
                "duration_seconds": (self.end_time - self.start_time).total_seconds()
                if self.end_time
                else 0,
            },
            "summary": summary,
            "findings": [],
        }

        for i, f in enumerate(findings, 1):
            vuln_name = f.get("name", "Unknown")
            cwe_data = CWE_MAPPING.get(vuln_name, {})
            finding_entry = {
                "id": i,
                "name": vuln_name,
                "severity": f.get("severity", "Info"),
                "confidence": f.get("confidence", "Tentative"),
                "cwe": cwe_data.get("cwe", "N/A"),
                "cvss_score": cwe_data.get("cvss", "N/A"),
                "owasp_category": cwe_data.get("owasp", "N/A"),
                "url": f.get("url", ""),
                "parameter": f.get("parameter", ""),
                "payload": f.get("payload", ""),
                "description": f.get("description", ""),
                "evidence": f.get("evidence", ""),
                "remediation": f.get("remediation", ""),
                "source": f.get("source", "Passive"),
            }
            report["findings"].append(finding_entry)

        return json.dumps(report, indent=2)

    def _generate_sarif(self, findings: list[dict]) -> str:
        """Generate SARIF (Static Analysis Results Interchange Format) report."""
        sarif_rules = []
        sarif_results = []

        for i, f in enumerate(findings):
            vuln_name = f.get("name", "Unknown")
            cwe_data = CWE_MAPPING.get(vuln_name, {})
            rule_id = f"{vuln_name.replace(' ', '-').replace('/', '-').replace('(', '').replace(')', '')}-{i}"

            severity = f.get("severity", "Info")
            level_map = {
                "Critical": "error",
                "High": "error",
                "Medium": "warning",
                "Low": "note",
                "Info": "note",
            }
            level = level_map.get(severity, "note")

            rule = {
                "id": rule_id,
                "name": vuln_name,
                "shortDescription": {"text": vuln_name},
                "fullDescription": {"text": f.get("description", "")},
                "defaultConfiguration": {"level": level},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe_data.get('cwe', 'N/A').replace('CWE-', '')}.html",
                "properties": {
                    "tags": [
                        "security",
                        severity.lower(),
                        vuln_name.lower().replace(" ", "-"),
                    ],
                    "precision": f.get("confidence", "tentative").lower(),
                },
            }
            if cwe_data:
                rule["properties"]["cwe"] = cwe_data.get("cwe", "N/A")
                rule["properties"]["cvss"] = cwe_data.get("cvss", "N/A")
                rule["properties"]["owasp"] = cwe_data.get("owasp", "N/A")
            sarif_rules.append(rule)

            result = {
                "ruleId": rule_id,
                "ruleIndex": i,
                "level": level,
                "message": {"text": f.get("description", vuln_name)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("url", "")},
                            "region": {
                                "snippet": {
                                    "text": f"Parameter: {f.get('parameter', 'N/A')} | Payload: {f.get('payload', 'N/A')}"
                                }
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": severity,
                    "confidence": f.get("confidence", "Tentative"),
                    "evidence": f.get("evidence", ""),
                    "remediation": f.get("remediation", ""),
                },
            }
            sarif_results.append(result)

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.tool_name,
                            "version": self.tool_version,
                            "informationUri": "https://github.com/cloudixsai/proxy-suite",
                            "rules": sarif_rules,
                        }
                    },
                    "results": sarif_results,
                    "properties": {
                        "target": self.scan_target,
                        "scan_start": self.start_time.isoformat(),
                        "scan_end": self.end_time.isoformat() if self.end_time else "",
                    },
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2)

    def _generate_html(self, findings: list[dict]) -> str:
        """Generate a professional HTML report with styling."""
        summary = self.get_summary(findings)
        findings_sorted = sorted(
            findings,
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Info"), 0),
            reverse=True,
        )

        def esc(text):
            """Escape HTML special characters using stdlib."""
            return html.escape(str(text), quote=True)

        # Build risk score
        total_score = summary["score"]
        max_score = summary["max_score"] if summary["max_score"] > 0 else 1
        risk_pct = min(100, int((total_score / max_score) * 100))
        risk_label = "Low"
        risk_color = "#3fb950"
        if risk_pct > 70:
            risk_label = "Critical"
            risk_color = "#ff4040"
        elif risk_pct > 50:
            risk_label = "High"
            risk_color = "#f85149"
        elif risk_pct > 25:
            risk_label = "Medium"
            risk_color = "#d29922"

        findings_rows = ""
        for f in findings_sorted:
            sev = f.get("severity", "Info")
            sev_color = SEVERITY_COLORS.get(sev, "#8b949e")
            vuln_name = esc(f.get("name", "Unknown"))
            url = esc(f.get("url", ""))
            param = esc(f.get("parameter", ""))
            payload = esc(f.get("payload", ""))
            desc = esc(f.get("description", ""))
            evidence = esc(f.get("evidence", ""))
            remediation = esc(f.get("remediation", ""))
            source = esc(f.get("source", "Passive"))
            confidence = esc(f.get("confidence", ""))

            findings_rows += f"""
            <tr>
                <td><span class="sev-badge" style="background:{sev_color}">{sev}</span></td>
                <td>{vuln_name}</td>
                <td>{url[:80]}...</td>
                <td>{param}</td>
                <td>{confidence}</td>
                <td>{source}</td>
            </tr>
            """

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Scan Report - {esc(self.scan_target)}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
    background: #0d1117; color: #c9d1d9; line-height: 1.6; padding: 0;
}}
.header {{
    background: linear-gradient(135deg, #0d1117 0%, #161b22 50%, #0d1117 100%);
    border-bottom: 3px solid #ff7b00; padding: 40px 60px;
}}
.header h1 {{ color: #ff7b00; font-size: 28px; font-weight: 700; margin-bottom: 8px; }}
.header .meta {{ color: #8b949e; font-size: 14px; }}
.header .meta span {{ color: #58a6ff; }}
.risk-banner {{
    padding: 20px 60px;
    background: {risk_color}15;
    border-bottom: 1px solid #30363d;
    display: flex; align-items: center; gap: 20px;
}}
.risk-badge {{
    display: inline-block; padding: 8px 24px; border-radius: 6px;
    background: {risk_color}; color: white; font-size: 18px; font-weight: 700;
}}
.risk-stats {{ display: flex; gap: 40px; }}
.risk-stat {{ text-align: center; }}
.risk-stat .num {{ font-size: 24px; font-weight: 700; color: {risk_color}; }}
.risk-stat .label {{ font-size: 12px; color: #8b949e; text-transform: uppercase; }}
.container {{ padding: 30px 60px; }}
.section {{ margin-bottom: 40px; }}
.section h2 {{ color: #58a6ff; font-size: 20px; margin-bottom: 16px; padding-bottom: 8px; border-bottom: 2px solid #21262d; }}
table {{ width: 100%; border-collapse: collapse; }}
th {{
    background: #161b22; color: #8b949e; font-size: 12px; text-transform: uppercase;
    padding: 12px 16px; text-align: left; border-bottom: 2px solid #30363d;
}}
td {{ padding: 12px 16px; border-bottom: 1px solid #21262d; font-size: 14px; }}
tr:hover {{ background: #161b22; }}
.sev-badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; color: white; font-size: 11px; font-weight: 600; }}
.detail-card {{
    background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 16px;
}}
.detail-card h3 {{ color: #e6edf3; font-size: 16px; margin-bottom: 8px; }}
.detail-card .desc {{ color: #c9d1d9; margin-bottom: 12px; }}
.detail-card .evidence {{
    background: #0d1117; border: 1px solid #21262d; border-radius: 4px;
    padding: 12px; font-family: 'Consolas', monospace; font-size: 13px; color: #e6edf3;
    white-space: pre-wrap; word-break: break-all; margin-bottom: 12px;
}}
.detail-card .remediation {{
    background: #3fb95010; border-left: 3px solid #3fb950; padding: 12px; border-radius: 0 4px 4px 0;
    color: #7ee787; font-size: 13px;
}}
.detail-card .badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; color: white; font-size: 11px; margin-right: 4px; }}
.cwe-badge {{ background: #58a6ff; }}
.meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }}
.meta-card {{
    background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 16px;
}}
.meta-card .label {{ color: #8b949e; font-size: 11px; text-transform: uppercase; }}
.meta-card .value {{ color: #e6edf3; font-size: 18px; font-weight: 600; }}
.chart-bar {{ height: 24px; background: #21262d; border-radius: 4px; overflow: hidden; margin: 4px 0; }}
.chart-bar-fill {{ height: 100%; border-radius: 4px; }}
.footer {{
    margin-top: 60px; padding: 20px 60px; border-top: 1px solid #21262d;
    color: #484f58; font-size: 12px; text-align: center;
}}
</style>
</head>
<body>
<div class="header">
    <h1>🛡️ CloudixsAI Proxy Suite Scan Report</h1>
    <div class="meta">
        Target: <span>{esc(self.scan_target)}</span> |
        Tool: {self.tool_name} v{self.tool_version} |
        Date: {self.start_time.strftime("%Y-%m-%d %H:%M:%S")}
    </div>
</div>

<div class="risk-banner">
    <div class="risk-badge">{risk_label} Risk</div>
    <div class="risk-stats">
        <div class="risk-stat"><div class="num">{summary["total"]}</div><div class="label">Findings</div></div>
        <div class="risk-stat"><div class="num">{summary["by_severity"]["Critical"]}</div><div class="label">Critical</div></div>
        <div class="risk-stat"><div class="num">{summary["by_severity"]["High"]}</div><div class="label">High</div></div>
        <div class="risk-stat"><div class="num">{summary["by_severity"]["Medium"]}</div><div class="label">Medium</div></div>
        <div class="risk-stat"><div class="num">{risk_pct}%</div><div class="label">Risk Score</div></div>
    </div>
</div>

<div class="container">
    <div class="section">
        <h2>📊 Risk Distribution</h2>
        <div class="meta-grid">
            <div class="meta-card">
                <div class="label">Total Findings</div>
                <div class="value">{summary["total"]}</div>
            </div>
            <div class="meta-card">
                <div class="label">Critical</div>
                <div class="value" style="color:#ff4040">{summary["by_severity"]["Critical"]}</div>
            </div>
            <div class="meta-card">
                <div class="label">High</div>
                <div class="value" style="color:#f85149">{summary["by_severity"]["High"]}</div>
            </div>
            <div class="meta-card">
                <div class="label">Medium</div>
                <div class="value" style="color:#d29922">{summary["by_severity"]["Medium"]}</div>
            </div>
            <div class="meta-card">
                <div class="label">Low</div>
                <div class="value" style="color:#58a6ff">{summary["by_severity"]["Low"]}</div>
            </div>
            <div class="meta-card">
                <div class="label">Info</div>
                <div class="value" style="color:#8b949e">{summary["by_severity"]["Info"]}</div>
            </div>
        </div>
        <div style="margin-top: 16px;">
            <div class="chart-bar">
                <div class="chart-bar-fill" style="width:{risk_pct}%; background: {risk_color};"></div>
            </div>
            <div style="display:flex; justify-content:space-between; font-size:12px; color:#8b949e;">
                <span>0%</span>
                <span>Risk Score: {risk_pct}%</span>
                <span>100%</span>
            </div>
        </div>
    </div>

    <div class="section">
        <h2>🔍 Findings Details</h2>
        <table>
        <thead>
        <tr><th>Severity</th><th>Vulnerability</th><th>URL</th><th>Parameter</th><th>Confidence</th><th>Source</th></tr>
        </thead>
        <tbody>
        {findings_rows}
        </tbody>
        </table>
    </div>

    <div class="section">
        <h2>📋 Detailed Analysis</h2>
        """

        for f in findings_sorted:
            sev = f.get("severity", "Info")
            sev_color = SEVERITY_COLORS.get(sev, "#8b949e")
            vuln_name = esc(f.get("name", "Unknown"))
            url = esc(f.get("url", ""))
            param = esc(f.get("parameter", ""))
            payload = esc(f.get("payload", ""))
            desc = esc(f.get("description", ""))
            evidence = esc(f.get("evidence", ""))
            remediation = esc(f.get("remediation", ""))
            confidence = esc(f.get("confidence", ""))
            cwe_data = CWE_MAPPING.get(f.get("name", ""), {})
            cwe = cwe_data.get("cwe", "N/A")
            cvss = cwe_data.get("cvss", "N/A")
            owasp = cwe_data.get("owasp", "N/A")

            html += f"""
        <div class="detail-card">
            <div>
                <span class="badge sev-badge" style="background:{sev_color}">{sev}</span>
                <span class="badge cwe-badge">{cwe}</span>
                <span class="badge" style="background:#d29922">CVSS {cvss}</span>
                <span class="badge" style="background:#3fb950">{owasp}</span>
            </div>
            <h3>{vuln_name}</h3>
            <div class="meta" style="margin-bottom: 8px;">
                <span>URL: </span><span style="color:#58a6ff">{url}</span>
                {f'| Param: <span style="color:#ff7b00">{param}</span>' if param else ""}
                | Confidence: {confidence}
                {f'| Payload: <span style="color:#f85149">{payload[:100]}</span>' if payload else ""}
            </div>
            <div class="desc">{desc}</div>
            <div class="evidence">{evidence[:2000]}</div>
            <div class="remediation">🛡️ {remediation}</div>
        </div>
        """

        html += """
    </div>
</div>
<div class="footer">
    Generated by CloudixsAI Proxy Suite v{} | {} | {}<br>
    This report is confidential and intended for authorized security testing only.
</div>
</body>
</html>""".format(
            self.tool_version,
            self.start_time.strftime("%Y-%m-%d %H:%M:%S"),
            self.scan_target,
        )

        return html

    def _generate_text(self, findings: list[dict]) -> str:
        """Generate a clean text report for CLI output."""
        summary = self.get_summary(findings)
        findings_sorted = sorted(
            findings,
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Info"), 0),
            reverse=True,
        )

        lines = []
        lines.append("=" * 70)
        lines.append("  CloudixsAI Proxy Suite - Scan Report")
        lines.append(f"  Target: {self.scan_target}")
        lines.append(f"  Date:   {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 70)
        lines.append("")
        lines.append("  Summary:")
        lines.append(f"    Total Findings:    {summary['total']}")
        lines.append(f"    Critical:          {summary['by_severity']['Critical']}")
        lines.append(f"    High:              {summary['by_severity']['High']}")
        lines.append(f"    Medium:            {summary['by_severity']['Medium']}")
        lines.append(f"    Low:               {summary['by_severity']['Low']}")
        lines.append(f"    Info:              {summary['by_severity']['Info']}")
        lines.append(
            f"    Risk Score:        {int((summary['score'] / max(summary['max_score'], 1)) * 100)}%"
        )
        lines.append("")
        lines.append("=" * 70)
        lines.append("  FINDINGS")
        lines.append("=" * 70)

        for i, f in enumerate(findings_sorted, 1):
            sev = f.get("severity", "Info")
            vuln_name = f.get("name", "Unknown")
            url = f.get("url", "")
            param = f.get("parameter", "")
            payload = f.get("payload", "")
            desc = f.get("description", "")
            evidence = f.get("evidence", "")
            remediation = f.get("remediation", "")

            lines.append("")
            lines.append(f"  [{i}] [{sev}] {vuln_name}")
            lines.append(f"      URL:         {url}")
            if param:
                lines.append(f"      Parameter:   {param}")
            if payload:
                lines.append(f"      Payload:     {payload[:100]}")
            lines.append(f"      Description: {desc}")
            if evidence:
                lines.append(f"      Evidence:    {evidence[:200]}")
            lines.append(f"      Remediation: {remediation}")
            lines.append(f"      {'─' * 50}")

        lines.append("")
        lines.append("=" * 70)
        lines.append("  End of report")
        lines.append("=" * 70)
        return "\n".join(lines)
