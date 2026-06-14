"""
SwiftProxy Security Suite - CLI Runner (Headless Mode)
Handles execution of scans without GUI for CI/CD and AI Agent integration.
"""

import sys
import json
import time
from core.database import DatabaseManager
from core.active_scanner import ActiveScanWorker
from core.crawler_engine import CrawlerWorker
from core.logging_utils import get_logger


logger = get_logger("cli_runner")

class CLIRunner:
    def __init__(self, target_url, config_path=None, report_format="sarif", out_path="report.json"):
        self.target_url = target_url
        self.config_path = config_path
        self.report_format = report_format
        self.out_path = out_path
        self.db = DatabaseManager()
        self.findings = []
        self.config = self._load_config()

    def _load_config(self):
        config = {
            "max_depth": 2,
            "max_pages": 10,
            "delay_ms": 100,
            "sqli": True,
            "xss": True,
            "rce": True,
            "lfi": True,
            "ssti": True,
            "redirect": True,
            "crlf": True
        }
        if self.config_path:
            try:
                import os
                if os.path.exists(self.config_path):
                    with open(self.config_path, "r", encoding="utf-8") as f:
                        config.update(json.load(f))
            except Exception as e:
                logger.warning("Error loading config %s: %s", self.config_path, e)
        return config

    def run(self):
        logger.info("Starting SwiftProxy Headless Scan on: %s", self.target_url)
        
        # We need QCoreApplication to handle signals without GUI
        from PyQt6.QtCore import QCoreApplication
        app = QCoreApplication.instance()
        if not app:
            app = QCoreApplication(sys.argv)

        # 1. Start Crawler
        logger.info("Phase 1: Crawling target (Max Pages: %s)", self.config["max_pages"])
        self.crawler_results = []
        
        def on_discovered(data):
            self.crawler_results.append(data)
            logger.info("[CRAWL] Discovered: %s %s", data.get("method", "GET"), data.get("path", "/"))

        crawler = CrawlerWorker(self.target_url, self.config)
        crawler.signals.discovered.connect(on_discovered)
        crawler.start()
        
        while crawler.isRunning():
            app.processEvents()
            time.sleep(0.05)

        logger.info("Crawl complete. Found %s endpoints.", len(self.crawler_results))

        # 2. Start Active Scan
        logger.info("Phase 2: Active Scanning...")
        self.findings = []
        
        def on_finding(finding):
            self.findings.append(finding)
            logger.warning("[VULN] %s - %s at %s", finding["severity"], finding["name"], finding.get("url", ""))

        for entry in self.crawler_results:
            raw_req = f"{entry.get('method', 'GET')} {entry.get('path', '/')} HTTP/1.1\n"
            raw_req += f"Host: {entry.get('host', '')}\n"
            raw_req += entry.get("request_headers", "")
            if entry.get("request_body"):
                raw_req += f"\n{entry['request_body']}"
            
            logger.info("Scanning %s...", entry.get("path", "/"))
            scanner = ActiveScanWorker(raw_req, self.config)
            scanner.signals.finding.connect(on_finding)
            scanner.start()
            
            while scanner.isRunning():
                app.processEvents()
                time.sleep(0.05)

        # 3. Generate Report
        logger.info("Phase 3: Generating Report...")
        self._generate_report()
        
        # 4. Exit Code
        has_critical = any(f.get('severity') in ['Critical', 'High'] for f in self.findings)
        
        if has_critical:
            logger.error("Scan complete: %s findings. CRITICAL vulnerabilities found. Exiting with code 1.", len(self.findings))
            sys.exit(1)
        else:
            logger.info("Scan complete: %s findings. No critical vulnerabilities found. Exiting with code 0.", len(self.findings))
            sys.exit(0)

    def _generate_report(self):
        if self.report_format == "sarif":
            report = self._to_sarif()
        else:
            report = {"target": self.target_url, "findings": self.findings}
            
        try:
            with open(self.out_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4)
            logger.info("Report saved to %s", self.out_path)
        except Exception as e:
            logger.error("Failed to write report: %s", e)
            sys.exit(2)

    def _to_sarif(self):
        sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "SwiftProxy Security Suite",
                            "version": "1.0.0",
                            "informationUri": "https://swiftproxy.local",
                            "rules": []
                        }
                    },
                    "results": []
                }
            ]
        }
        
        rules = {}
        for f in self.findings:
            rule_id = f.get('name', 'unknown').replace(" ", "_").lower()
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f.get('name', ''),
                    "shortDescription": {"text": f.get('name', '')},
                    "fullDescription": {"text": f.get('description', '')},
                    "help": {"text": f.get('remediation', '')}
                }
            
            level = "warning"
            severity = f.get('severity', '')
            if severity in ["Critical", "High"]:
                level = "error"
            elif severity in ["Info", "Low"]:
                level = "note"
                
            sarif["runs"][0]["results"].append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"Found {f.get('name', '')} in {f.get('parameter', 'URL')}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get('url', '')}
                    }
                }]
            })
            
        sarif["runs"][0]["tool"]["driver"]["rules"] = list(rules.values())
        return sarif
