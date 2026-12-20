"""
CloudixsAI Proxy Suite - CLI Runner (Headless Mode)
Handles execution of all tools without GUI for CI/CD and terminal usage.
"""

import json
import sys
import time

from core.active_scanner import ActiveScanWorker
from core.crawler_engine import CrawlerWorker
from core.database import DatabaseManager
from core.decoder_engine import DecoderEngine
from core.intruder_engine import IntruderWorker
from core.logging_utils import get_logger
from core.proxy_engine import ProxyEngine
from core.recon_engine import ReconEngine

logger = get_logger("cli_runner")


class CLIRunner:
    def __init__(self, args):
        self.args = args
        self.db = DatabaseManager()
        self.findings = []

    def run(self):
        from PyQt6.QtCore import QCoreApplication

        app = QCoreApplication.instance()
        if not app:
            app = QCoreApplication(sys.argv)

        if self.args.command == "scan":
            self._run_scan(app)
        elif self.args.command == "recon":
            self._run_recon(app)
        elif self.args.command == "proxy":
            self._run_proxy(app)
        elif self.args.command == "decoder":
            self._run_decoder()
        elif self.args.command == "intruder":
            self._run_intruder(app)
        else:
            logger.error("Unknown command")
            sys.exit(2)

    # --- SCANNER ---
    def _run_scan(self, app):
        target_url = self.args.target
        config_path = self.args.config
        report_format = self.args.report_format
        out_path = self.args.out

        config = self._load_scan_config(config_path)
        logger.info("Starting CloudixsAI Proxy Headless Scan on: %s", target_url)

        logger.info("Phase 1: Crawling target (Max Pages: %s)", config["max_pages"])
        self.crawler_results = []

        def on_discovered(data):
            self.crawler_results.append(data)
            logger.info(
                "[CRAWL] Discovered: %s %s",
                data.get("method", "GET"),
                data.get("path", "/"),
            )

        crawler = CrawlerWorker(target_url, config)
        crawler.signals.discovered.connect(on_discovered)
        crawler.start()

        while crawler.isRunning():
            app.processEvents()
            time.sleep(0.05)

        logger.info("Crawl complete. Found %s endpoints.", len(self.crawler_results))

        logger.info("Phase 2: Active Scanning...")
        self.findings = []

        def on_finding(finding):
            self.findings.append(finding)
            logger.warning(
                "[VULN] %s - %s at %s",
                finding["severity"],
                finding["name"],
                finding.get("url", ""),
            )

        for entry in self.crawler_results:
            raw_req = (
                f"{entry.get('method', 'GET')} {entry.get('path', '/')} HTTP/1.1\n"
            )
            raw_req += f"Host: {entry.get('host', '')}\n"
            raw_req += entry.get("request_headers", "")
            if entry.get("request_body"):
                raw_req += f"\n{entry['request_body']}"

            logger.info("Scanning %s...", entry.get("path", "/"))
            scanner = ActiveScanWorker(raw_req, config)
            scanner.signals.finding.connect(on_finding)
            scanner.start()

            while scanner.isRunning():
                app.processEvents()
                time.sleep(0.05)

        logger.info("Phase 3: Generating Report...")
        self._generate_report(target_url, report_format, out_path)

        has_critical = any(
            f.get("severity") in ["Critical", "High"] for f in self.findings
        )
        if has_critical:
            logger.error(
                "Scan complete: %s findings. CRITICAL vulnerabilities found. Exiting with code 1.",
                len(self.findings),
            )
            sys.exit(1)
        else:
            logger.info(
                "Scan complete: %s findings. No critical vulnerabilities found. Exiting with code 0.",
                len(self.findings),
            )
            sys.exit(0)

    def _load_scan_config(self, config_path):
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
            "crlf": True,
        }
        if config_path:
            try:
                import os

                if os.path.exists(config_path):
                    with open(config_path, "r", encoding="utf-8") as f:
                        config.update(json.load(f))
            except Exception as e:
                logger.warning("Error loading config %s: %s", config_path, e)
        return config

    def _generate_report(self, target_url, report_format, out_path):
        if report_format == "sarif":
            report = self._to_sarif()
        else:
            report = {"target": target_url, "findings": self.findings}

        try:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4)
            logger.info("Report saved to %s", out_path)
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
                            "name": "CloudixsAI Proxy Suite",
                            "version": "1.0.0",
                            "rules": [],
                        }
                    },
                    "results": [],
                }
            ],
        }
        rules = {}
        for f in self.findings:
            rule_id = f.get("name", "unknown").replace(" ", "_").lower()
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f.get("name", ""),
                    "shortDescription": {"text": f.get("name", "")},
                    "fullDescription": {"text": f.get("description", "")},
                    "help": {"text": f.get("remediation", "")},
                }
            level = (
                "error"
                if f.get("severity") in ["Critical", "High"]
                else "warning"
                if f.get("severity") == "Medium"
                else "note"
            )
            sarif["runs"][0]["results"].append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {
                        "text": f"Found {f.get('name', '')} in {f.get('parameter', 'URL')}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.get("url", "")}
                            }
                        }
                    ],
                }
            )
        sarif["runs"][0]["tool"]["driver"]["rules"] = list(rules.values())
        return sarif

    # --- RECON ---
    def _run_recon(self, app):
        target = self.args.target
        logger.info("Starting Reconnaissance on: %s", target)

        recon = ReconEngine(self.db)

        def on_info(host, info_type, content):
            logger.info("[%s] %s", info_type, content.replace("\n", " | "))

        def on_error(host, err):
            logger.error("[ERROR] %s", err)

        recon.signals.info_updated.connect(on_info)
        recon.signals.error.connect(on_error)

        recon.run_recon(target)

        logger.info("Waiting for recon tasks to complete (15s)...")
        for _ in range(150):
            app.processEvents()
            time.sleep(0.1)
        logger.info("Reconnaissance complete.")

    # --- PROXY ---
    def _run_proxy(self, app):
        port = self.args.port
        logger.info("Starting Proxy on port: %s", port)
        proxy = ProxyEngine(self.db, port)

        def on_request(data):
            logger.info(
                "[PROXY] %s %s://%s%s - %s",
                data["method"],
                data["scheme"],
                data["host"],
                data["path"],
                data["status_code"],
            )

        proxy.signals.new_request.connect(on_request)

        if not proxy.start():
            logger.error("Failed to start proxy.")
            sys.exit(2)

        logger.info("Proxy is running. Press Ctrl+C to stop.")
        try:
            while True:
                app.processEvents()
                time.sleep(0.1)
        except KeyboardInterrupt:
            proxy.stop()
            logger.info("Proxy stopped.")

    # --- DECODER ---
    def _run_decoder(self):
        text = self.args.text
        encoding = self.args.encoding

        if not text:
            logger.error("Text is required for decoder.")
            sys.exit(2)

        if encoding == "smart":
            results = DecoderEngine.smart_decode(text)
            for res_type, res_text in results:
                logger.info("[Smart Decode - %s] %s", res_type, res_text)
        else:
            result = DecoderEngine.transform(text, encoding)
            logger.info("[%s] %s", encoding, result)

    # --- INTRUDER ---
    def _run_intruder(self, app):
        request_file = self.args.request_file
        wordlist = self.args.wordlist

        if not request_file or not wordlist:
            logger.error("Request file and wordlist are required for intruder.")
            sys.exit(2)

        try:
            with open(request_file, "r", encoding="utf-8") as f:
                raw_request = f.read()
        except Exception as e:
            logger.error("Error reading request file: %s", e)
            sys.exit(2)

        logger.info("Starting Intruder fuzzing...")

        intruder = IntruderWorker(raw_request, [wordlist], "Sniper")

        def on_result(result):
            logger.info(
                "[INTRUDER] Payload: %s | Status: %s | Length: %s",
                result["payload"],
                result["status"],
                result["length"],
            )

        intruder.signals.result.connect(on_result)
        intruder.start()

        while intruder.isRunning():
            app.processEvents()
            time.sleep(0.05)

        logger.info("Intruder fuzzing complete.")
