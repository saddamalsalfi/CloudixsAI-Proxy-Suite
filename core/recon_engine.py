"""
CloudixsAI Proxy - Recon Engine
Handles domain information gathering, IP resolution, whois, and subdomains.
"""

import socket
import dns.resolver
import whois
import threading
import requests
from PyQt6.QtCore import QObject, pyqtSignal
from core.logging_utils import get_logger
from core.recon_utils import (
    COMMON_PORTS,
    DNS_RECORD_TYPES,
    detect_tech_stack,
    extract_api_paths,
    format_dns_records,
)


logger = get_logger("recon_engine")


class ReconSignals(QObject):
    info_updated = pyqtSignal(str, str, str)  # host, info_type, content
    error = pyqtSignal(str, str)  # host, error_msg


class ReconEngine(QObject):
    def __init__(self, db_manager):
        super().__init__()
        self.db = db_manager
        self.signals = ReconSignals()

    def run_recon(self, host):
        threading.Thread(target=self._recon_task, args=(host,), daemon=True).start()

    def _recon_task(self, host):
        try:
            # 1. IP Resolution
            try:
                ip = socket.gethostbyname(host)
                self._save_and_emit(host, "IP", ip)
            except Exception as e:
                self.signals.error.emit(host, f"IP Error: {str(e)}")

            # 2. DNS / NS Records
            try:
                dns_records = {}
                for record_type in DNS_RECORD_TYPES:
                    try:
                        answers = dns.resolver.resolve(host, record_type)
                        dns_records[record_type] = [str(rdata) for rdata in answers]
                    except Exception as exc:
                        logger.debug(
                            "DNS lookup failed for %s %s: %s", host, record_type, exc
                        )
                formatted_dns = format_dns_records(dns_records)
                if formatted_dns:
                    self._save_and_emit(host, "DNS Records", formatted_dns)
            except Exception as e:
                logger.debug("DNS collection failed for %s: %s", host, e)

            # 3. WHOIS
            try:
                domain_info = whois.whois(host)
                self._save_and_emit(host, "WHOIS", str(domain_info))
            except Exception as e:
                logger.debug("WHOIS lookup failed for %s: %s", host, e)

            # 4. API Endpoints (Wayback Machine basic check)
            try:
                url = f"http://web.archive.org/cdx/search/cdx?url=*.{host}/*&output=json&fl=original&collapse=urlkey"
                r = requests.get(url, timeout=10)
                if r.status_code == 200:
                    data = r.json()
                    paths = extract_api_paths(data)
                    if paths:
                        self._save_and_emit(host, "API Paths", "\n".join(paths))
            except Exception as exc:
                logger.debug("Wayback API lookup failed for %s: %s", host, exc)

            # 5. Fast Port Scan
            try:
                open_ports = []
                for port in COMMON_PORTS:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1.0)  # 1 sec timeout per port
                    result = sock.connect_ex((host, port))
                    if result == 0:
                        open_ports.append(str(port))
                    sock.close()
                if open_ports:
                    self._save_and_emit(host, "Open Ports", ", ".join(open_ports))
                else:
                    self._save_and_emit(
                        host, "Open Ports", "None found in common ports"
                    )
            except Exception as e:
                self.signals.error.emit(host, f"Port Scan Error: {str(e)}")

            # 6. Tech Stack & Server Info (Headers & HTML)
            try:
                # Fetch main page - use SSL verification by default for safety
                # Disable only if explicitly configured for testing environments
                verify_ssl = True
                try:
                    r = requests.get(f"https://{host}", timeout=5, verify=verify_ssl)
                except requests.exceptions.SSLError:
                    logger.debug(
                        "SSL verification failed for %s, falling back to HTTP", host
                    )
                    r = requests.get(f"http://{host}", timeout=5)
                except Exception:
                    r = requests.get(f"http://{host}", timeout=5)

                tech_stack = detect_tech_stack(r.headers, r.cookies.get_dict(), r.text)

                if tech_stack:
                    self._save_and_emit(
                        host, "Tech Stack & Server", "\n".join(tech_stack)
                    )
                else:
                    self._save_and_emit(
                        host,
                        "Tech Stack & Server",
                        "No specific tech stack info found.",
                    )
            except Exception as e:
                self.signals.error.emit(host, f"Tech Stack Error: {str(e)}")

        except Exception as e:
            self.signals.error.emit(host, f"Recon failed: {str(e)}")

    def _save_and_emit(self, host, info_type, content):
        # Save to DB
        cursor = self.db.conn.cursor()
        cursor.execute(
            "INSERT INTO scope_recon (host, info_type, content) VALUES (?, ?, ?)",
            (host, info_type, content),
        )
        self.db.conn.commit()
        # Emit signal
        self.signals.info_updated.emit(host, info_type, content)

    def get_saved_recon(self, host):
        try:
            cursor = self.db.conn.cursor()
            cursor.execute(
                "SELECT info_type, content FROM scope_recon WHERE host = ? ORDER BY id DESC",
                (host,),
            )
            return cursor.fetchall()
        except Exception as exc:
            logger.debug("Failed to load saved recon for %s: %s", host, exc)
            return []
