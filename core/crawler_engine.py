"""
CloudixsAI Proxy - Web Crawler / Spider Engine
Crawls a target domain to discover hidden paths, endpoints, and parameters.
"""

import time
import re
from urllib.parse import urljoin, urlparse
import requests
import urllib3
from PyQt6.QtCore import QObject, pyqtSignal, QThread

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class CrawlerSignals(QObject):
    discovered = pyqtSignal(dict)  # Emits entry_data similar to proxy history
    progress = pyqtSignal(int, int)  # crawled, total_queued
    log = pyqtSignal(str)
    finished = pyqtSignal(int)  # total discovered
    error = pyqtSignal(str)


class CrawlerWorker(QThread):
    def __init__(self, start_url, config=None, parent=None):
        super().__init__(parent)
        self.start_url = start_url
        if not self.start_url.startswith("http://") and not self.start_url.startswith(
            "https://"
        ):
            self.start_url = "https://" + self.start_url

        self.config = config or {}
        self.max_depth = self.config.get("max_depth", 3)
        self.max_pages = self.config.get("max_pages", 100)
        self.delay_ms = self.config.get("delay_ms", 100)

        self.signals = CrawlerSignals()
        self._cancelled = False

        self.visited = set()
        self.queue = [(self.start_url, 0)]  # (url, depth)

        self.domain = urlparse(self.start_url).netloc
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": "CloudixsAI-Proxy/1.0 (Crawler)",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            }
        )

    def cancel(self):
        self._cancelled = True

    def run(self):
        self.signals.log.emit(f"[*] Starting crawl on {self.domain}")
        self.signals.log.emit(
            f"[*] Max Depth: {self.max_depth} | Max Pages: {self.max_pages}"
        )

        count = 0

        while self.queue and count < self.max_pages and not self._cancelled:
            current_url, depth = self.queue.pop(0)

            # Normalize URL (remove fragments)
            current_url = current_url.split("#")[0]

            if current_url in self.visited:
                continue

            self.visited.add(current_url)
            count += 1

            self.signals.progress.emit(count, len(self.queue) + count)
            self.signals.log.emit(f"[{count}] Crawling: {current_url} (Depth: {depth})")

            try:
                if self.delay_ms > 0:
                    time.sleep(self.delay_ms / 1000.0)

                resp = self.session.get(
                    current_url, timeout=10, verify=False, allow_redirects=True
                )

                # Emit finding
                parsed = urlparse(current_url)
                entry_data = {
                    "id": f"crawl_{count}",
                    "method": "GET",
                    "scheme": parsed.scheme,
                    "host": parsed.netloc,
                    "path": parsed.path + ("?" + parsed.query if parsed.query else ""),
                    "status_code": resp.status_code,
                    "mime_type": resp.headers.get("Content-Type", "").split(";")[0],
                    "content_length": len(resp.content),
                    "request_headers": "User-Agent: CloudixsAI-Proxy/1.0 (Crawler)\n",
                    "request_body": "",
                    "response_headers": "\\n".join(
                        f"{k}: {v}" for k, v in resp.headers.items()
                    ),
                    "response_body": resp.text[:50000]
                    if "text" in resp.headers.get("Content-Type", "")
                    else "[Binary/Large Content]",
                }
                self.signals.discovered.emit(entry_data)

                # If HTML, parse for more links
                if (
                    "text/html" in resp.headers.get("Content-Type", "")
                    and depth < self.max_depth
                ):
                    new_links = self._extract_links(resp.text, current_url)
                    for link in new_links:
                        if link not in self.visited and not any(
                            link == q[0] for q in self.queue
                        ):
                            self.queue.append((link, depth + 1))

            except Exception as e:
                self.signals.log.emit(f"[!] Error on {current_url}: {str(e)}")

        if self._cancelled:
            self.signals.log.emit("[!] Crawl cancelled by user")
        else:
            self.signals.log.emit(f"[✓] Crawl finished. Total pages visited: {count}")

        self.signals.finished.emit(count)

    def _extract_links(self, html, base_url):
        links = set()

        # Match href="..."
        hrefs = re.findall(r'href=[\'"]?([^\'" >]+)', html, re.I)
        # Match src="..."
        srcs = re.findall(r'src=[\'"]?([^\'" >]+)', html, re.I)
        # Match action="..." (forms)
        actions = re.findall(r'action=[\'"]?([^\'" >]+)', html, re.I)

        for link in hrefs + srcs + actions:
            if link.startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue

            absolute_url = urljoin(base_url, link)
            parsed_link = urlparse(absolute_url)

            # Only keep links within the same domain
            if parsed_link.netloc == self.domain:
                links.add(absolute_url)

        return links
