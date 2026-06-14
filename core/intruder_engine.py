"""
SwiftProxy Security Suite - Intruder/Fuzzer Engine
Automates sending modified requests with payloads from wordlists.
"""

import requests
import time
import urllib3
from PyQt6.QtCore import QObject, pyqtSignal, QThread

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class IntruderSignals(QObject):
    progress = pyqtSignal(int, int)  # current, total
    result = pyqtSignal(dict)
    finished = pyqtSignal()
    error = pyqtSignal(str)


class IntruderWorker(QThread):
    """Background worker for running intruder attacks."""

    def __init__(self, raw_request, payloads, marker="§", parent=None):
        super().__init__(parent)
        self.raw_request = raw_request
        self.payloads = payloads
        self.marker = marker
        self.signals = IntruderSignals()
        self._is_cancelled = False
        self.timeout = 15
        self.throttle_ms = 0

    def cancel(self):
        self._is_cancelled = True

    def run(self):
        total = len(self.payloads)
        for i, payload in enumerate(self.payloads):
            if self._is_cancelled:
                break

            modified_request = self.raw_request.replace(
                f"{self.marker}", payload, 1
            )

            try:
                lines = modified_request.strip().split('\n')
                first_parts = lines[0].strip().split()
                method = first_parts[0].upper()
                url = first_parts[1]

                headers = {}
                body = ""
                header_end = False
                body_lines = []
                for line in lines[1:]:
                    line = line.rstrip('\r')
                    if line == "" and not header_end:
                        header_end = True
                        continue
                    if header_end:
                        body_lines.append(line)
                    elif ':' in line:
                        k, v = line.split(':', 1)
                        headers[k.strip()] = v.strip()
                body = '\n'.join(body_lines)

                if not url.startswith(('http://', 'https://')):
                    host = headers.get('Host', '')
                    scheme = 'https' if '443' in host else 'http'
                    url = f"{scheme}://{host}{url}"

                from core.session_engine import SessionEngine
                method, url, headers, body = SessionEngine.get_instance().process_requests_args(method, url, headers, body)

                start = time.time()
                resp = requests.request(
                    method=method, url=url, headers=headers,
                    data=body if body else None,
                    timeout=self.timeout, verify=False,
                    allow_redirects=False
                )
                elapsed = int((time.time() - start) * 1000)

                headers_str = '\n'.join(f"{k}: {v}" for k, v in resp.headers.items())
                SessionEngine.get_instance().process_response(resp.text, headers_str)

                self.signals.result.emit({
                    "payload": payload,
                    "status_code": resp.status_code,
                    "length": len(resp.content),
                    "elapsed_ms": elapsed,
                    "error": ""
                })

            except Exception as e:
                self.signals.result.emit({
                    "payload": payload,
                    "status_code": 0,
                    "length": 0,
                    "elapsed_ms": 0,
                    "error": str(e)
                })

            self.signals.progress.emit(i + 1, total)

            if self.throttle_ms > 0:
                time.sleep(self.throttle_ms / 1000.0)

        self.signals.finished.emit()
