"""
SwiftProxy Security Suite - Intruder/Fuzzer Engine
Automates sending modified requests with payloads from wordlists.
"""

import requests
import time
import urllib3
import re
import itertools
from concurrent.futures import ThreadPoolExecutor, as_completed
from PyQt6.QtCore import QObject, pyqtSignal, QThread

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class IntruderSignals(QObject):
    progress = pyqtSignal(int, int)  # current, total
    result = pyqtSignal(dict)
    finished = pyqtSignal()
    error = pyqtSignal(str)


class IntruderWorker(QThread):
    """Background worker for running multi-directional intruder attacks."""

    def __init__(self, raw_request, payloads_list, attack_type="Sniper", marker="§", parent=None):
        super().__init__(parent)
        self.raw_request = raw_request
        self.payloads_list = payloads_list
        self.attack_type = attack_type
        self.marker = marker
        self.signals = IntruderSignals()
        self._is_cancelled = False
        self.timeout = 15
        self.throttle_ms = 0
        self.max_workers = 10

    def cancel(self):
        self._is_cancelled = True

    def _generate_requests(self):
        pattern = re.compile(r'§(.*?)§')
        matches = list(pattern.finditer(self.raw_request))
        
        if not matches:
            # Fallback for old marker style without closing boundary
            if "§" in self.raw_request:
                reqs = []
                payloads = self.payloads_list[0] if self.payloads_list else []
                for p in payloads:
                    reqs.append((p, self.raw_request.replace("§", p, 1)))
                return reqs
            return []

        reqs = []
        if self.attack_type == "Sniper":
            payloads = self.payloads_list[0] if self.payloads_list else []
            for match_idx, match in enumerate(matches):
                for payload in payloads:
                    req = self.raw_request
                    offset = 0
                    for i, m in enumerate(matches):
                        start = m.start() + offset
                        end = m.end() + offset
                        replacement = payload if i == match_idx else m.group(1)
                        req = req[:start] + replacement + req[end:]
                        offset += len(replacement) - (end - start)
                    reqs.append((payload, req))
                    
        elif self.attack_type == "Battering Ram":
            payloads = self.payloads_list[0] if self.payloads_list else []
            for payload in payloads:
                req = self.raw_request
                offset = 0
                for m in matches:
                    start = m.start() + offset
                    end = m.end() + offset
                    replacement = payload
                    req = req[:start] + replacement + req[end:]
                    offset += len(replacement) - (end - start)
                reqs.append((payload, req))
                
        elif self.attack_type == "Pitchfork":
            for p_tuple in zip(*self.payloads_list):
                req = self.raw_request
                offset = 0
                for i, m in enumerate(matches):
                    start = m.start() + offset
                    end = m.end() + offset
                    replacement = p_tuple[i] if i < len(p_tuple) else m.group(1)
                    req = req[:start] + replacement + req[end:]
                    offset += len(replacement) - (end - start)
                reqs.append((", ".join(p_tuple), req))
                
        elif self.attack_type == "Cluster Bomb":
            for p_tuple in itertools.product(*self.payloads_list):
                req = self.raw_request
                offset = 0
                for i, m in enumerate(matches):
                    start = m.start() + offset
                    end = m.end() + offset
                    replacement = p_tuple[i] if i < len(p_tuple) else m.group(1)
                    req = req[:start] + replacement + req[end:]
                    offset += len(replacement) - (end - start)
                reqs.append((", ".join(p_tuple), req))
                
        return reqs

    def _send_request(self, payload_display, modified_request):
        try:
            lines = modified_request.strip().split('\n')
            first_parts = lines[0].strip().split()
            method = first_parts[0].upper()
            url = first_parts[1]

            headers = {}
            body_lines = []
            header_end = False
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
            
            # Recalculate content-length natively by requests
            h = {k: v for k, v in headers.items() if k.lower() != 'content-length'}

            start = time.time()
            resp = requests.request(
                method=method, url=url, headers=h,
                data=body if body else None,
                timeout=self.timeout, verify=False,
                allow_redirects=False
            )
            elapsed = int((time.time() - start) * 1000)

            headers_str = '\n'.join(f"{k}: {v}" for k, v in resp.headers.items())
            SessionEngine.get_instance().process_response(resp.text, headers_str)

            return {
                "payload": payload_display,
                "status_code": resp.status_code,
                "length": len(resp.content),
                "elapsed_ms": elapsed,
                "error": ""
            }
        except Exception as e:
            return {
                "payload": payload_display,
                "status_code": 0,
                "length": 0,
                "elapsed_ms": 0,
                "error": str(e)
            }

    def run(self):
        reqs = self._generate_requests()
        total = len(reqs)
        
        if total == 0:
            self.signals.finished.emit()
            return

        completed = 0
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_req = {}
            for payload_display, req_text in reqs:
                if self._is_cancelled:
                    break
                
                if self.throttle_ms > 0:
                    time.sleep(self.throttle_ms / 1000.0)
                    
                future = executor.submit(self._send_request, payload_display, req_text)
                future_to_req[future] = payload_display

            for future in as_completed(future_to_req):
                if self._is_cancelled:
                    break
                result = future.result()
                self.signals.result.emit(result)
                completed += 1
                self.signals.progress.emit(completed, total)

        self.signals.finished.emit()
