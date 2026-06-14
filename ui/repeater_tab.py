"""
SwiftProxy - Repeater Tab UI
Send, modify, and resend HTTP requests with full control.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QTextEdit,
    QLabel, QPushButton, QCheckBox, QSpinBox, QTabWidget
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QObject
from core.repeater_engine import RepeaterEngine
from core.i18n import _


class RepeaterWorker(QThread):
    """Background worker to avoid UI freeze during requests."""
    finished = pyqtSignal(dict)

    def __init__(self, engine, raw_request, parent=None):
        super().__init__(parent)
        self.engine = engine
        self.raw_request = raw_request

    def run(self):
        result = self.engine.send_request(self.raw_request)
        self.finished.emit(result)


class RepeaterTab(QWidget):
    """Repeater tab - send and modify HTTP requests."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.engine = RepeaterEngine()
        self.tabs = QTabWidget()
        self.tab_counter = 0
        self._init_ui()
        self._add_repeater_tab()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        # Top controls
        top = QHBoxLayout()
        title = QLabel(_("HTTP Repeater"))
        title.setObjectName("sectionTitle")
        top.addWidget(title)
        top.addStretch()

        new_tab_btn = QPushButton(_("+ New Tab"))
        new_tab_btn.clicked.connect(self._add_repeater_tab)
        top.addWidget(new_tab_btn)
        layout.addLayout(top)

        layout.addWidget(self.tabs)

    def _add_repeater_tab(self, raw_request=None):
        self.tab_counter += 1
        tab = RepeaterSubTab(self.engine, raw_request)
        self.tabs.addTab(tab, _("Request #{count}").format(count=self.tab_counter))
        self.tabs.setCurrentWidget(tab)

    def load_request(self, raw_request):
        """Load a request from proxy history (Send to Repeater)."""
        self._add_repeater_tab(raw_request)


class RepeaterSubTab(QWidget):
    """Individual repeater request/response panel."""

    def __init__(self, engine, raw_request=None, parent=None):
        super().__init__(parent)
        self.engine = engine
        self.worker = None
        self._init_ui(raw_request)

    def _init_ui(self, raw_request):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        # Controls
        ctrl = QHBoxLayout()
        self.send_btn = QPushButton(_("Send"))
        self.send_btn.setObjectName("sendBtn")
        self.send_btn.clicked.connect(self._send)
        ctrl.addWidget(self.send_btn)

        self.follow_redirect = QCheckBox(_("Follow Redirects"))
        self.follow_redirect.setChecked(True)
        ctrl.addWidget(self.follow_redirect)

        lbl = QLabel(_("Timeout (s):"))
        ctrl.addWidget(lbl)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(1, 120)
        self.timeout_spin.setValue(30)
        ctrl.addWidget(self.timeout_spin)

        ctrl.addStretch()
        self.status_label = QLabel("")
        ctrl.addWidget(self.status_label)
        layout.addLayout(ctrl)

        # Request / Response splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)

        req_w = QWidget()
        req_l = QVBoxLayout(req_w)
        req_l.setContentsMargins(0, 0, 0, 0)
        req_lbl = QLabel(_("Request"))
        req_lbl.setObjectName("sectionTitle")
        req_l.addWidget(req_lbl)
        self.req_text = QTextEdit()
        default_req = raw_request or (
            "GET /get HTTP/1.1\n"
            "Host: httpbin.org\n"
            "User-Agent: SwiftProxy/1.0\n"
            "Accept: */*\n\n"
        )
        self.req_text.setPlainText(default_req)
        req_l.addWidget(self.req_text)

        res_w = QWidget()
        res_l = QVBoxLayout(res_w)
        res_l.setContentsMargins(0, 0, 0, 0)
        res_lbl = QLabel(_("Response"))
        res_lbl.setObjectName("sectionTitle")
        res_l.addWidget(res_lbl)
        self.res_text = QTextEdit()
        self.res_text.setReadOnly(True)
        self.res_text.setPlaceholderText(_("Response will appear here after sending..."))
        res_l.addWidget(self.res_text)

        splitter.addWidget(req_w)
        splitter.addWidget(res_w)
        splitter.setSizes([500, 500])
        layout.addWidget(splitter)

    def _send(self):
        raw = self.req_text.toPlainText().strip()
        if not raw:
            return
        self.send_btn.setEnabled(False)
        self.send_btn.setText(_("Sending..."))
        self.status_label.setText(_("Connecting..."))
        self.engine.timeout = self.timeout_spin.value()
        self.engine.follow_redirects = self.follow_redirect.isChecked()

        self.worker = RepeaterWorker(self.engine, raw)
        self.worker.finished.connect(self._on_response)
        self.worker.start()

    def _on_response(self, result):
        self.send_btn.setEnabled(True)
        self.send_btn.setText(_("Send"))
        if result.get("success"):
            self.res_text.setPlainText(result["raw_response"])
            sc = result["status_code"]
            cl = result.get("content_length", 0)
            ms = result.get("elapsed_ms", 0)
            color = "#3fb950" if sc < 400 else "#f85149"
            self.status_label.setText(_("Status: {sc} | Length: {cl} | Time: {ms}ms").format(sc=sc, cl=cl, ms=ms))
            self.status_label.setStyleSheet(f"color: {color}; font-weight: bold;")
        else:
            self.res_text.setPlainText(result.get("error", _("Unknown error")))
            self.status_label.setText(_("Error"))
            self.status_label.setStyleSheet("color: #f85149; font-weight: bold;")
