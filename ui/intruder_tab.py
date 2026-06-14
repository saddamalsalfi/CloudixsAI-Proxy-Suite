"""
SwiftProxy - Intruder/Fuzzer Tab UI
Automated payload injection with results table.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QTextEdit,
    QLabel, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QProgressBar, QSpinBox, QFileDialog, QGroupBox
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from core.intruder_engine import IntruderWorker
from core.i18n import _


class IntruderTab(QWidget):
    """Intruder tab - automated payload fuzzing."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.payloads = []
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        title = QLabel(_("Intruder / Fuzzer"))
        title.setObjectName("sectionTitle")
        layout.addWidget(title)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # ── Top: Request + Payloads ──
        top_splitter = QSplitter(Qt.Orientation.Horizontal)

        # Request editor
        req_group = QGroupBox(_("Target Request (use \u00a7 as injection point)"))
        req_layout = QVBoxLayout(req_group)
        self.req_text = QTextEdit()
        self.req_text.setPlainText(
            "GET /search?q=\u00a7test\u00a7 HTTP/1.1\n"
            "Host: httpbin.org\n"
            "User-Agent: SwiftProxy/1.0\n"
            "Accept: */*\n\n"
        )
        req_layout.addWidget(self.req_text)
        top_splitter.addWidget(req_group)

        # Payloads panel
        pay_group = QGroupBox(_("Payloads"))
        pay_layout = QVBoxLayout(pay_group)

        load_btn = QPushButton(_("Load Wordlist File"))
        load_btn.clicked.connect(self._load_wordlist)
        pay_layout.addWidget(load_btn)

        pay_layout.addWidget(QLabel(_("Or enter payloads (one per line):")))
        self.payloads_text = QTextEdit()
        self.payloads_text.setPlainText("admin\ntest\n' OR 1=1--\n<script>alert(1)</script>\n../../../etc/passwd\nroot\npassword\n123456")
        pay_layout.addWidget(self.payloads_text)

        self.payload_count = QLabel(_("8 payloads loaded"))
        pay_layout.addWidget(self.payload_count)
        top_splitter.addWidget(pay_group)

        splitter.addWidget(top_splitter)

        # ── Controls ──
        ctrl = QHBoxLayout()
        self.start_btn = QPushButton(_("Start Attack"))
        self.start_btn.setObjectName("sendBtn")
        self.start_btn.clicked.connect(self._start_attack)
        ctrl.addWidget(self.start_btn)

        self.stop_btn = QPushButton(_("Stop"))
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_attack)
        ctrl.addWidget(self.stop_btn)

        ctrl.addWidget(QLabel(_("Throttle (ms):")))
        self.throttle_spin = QSpinBox()
        self.throttle_spin.setRange(0, 5000)
        self.throttle_spin.setValue(100)
        ctrl.addWidget(self.throttle_spin)

        ctrl.addStretch()
        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(300)
        ctrl.addWidget(self.progress_bar)

        ctrl_widget = QWidget()
        ctrl_widget.setLayout(ctrl)
        splitter.addWidget(ctrl_widget)

        # ── Results Table ──
        results_group = QGroupBox(_("Results"))
        results_layout = QVBoxLayout(results_group)
        self.results_table = QTableWidget(0, 5)
        self.results_table.setHorizontalHeaderLabels([
            "#", _("Payload"), _("Status"), _("Length"), _("Time (ms)")
        ])
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.verticalHeader().setVisible(False)
        results_layout.addWidget(self.results_table)
        splitter.addWidget(results_group)

        splitter.setSizes([300, 50, 300])
        layout.addWidget(splitter)

    def load_request(self, raw_request):
        """Load a request from proxy history."""
        self.req_text.setPlainText(raw_request)

    def _load_wordlist(self):
        path, _ext = QFileDialog.getOpenFileName(self, _("Load Wordlist"), "", _("Text Files (*.txt);;All Files (*)"))
        if path:
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                self.payloads_text.setPlainText(content)
                count = len([l for l in content.strip().split('\n') if l.strip()])
                self.payload_count.setText(_("{count} payloads loaded").format(count=count))
            except Exception as e:
                self.payload_count.setText(_("Error loading file: {e}").format(e=e))

    def _start_attack(self):
        raw = self.req_text.toPlainText().strip()
        payloads_text = self.payloads_text.toPlainText().strip()
        if not raw or not payloads_text:
            return

        self.payloads = [p.strip() for p in payloads_text.split('\n') if p.strip()]
        if not self.payloads:
            return

        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)
        self.progress_bar.setMaximum(len(self.payloads))
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.payload_count.setText(_("Running {count} payloads...").format(count=len(self.payloads)))

        self.worker = IntruderWorker(raw, self.payloads, marker="\u00a7")
        self.worker.throttle_ms = self.throttle_spin.value()
        self.worker.signals.result.connect(self._on_result)
        self.worker.signals.progress.connect(self._on_progress)
        self.worker.signals.finished.connect(self._on_finished)
        self.worker.start()

    def _stop_attack(self):
        if self.worker:
            self.worker.cancel()

    def _on_result(self, data):
        row = 0
        current_count = self.results_table.rowCount()
        self.results_table.insertRow(row)
        self.results_table.setItem(row, 0, QTableWidgetItem(str(current_count + 1)))
        self.results_table.setItem(row, 1, QTableWidgetItem(data["payload"]))

        status = str(data["status_code"])
        s_item = QTableWidgetItem(status)
        if status.startswith("2"):
            s_item.setForeground(QColor("#3fb950"))
        elif status.startswith("4") or status.startswith("5"):
            s_item.setForeground(QColor("#f85149"))
        self.results_table.setItem(row, 2, s_item)
        self.results_table.setItem(row, 3, QTableWidgetItem(str(data["length"])))
        self.results_table.setItem(row, 4, QTableWidgetItem(str(data["elapsed_ms"])))

    def _on_progress(self, current, total):
        self.progress_bar.setValue(current)
        self.payload_count.setText(_("Progress: {current}/{total}").format(current=current, total=total))

    def _on_finished(self):
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.payload_count.setText(_("Completed - {count} results").format(count=self.results_table.rowCount()))
