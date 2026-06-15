"""
SwiftProxy - Intruder/Fuzzer Tab UI
Automated payload injection with results table.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QTextEdit,
    QLabel, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QProgressBar, QSpinBox, QFileDialog, QGroupBox,
    QComboBox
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
        pay_group = QGroupBox(_("Payloads Configuration"))
        pay_layout = QVBoxLayout(pay_group)

        # Attack Type selection
        type_layout = QHBoxLayout()
        type_layout.addWidget(QLabel(_("Attack Type:")))
        self.attack_type_combo = QComboBox()
        self.attack_type_combo.addItems(["Sniper", "Battering Ram", "Pitchfork", "Cluster Bomb"])
        self.attack_type_combo.currentTextChanged.connect(self._on_attack_type_changed)
        type_layout.addWidget(self.attack_type_combo)
        pay_layout.addLayout(type_layout)

        # Payload sets control
        set_layout = QHBoxLayout()
        set_layout.addWidget(QLabel(_("Payload Set:")))
        self.payload_set_combo = QComboBox()
        self.payload_set_combo.addItem("1")
        self.payload_set_combo.currentIndexChanged.connect(self._on_payload_set_changed)
        set_layout.addWidget(self.payload_set_combo)
        pay_layout.addLayout(set_layout)

        load_btn = QPushButton(_("Load Wordlist File"))
        load_btn.clicked.connect(self._load_wordlist)
        pay_layout.addWidget(load_btn)

        pay_layout.addWidget(QLabel(_("Or enter payloads (one per line):")))
        self.payloads_text = QTextEdit()
        self.payloads_text.setPlainText("admin\ntest\n' OR 1=1--\n<script>alert(1)</script>\n../../../etc/passwd\nroot\npassword\n123456")
        self.payloads_text.textChanged.connect(self._save_current_payload_set)
        pay_layout.addWidget(self.payloads_text)

        self.payload_count = QLabel(_("8 payloads loaded in current set"))
        pay_layout.addWidget(self.payload_count)
        top_splitter.addWidget(pay_group)

        # Initialize payload sets memory
        self.payload_sets = {0: self.payloads_text.toPlainText()}
        self.current_set_idx = 0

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

    def _on_attack_type_changed(self, text):
        import re
        # Count injection points
        req = self.req_text.toPlainText()
        pattern = re.compile(r'§(.*?)§')
        count = len(list(pattern.finditer(req)))
        if count == 0 and "§" in req:
            count = 1  # Fallback

        if text in ["Pitchfork", "Cluster Bomb"]:
            # Needs multiple payload sets based on count
            target_sets = max(1, count)
        else:
            # Sniper and Battering Ram use only 1 set
            target_sets = 1

        current_sets = self.payload_set_combo.count()
        if target_sets > current_sets:
            for i in range(current_sets, target_sets):
                self.payload_set_combo.addItem(str(i + 1))
                if i not in self.payload_sets:
                    self.payload_sets[i] = ""
        elif target_sets < current_sets:
            for i in range(current_sets - 1, target_sets - 1, -1):
                self.payload_set_combo.removeItem(i)

    def _on_payload_set_changed(self, idx):
        if idx < 0: return
        self.current_set_idx = idx
        self.payloads_text.blockSignals(True)
        self.payloads_text.setPlainText(self.payload_sets.get(idx, ""))
        self.payloads_text.blockSignals(False)
        self._update_payload_count()

    def _save_current_payload_set(self):
        self.payload_sets[self.current_set_idx] = self.payloads_text.toPlainText()
        self._update_payload_count()

    def _update_payload_count(self):
        content = self.payloads_text.toPlainText()
        count = len([l for l in content.strip().split('\n') if l.strip()])
        self.payload_count.setText(_("{count} payloads in current set").format(count=count))

    def _load_wordlist(self):
        path, _ext = QFileDialog.getOpenFileName(self, _("Load Wordlist"), "G:/SwiftEx/SwiftProxySecuritySuite/wordlists", _("Text Files (*.txt);;All Files (*)"))
        if path:
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                self.payloads_text.setPlainText(content)
                self._save_current_payload_set()
            except Exception as e:
                self.payload_count.setText(_("Error loading file: {e}").format(e=e))

    def _start_attack(self):
        raw = self.req_text.toPlainText().strip()
        if not raw:
            return

        attack_type = self.attack_type_combo.currentText()
        
        payloads_list = []
        for i in range(self.payload_set_combo.count()):
            content = self.payload_sets.get(i, "")
            pset = [p.strip() for p in content.split('\n') if p.strip()]
            if not pset:
                return # Can't start if a required set is empty
            payloads_list.append(pset)

        if not payloads_list:
            return

        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)
        
        # Calculate total requests based on attack type
        import re
        pattern = re.compile(r'§(.*?)§')
        matches_count = len(list(pattern.finditer(raw)))
        if matches_count == 0 and "§" in raw:
            matches_count = 1

        if attack_type == "Sniper":
            total = len(payloads_list[0]) * max(1, matches_count)
        elif attack_type == "Battering Ram":
            total = len(payloads_list[0])
        elif attack_type == "Pitchfork":
            total = min([len(s) for s in payloads_list])
        elif attack_type == "Cluster Bomb":
            total = 1
            for s in payloads_list:
                total *= len(s)

        self.progress_bar.setMaximum(total)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.payload_count.setText(_("Running {count} payloads...").format(count=total))

        self.worker = IntruderWorker(raw, payloads_list, attack_type=attack_type, marker="\u00a7")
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
