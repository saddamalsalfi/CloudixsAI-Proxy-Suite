"""
SwiftProxy - Scanner Tab UI
Displays passive scan findings + active vulnerability scanner controls.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QTableWidget,
    QTableWidgetItem, QTextEdit, QLabel, QPushButton, QHeaderView,
    QComboBox, QTabWidget, QGroupBox, QCheckBox, QSpinBox, QProgressBar,
    QGridLayout, QFrame, QMenu, QFileDialog, QMessageBox, QLineEdit
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QAction, QTextCursor
from core.scanner_engine import PassiveScanner
from core.active_scanner import ActiveScanWorker
from core.i18n import _


class ScannerTab(QWidget):
    """Scanner tab - passive + active vulnerability scanning."""

    def __init__(self, db_manager, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.scanner = PassiveScanner()
        self.scanner.signals.finding.connect(self._on_finding)
        self.active_worker = None
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        # ── Sub-tabs: Findings / Active Scan ──
        self.sub_tabs = QTabWidget()
        self.sub_tabs.setStyleSheet("""
            QTabWidget::pane { border: none; background: #0d1117; }
            QTabBar::tab {
                background: #161b22; color: #8b949e; padding: 8px 20px;
                border: 1px solid #21262d; border-bottom: none; margin-right: 2px;
            }
            QTabBar::tab:selected { background: #0d1117; color: #ff7b00; border-bottom: 2px solid #ff7b00; }
        """)

        # ═══ TAB 1: FINDINGS ═══
        findings_widget = QWidget()
        findings_layout = QVBoxLayout(findings_widget)
        findings_layout.setContentsMargins(0, 6, 0, 0)

        # Top bar
        top = QHBoxLayout()
        title = QLabel(_("Vulnerability Findings"))
        title.setObjectName("sectionTitle")
        top.addWidget(title)
        top.addStretch()

        top.addWidget(QLabel(_("Filter:")))
        self.severity_filter = QComboBox()
        self.severity_filter.addItems([_("All"), _("Critical"), _("High"), _("Medium"), _("Low"), _("Info")])
        self.severity_filter.currentTextChanged.connect(self._filter_severity)
        top.addWidget(self.severity_filter)

        self.source_filter = QComboBox()
        self.source_filter.addItems([_("All Sources"), _("Active"), _("Passive")])
        self.source_filter.currentTextChanged.connect(self._filter_table)
        top.addWidget(self.source_filter)

        self.count_label = QLabel(_("0 findings"))
        self.count_label.setStyleSheet("font-weight: bold; color: #ff7b00;")
        top.addWidget(self.count_label)

        self.btn_export_report = QPushButton(_("📊 Export Report"))
        self.btn_export_report.setStyleSheet("""
            QPushButton {
                background: #21262d; color: #58a6ff; font-weight: bold;
                padding: 6px 16px; border-radius: 4px; border: 1px solid #30363d;
            }
            QPushButton:hover { background: #30363d; }
            QPushButton:disabled { color: #484f58; }
        """)
        self.btn_export_report.setEnabled(False)
        self.btn_export_report.clicked.connect(self._export_report)
        top.addWidget(self.btn_export_report)

        clear_btn = QPushButton(_("Clear"))
        clear_btn.setObjectName("dangerBtn")
        clear_btn.clicked.connect(self._clear)
        top.addWidget(clear_btn)
        findings_layout.addLayout(top)

        # Main splitter
        splitter = QSplitter(Qt.Orientation.Vertical)

        # Findings table
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "#", _("Source"), _("Severity"), _("Vulnerability"), _("URL"), _("Parameter"), _("Confidence")
        ])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.setColumnWidth(0, 40)
        self.table.setColumnWidth(1, 65)
        self.table.setColumnWidth(2, 75)
        self.table.setColumnWidth(5, 100)
        self.table.setColumnWidth(6, 85)
        self.table.currentCellChanged.connect(self._on_row_selected)
        
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._table_context_menu)
        
        splitter.addWidget(self.table)

        # Detail panel
        detail_widget = QWidget()
        detail_layout = QVBoxLayout(detail_widget)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        det_label = QLabel(_("Finding Details"))
        det_label.setObjectName("sectionTitle")
        detail_layout.addWidget(det_label)
        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet("font-family: Consolas, monospace; font-size: 13px;")
        detail_layout.addWidget(self.detail_text)
        splitter.addWidget(detail_widget)
        splitter.setSizes([350, 250])
        findings_layout.addWidget(splitter)

        self.sub_tabs.addTab(findings_widget, f"  {_('Findings')}  ")

        # ═══ TAB 2: ACTIVE SCAN ═══
        active_widget = QWidget()
        active_layout = QVBoxLayout(active_widget)
        active_layout.setContentsMargins(6, 10, 6, 6)

        # Header
        header = QLabel(_("Active Vulnerability Scanner"))
        header.setStyleSheet("font-size: 20px; font-weight: bold; color: #ff7b00; padding: 5px 0;")
        active_layout.addWidget(header)

        subtitle = QLabel(_("Inject payloads to detect SQLi, XSS, RCE, LFI, SSTI, Open Redirect, CRLF"))
        subtitle.setStyleSheet("color: #8b949e; margin-bottom: 10px;")
        active_layout.addWidget(subtitle)

        # Main content splitter
        scan_splitter = QSplitter(Qt.Orientation.Vertical)

        # ── Top: Request + Config ──
        top_splitter = QSplitter(Qt.Orientation.Horizontal)

        # Request editor
        req_group = QGroupBox(_("Target Request"))
        req_group.setStyleSheet("""
            QGroupBox { border: 1px solid #30363d; border-radius: 6px; padding: 12px; margin-top: 8px; }
            QGroupBox::title { color: #58a6ff; font-weight: bold; }
        """)
        req_layout = QVBoxLayout(req_group)
        self.active_req_text = QTextEdit()
        self.active_req_text.setStyleSheet("""
            QTextEdit {
                font-family: 'Cascadia Code', Consolas, monospace; font-size: 13px;
                background: #0d1117; color: #e6edf3; border: 1px solid #21262d;
                border-radius: 4px; padding: 8px;
            }
        """)
        self.active_req_text.setPlaceholderText(_(
            "Paste a raw HTTP request here, or use 'Send to Scanner' from Proxy history.\n\n"
            "Example:\n"
            "GET /search?q=test&page=1 HTTP/1.1\n"
            "Host: example.com\n"
            "User-Agent: SwiftProxy/1.0\n"
            "Accept: */*"
        ))
        req_layout.addWidget(self.active_req_text)
        
        self.chk_force_https = QCheckBox(_("Force HTTPS (Use port 443)"))
        self.chk_force_https.setChecked(False)
        self.chk_force_https.setStyleSheet("color: #58a6ff;")
        req_layout.addWidget(self.chk_force_https)
        
        top_splitter.addWidget(req_group)

        # Config panel
        config_group = QGroupBox(_("Scan Configuration"))
        config_group.setStyleSheet("""
            QGroupBox { border: 1px solid #30363d; border-radius: 6px; padding: 12px; margin-top: 8px; }
            QGroupBox::title { color: #58a6ff; font-weight: bold; }
        """)
        config_layout = QVBoxLayout(config_group)

        config_layout.addWidget(QLabel(_("Vulnerability Checks:")))
        self.chk_sqli = QCheckBox(_("SQL Injection (Error, Boolean, Time-based)"))
        self.chk_sqli.setChecked(True)
        self.chk_sqli.setStyleSheet("color: #f85149;")
        config_layout.addWidget(self.chk_sqli)

        self.chk_xss = QCheckBox(_("Cross-Site Scripting (Reflected XSS)"))
        self.chk_xss.setChecked(True)
        self.chk_xss.setStyleSheet("color: #f85149;")
        config_layout.addWidget(self.chk_xss)

        self.chk_rce = QCheckBox(_("OS Command Injection (RCE)"))
        self.chk_rce.setChecked(True)
        self.chk_rce.setStyleSheet("color: #ff7b00;")
        config_layout.addWidget(self.chk_rce)

        self.chk_lfi = QCheckBox(_("Path Traversal / LFI"))
        self.chk_lfi.setChecked(True)
        self.chk_lfi.setStyleSheet("color: #ff7b00;")
        config_layout.addWidget(self.chk_lfi)

        self.chk_ssti = QCheckBox(_("Server-Side Template Injection"))
        self.chk_ssti.setChecked(True)
        self.chk_ssti.setStyleSheet("color: #d29922;")
        config_layout.addWidget(self.chk_ssti)

        self.chk_redirect = QCheckBox(_("Open Redirect"))
        self.chk_redirect.setChecked(True)
        self.chk_redirect.setStyleSheet("color: #d29922;")
        config_layout.addWidget(self.chk_redirect)

        self.chk_crlf = QCheckBox(_("CRLF / Header Injection"))
        self.chk_crlf.setChecked(True)
        self.chk_crlf.setStyleSheet("color: #8b949e;")
        config_layout.addWidget(self.chk_crlf)

        self.chk_oast = QCheckBox(_("Out-Of-Band Injection (OAST / Blind)"))
        self.chk_oast.setChecked(False)
        self.chk_oast.setStyleSheet("color: #3fb950; font-weight: bold;")
        config_layout.addWidget(self.chk_oast)

        config_layout.addWidget(self._separator())

        # Settings
        settings_grid = QGridLayout()
        settings_grid.addWidget(QLabel(_("Timeout (s):")), 0, 0)
        self.spin_timeout = QSpinBox()
        self.spin_timeout.setRange(5, 120)
        self.spin_timeout.setValue(15)
        settings_grid.addWidget(self.spin_timeout, 0, 1)

        settings_grid.addWidget(QLabel(_("Delay between requests (ms):")), 1, 0)
        self.spin_delay = QSpinBox()
        self.spin_delay.setRange(0, 5000)
        self.spin_delay.setValue(100)
        settings_grid.addWidget(self.spin_delay, 1, 1)

        settings_grid.addWidget(QLabel(_("Time-based delay (s):")), 2, 0)
        self.spin_time_delay = QSpinBox()
        self.spin_time_delay.setRange(3, 30)
        self.spin_time_delay.setValue(5)
        settings_grid.addWidget(self.spin_time_delay, 2, 1)

        settings_grid.addWidget(QLabel(_("OAST Server URL (e.g. interact.sh):")), 3, 0)
        self.oast_url_input = QLineEdit()
        self.oast_url_input.setPlaceholderText("https://your-server.interact.sh")
        settings_grid.addWidget(self.oast_url_input, 3, 1)

        config_layout.addLayout(settings_grid)

        config_layout.addStretch()
        top_splitter.addWidget(config_group)
        top_splitter.setSizes([500, 300])
        scan_splitter.addWidget(top_splitter)

        # ── Controls Bar ──
        ctrl_widget = QWidget()
        ctrl_layout = QHBoxLayout(ctrl_widget)
        ctrl_layout.setContentsMargins(0, 6, 0, 6)

        self.btn_start_scan = QPushButton(_("🚀 Start Active Scan"))
        self.btn_start_scan.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #f85149, stop:1 #ff7b00);
                color: white; font-weight: bold; font-size: 14px;
                padding: 10px 30px; border-radius: 6px; border: none;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff7b00, stop:1 #ffb000);
            }
            QPushButton:disabled { background: #21262d; color: #484f58; }
        """)
        self.btn_start_scan.clicked.connect(self._start_active_scan)
        ctrl_layout.addWidget(self.btn_start_scan)

        self.btn_stop_scan = QPushButton(_("Stop"))
        self.btn_stop_scan.setObjectName("dangerBtn")
        self.btn_stop_scan.setEnabled(False)
        self.btn_stop_scan.setFixedWidth(100)
        self.btn_stop_scan.clicked.connect(self._stop_active_scan)
        ctrl_layout.addWidget(self.btn_stop_scan)

        ctrl_layout.addStretch()

        self.scan_status = QLabel("")
        self.scan_status.setStyleSheet("color: #8b949e; font-size: 12px;")
        ctrl_layout.addWidget(self.scan_status)

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(250)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 1px solid #30363d; border-radius: 4px; background: #0d1117;
                text-align: center; color: #e6edf3; font-size: 11px; height: 18px;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #f85149, stop:1 #ff7b00);
                border-radius: 3px;
            }
        """)
        ctrl_layout.addWidget(self.progress_bar)
        scan_splitter.addWidget(ctrl_widget)

        # ── Log Output ──
        log_group = QGroupBox(_("Scan Log"))
        log_group.setStyleSheet("""
            QGroupBox { border: 1px solid #30363d; border-radius: 6px; padding: 8px; margin-top: 4px; }
            QGroupBox::title { color: #58a6ff; font-weight: bold; }
        """)
        log_layout = QVBoxLayout(log_group)
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setStyleSheet("""
            QTextEdit {
                font-family: 'Cascadia Code', Consolas, monospace; font-size: 12px;
                background: #0d1117; color: #8b949e; border: none; padding: 6px;
            }
        """)
        self.log_text.setPlaceholderText(_("Scan output will appear here..."))
        log_layout.addWidget(self.log_text)
        scan_splitter.addWidget(log_group)

        scan_splitter.setSizes([350, 45, 250])
        active_layout.addWidget(scan_splitter)

        self.sub_tabs.addTab(active_widget, f"  {_('Active Scan')}  ")

        layout.addWidget(self.sub_tabs)
        self.findings_data = []

    def _separator(self):
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setStyleSheet("color: #21262d;")
        return line

    # ═══════════════ PASSIVE SCANNING ═══════════════

    def scan_entry(self, entry_data):
        """Scan a proxy entry passively."""
        self.scanner.scan_response(entry_data)

    def _on_finding(self, finding):
        """Handle passive scanner finding."""
        finding["source"] = finding.get("source", "Passive")
        self._add_finding_to_table(finding)
        if not self.btn_export_report.isEnabled():
            self.btn_export_report.setEnabled(True)

    def _add_finding_to_table(self, finding):
        self.findings_data.insert(0, finding)
        row = 0
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(str(len(self.findings_data))))

        # Source
        source = finding.get("source", "Passive")
        src_item = QTableWidgetItem(source)
        src_color = "#f85149" if source == "Active" else "#58a6ff"
        src_item.setForeground(QColor(src_color))
        src_item.setData(Qt.ItemDataRole.UserRole + 1, source)
        self.table.setItem(row, 1, src_item)

        # Severity
        sev = finding["severity"]
        sev_item = QTableWidgetItem(sev)
        colors = {"Critical": "#ff4040", "High": "#f85149", "Medium": "#d29922", "Low": "#58a6ff", "Info": "#8b949e"}
        sev_item.setForeground(QColor(colors.get(sev, "#c9d1d9")))
        sev_item.setData(Qt.ItemDataRole.UserRole, sev)
        self.table.setItem(row, 2, sev_item)

        self.table.setItem(row, 3, QTableWidgetItem(finding["name"]))
        self.table.setItem(row, 4, QTableWidgetItem(finding.get("url", "")))
        self.table.setItem(row, 5, QTableWidgetItem(finding.get("parameter", "")))
        self.table.setItem(row, 6, QTableWidgetItem(finding.get("confidence", "")))

        self.count_label.setText(_("{count} findings").format(count=self.table.rowCount()))

    def _on_row_selected(self, row, col, prev_row, prev_col):
        if row < 0 or row >= len(self.findings_data):
            return
        f = self.findings_data[row]
        source = f.get("source", "Passive")
        source_color = "#f85149" if source == "Active" else "#58a6ff"

        sev = f.get("severity", "")
        sev_colors = {"Critical": "#ff4040", "High": "#f85149", "Medium": "#d29922", "Low": "#58a6ff", "Info": "#8b949e"}
        sev_color = sev_colors.get(sev, "#c9d1d9")

        html = "<div style='font-family: Consolas, monospace; padding: 10px;'>"
        html += f"<h2 style='color: {sev_color}; margin: 0;'>{f['name']}</h2>"
        html += f"<span style='background: {source_color}; color: white; padding: 2px 8px; border-radius: 3px; font-size: 11px;'>{source}</span>"
        html += f" <span style='background: {sev_color}; color: white; padding: 2px 8px; border-radius: 3px; font-size: 11px;'>{sev}</span>"
        html += f" <span style='color: #8b949e;'>| Confidence: {f.get('confidence', 'N/A')}</span>"
        html += "<hr style='border-color: #30363d;'>"

        html += f"<p><b style='color: #58a6ff;'>URL:</b> <span style='color: #e6edf3;'>{f.get('url', 'N/A')}</span></p>"

        if f.get("parameter"):
            html += f"<p><b style='color: #58a6ff;'>Parameter:</b> <span style='color: #ff7b00;'>{f['parameter']}</span></p>"
        if f.get("payload"):
            html += f"<p><b style='color: #58a6ff;'>Payload:</b> <code style='background: #161b22; color: #f85149; padding: 2px 6px;'>{self._escape(f['payload'])}</code></p>"

        html += "<h3 style='color: #3fb950; margin-top: 12px;'>Description</h3>"
        html += f"<p style='color: #c9d1d9;'>{f.get('description', 'N/A')}</p>"

        html += "<h3 style='color: #d29922; margin-top: 12px;'>Evidence</h3>"
        html += f"<pre style='background: #161b22; color: #e6edf3; padding: 8px; border-radius: 4px; border: 1px solid #30363d;'>{self._escape(f.get('evidence', 'N/A'))}</pre>"

        html += "<h3 style='color: #58a6ff; margin-top: 12px;'>Remediation</h3>"
        html += f"<p style='color: #c9d1d9;'>{f.get('remediation', 'N/A')}</p>"
        html += "</div>"

        self.detail_text.setHtml(html)

    def _table_context_menu(self, pos):
        row = self.table.rowAt(pos.y())
        if row < 0 or row >= len(self.findings_data):
            return
            
        finding = self.findings_data[row]
        raw_req = finding.get("raw_request")
        
        menu = QMenu(self)
        
        send_active = QAction(_("Send to Active Scanner"), self)
        if not raw_req:
            send_active.setEnabled(False)
        else:
            send_active.triggered.connect(lambda: self._send_finding_to_active(raw_req))
            
        menu.addAction(send_active)
        menu.exec(self.table.viewport().mapToGlobal(pos))
        
    def _send_finding_to_active(self, raw_req):
        self.load_request_for_scan(raw_req)

    def _escape(self, text):
        return str(text).replace('<', '&lt;').replace('>', '&gt;')

    def _filter_severity(self, severity):
        self._filter_table()

    def _filter_table(self):
        severity = self.severity_filter.currentText()
        source = self.source_filter.currentText()

        for row in range(self.table.rowCount()):
            show = True
            # Severity filter
            sev_item = self.table.item(row, 2)
            if severity != _("All") and sev_item:
                if sev_item.data(Qt.ItemDataRole.UserRole) != severity:
                    show = False
            # Source filter
            src_item = self.table.item(row, 1)
            if source != _("All Sources") and src_item:
                if src_item.data(Qt.ItemDataRole.UserRole + 1) != source:
                    show = False
            self.table.setRowHidden(row, not show)

    def _clear(self):
        self.table.setRowCount(0)
        self.findings_data.clear()
        self.scanner.findings.clear()
        self.detail_text.clear()
        self.count_label.setText(_("0 findings"))

    # ═══════════════ ACTIVE SCANNING ═══════════════

    def load_request_for_scan(self, raw_request):
        """Load a request into the active scanner (from Proxy 'Send to Scanner')."""
        self.active_req_text.setPlainText(raw_request)
        self.sub_tabs.setCurrentIndex(1)  # Switch to Active Scan tab

    def _start_active_scan(self):
        raw = self.active_req_text.toPlainText().strip()
        if not raw:
            self.scan_status.setText(_("Please provide a request to scan"))
            self.scan_status.setStyleSheet("color: #f85149;")
            return

        config = {
            "sqli": self.chk_sqli.isChecked(),
            "xss": self.chk_xss.isChecked(),
            "rce": self.chk_rce.isChecked(),
            "lfi": self.chk_lfi.isChecked(),
            "ssti": self.chk_ssti.isChecked(),
            "redirect": self.chk_redirect.isChecked(),
            "crlf": self.chk_crlf.isChecked(),
            "oast": self.chk_oast.isChecked(),
            "oast_url": self.oast_url_input.text().strip(),
            "force_https": self.chk_force_https.isChecked(),
            "timeout": self.spin_timeout.value(),
            "delay_ms": self.spin_delay.value(),
            "time_delay": self.spin_time_delay.value(),
        }

        self.log_text.clear()
        self.progress_bar.setValue(0)
        self.btn_start_scan.setEnabled(False)
        self.btn_stop_scan.setEnabled(True)
        self.scan_status.setText(_("Scanning..."))
        self.scan_status.setStyleSheet("color: #d29922; font-weight: bold;")

        self.active_worker = ActiveScanWorker(raw, config)
        self.active_worker.signals.log.connect(self._on_scan_log)
        self.active_worker.signals.finding.connect(self._on_active_finding)
        self.active_worker.signals.progress.connect(self._on_scan_progress)
        self.active_worker.signals.error.connect(self._on_scan_error)
        self.active_worker.signals.finished.connect(self._on_scan_finished)
        self.active_worker.start()

    def _stop_active_scan(self):
        if self.active_worker:
            self.active_worker.cancel()
            self.scan_status.setText(_("Stopping..."))

    def _on_scan_log(self, msg):
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)
        cursor.insertText(f"{msg}\n")
        self.log_text.setTextCursor(cursor)
        # Auto-scroll to top
        sb = self.log_text.verticalScrollBar()
        sb.setValue(sb.minimum())

    def _on_active_finding(self, finding):
        finding["source"] = "Active"
        self._add_finding_to_table(finding)
        # Save to DB
        self.db.add_scan_result(
            target_url=finding.get("url", ""),
            vuln_type=finding["name"],
            severity=finding["severity"],
            confidence=finding.get("confidence", "Tentative"),
            description=finding.get("description", ""),
            evidence=finding.get("evidence", ""),
            remediation=finding.get("remediation", ""),
        )

    def _on_scan_progress(self, stage, current, total):
        pct = int((current / total) * 100) if total > 0 else 0
        self.progress_bar.setMaximum(total)
        self.progress_bar.setValue(current)
        self.scan_status.setText(f"{stage}: {current}/{total} ({pct}%)")

    def _on_scan_error(self, msg):
        self._on_scan_log(f"❌ ERROR: {msg}")
        self.scan_status.setText(f"Error: {msg}")
        self.scan_status.setStyleSheet("color: #f85149; font-weight: bold;")

    def _on_scan_finished(self, count):
        self.btn_start_scan.setEnabled(True)
        self.btn_stop_scan.setEnabled(False)
        self.progress_bar.setValue(self.progress_bar.maximum())

        if count > 0:
            self.scan_status.setText(_("Scan complete — {count} vulnerabilities found!").format(count=count))
            self.scan_status.setStyleSheet("color: #f85149; font-weight: bold;")
            # Switch to findings tab to show results
            self.sub_tabs.setCurrentIndex(0)
        else:
            self.scan_status.setText(_("Scan complete — No vulnerabilities found"))
            self.scan_status.setStyleSheet("color: #3fb950; font-weight: bold;")

    # ═══════════════ REPORT EXPORT ═══════════════

    def _export_report(self):
        """Export scan findings as a professional report."""
        if not self.findings_data:
            QMessageBox.information(
                self,
                _("Export Report"),
                _("No findings to export. Run a scan first to generate findings.")
            )
            return

        # Build HTML report directly and save to user-chosen path
        # First get target URL from findings
        target = self.findings_data[0].get("url", "unknown")
        if not target or target == "unknown":
            target = "swiftproxy_scan"

        # Ask user for save location with default filename
        from datetime import datetime
        default_name = f"swiftproxy_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"

        file_path, selected_filter = QFileDialog.getSaveFileName(
            self,
            _("Save Scan Report"),
            default_name,
            "HTML Report (*.html);;JSON Report (*.json);;SARIF Report (*.sarif);;Text Report (*.txt)"
        )

        if not file_path:
            return  # User cancelled

        # Determine format from extension
        ext = file_path.rsplit(".", 1)[-1].lower() if "." in file_path else "html"
        if ext not in ("html", "json", "sarif", "txt"):
            ext = "html"
            file_path += ".html"

        # Ensure parent directory exists
        import os
        parent_dir = os.path.dirname(file_path)
        if parent_dir and not os.path.exists(parent_dir):
            try:
                os.makedirs(parent_dir, exist_ok=True)
            except Exception as e:
                QMessageBox.critical(self, _("Export Error"), _("Cannot create directory: {error}").format(error=str(e)))
                return

        try:
            # Generate the report directly without ReportEngine (simpler approach)
            from core.report_engine import ReportEngine
            report_engine = ReportEngine(scan_target=target, tool_version="2.0.0")
            saved_path = report_engine.generate(
                self.findings_data,
                output_format=ext,
                output_path=file_path
            )

            QMessageBox.information(
                self,
                _("Report Exported"),
                _("✅ Report saved successfully!\n\n{path}\n\nYou can open this file in your browser to view the results.").format(path=saved_path)
            )
        except Exception as e:
            import traceback
            error_detail = traceback.format_exc()
            QMessageBox.critical(
                self,
                _("Export Error"),
                _("Failed to export report.\n\nError: {error}\n\nDetails:\n{detail}").format(
                    error=str(e),
                    detail=error_detail[:500] if error_detail else "No details"
                )
            )
