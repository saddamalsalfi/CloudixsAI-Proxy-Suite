"""
CloudixsAI Proxy - Scanner Tab UI
Displays passive scan findings + active vulnerability scanner controls.
Enhanced with: exploitation engine, instant attack, real-time visualization.
"""

import json
import os

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QAction, QColor, QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.active_scanner import ActiveScanWorker
from core.i18n import _
from core.scanner_engine import PassiveScanner
from ui.exploitation_engine import ExploitationEngine, ExploitDialog
from ui.scanner_theme import ScannerTheme
from ui.scanner_widgets import quick_btn_style, separator_vertical

# ═══════════════════════════════════════════════════════════════
# MAIN SCANNER TAB
# ═══════════════════════════════════════════════════════════════


class ScannerTab(QWidget):
    """Scanner tab - passive + active vulnerability scanning with exploitation."""

    # Exploit signal
    exploit_triggered = None

    def __init__(self, db_manager, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.scanner = PassiveScanner()
        self.scanner.signals.finding.connect(self._on_finding)
        self.active_worker = None
        self._init_ui()
        self._apply_global_style()

    def _apply_global_style(self):
        """Apply global stylesheet to this widget tree."""
        self.setStyleSheet(f"""
            QWidget {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                font-family: 'Segoe UI', 'SF Pro Display', Arial, sans-serif;
            }}
            QLabel {{
                color: {ScannerTheme.TEXT_PRIMARY};
            }}
            QComboBox {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 5px 10px;
                min-width: 120px;
            }}
            QComboBox:hover {{
                border-color: {ScannerTheme.BLUE};
            }}
            QComboBox::drop-down {{
                border: none;
            }}
            QComboBox QAbstractItemView {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_PRIMARY};
                selection-background-color: {ScannerTheme.BG_LIGHT};
                border: 1px solid {ScannerTheme.BORDER};
            }}
            QSpinBox {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 4px 8px;
            }}
            QSpinBox:focus {{
                border-color: {ScannerTheme.BLUE};
            }}
            QSplitter::handle {{
                background: {ScannerTheme.BORDER_LIGHT};
                height: 1px;
            }}
            QCheckBox {{
                spacing: 8px;
                padding: 3px 0;
            }}
            QCheckBox::indicator {{
                width: 18px;
                height: 18px;
                border-radius: 3px;
                border: 2px solid {ScannerTheme.BORDER};
                background: {ScannerTheme.BG_DARK};
            }}
            QCheckBox::indicator:checked {{
                background: {ScannerTheme.ORANGE};
                border-color: {ScannerTheme.ORANGE};
            }}
            QCheckBox::indicator:hover {{
                border-color: {ScannerTheme.BLUE};
            }}
            QProgressBar {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                background: {ScannerTheme.BG_DARK};
                text-align: center;
                color: {ScannerTheme.TEXT_PRIMARY};
                font-size: 11px;
                height: 20px;
            }}
            QProgressBar::chunk {{
                background: {ScannerTheme.WARNING_GRADIENT};
                border-radius: 3px;
            }}
            QGroupBox {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 8px;
                margin-top: 12px;
                padding: 16px 12px 12px 12px;
                font-weight: bold;
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                subcontrol-position: top left;
                padding: 0 10px;
                color: {ScannerTheme.BLUE};
            }}
        """)

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        # Minimum size for the scanner tab to prevent UI collapse
        self.setMinimumSize(900, 600)

        # ── Sub-tabs: Findings / Active Scan ──
        self.sub_tabs = QTabWidget()
        self.sub_tabs.setStyleSheet(f"""
            QTabWidget::pane {{ border: none; background: {ScannerTheme.BG_DARK}; }}
            QTabBar::tab {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_SECONDARY};
                padding: 10px 24px;
                border: 1px solid {ScannerTheme.BORDER};
                border-bottom: none;
                margin-right: 2px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-weight: bold;
                font-size: 13px;
            }}
            QTabBar::tab:selected {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.ORANGE};
                border-bottom: 2px solid {ScannerTheme.ORANGE};
            }}
            QTabBar::tab:hover:!selected {{
                background: {ScannerTheme.BG_LIGHT};
                color: {ScannerTheme.TEXT_PRIMARY};
            }}
        """)

        # ═══════════════════════════════════════════════════════
        # TAB 1: FINDINGS
        # ═══════════════════════════════════════════════════════
        findings_widget = QWidget()
        findings_layout = QVBoxLayout(findings_widget)
        findings_layout.setContentsMargins(0, 6, 0, 0)
        findings_layout.setSpacing(8)

        # Top bar
        top = QHBoxLayout()

        title_icon = QLabel("🛡️")
        title_icon.setStyleSheet("font-size: 24px;")
        top.addWidget(title_icon)

        title = QLabel(_("Vulnerability Findings"))
        title.setStyleSheet(
            f"font-size: 20px; font-weight: bold; color: {ScannerTheme.TEXT_PRIMARY};"
        )
        top.addWidget(title)

        # Stats badges
        self.stats_widget = QWidget()
        stats_layout = QHBoxLayout(self.stats_widget)
        stats_layout.setContentsMargins(0, 0, 0, 0)
        stats_layout.setSpacing(6)

        self.badge_critical = QLabel("0 Critical")
        self.badge_critical.setStyleSheet(
            f"background: {ScannerTheme.CRITICAL}22; color: {ScannerTheme.CRITICAL}; border: 1px solid {ScannerTheme.CRITICAL}44; border-radius: 4px; padding: 3px 10px; font-weight: bold; font-size: 11px;"
        )
        stats_layout.addWidget(self.badge_critical)

        self.badge_high = QLabel("0 High")
        self.badge_high.setStyleSheet(
            f"background: {ScannerTheme.HIGH}22; color: {ScannerTheme.HIGH}; border: 1px solid {ScannerTheme.HIGH}44; border-radius: 4px; padding: 3px 10px; font-weight: bold; font-size: 11px;"
        )
        stats_layout.addWidget(self.badge_high)

        self.badge_medium = QLabel("0 Medium")
        self.badge_medium.setStyleSheet(
            f"background: {ScannerTheme.MEDIUM}22; color: {ScannerTheme.MEDIUM}; border: 1px solid {ScannerTheme.MEDIUM}44; border-radius: 4px; padding: 3px 10px; font-weight: bold; font-size: 11px;"
        )
        stats_layout.addWidget(self.badge_medium)

        self.badge_low = QLabel("0 Low")
        self.badge_low.setStyleSheet(
            f"background: {ScannerTheme.LOW}22; color: {ScannerTheme.LOW}; border: 1px solid {ScannerTheme.LOW}44; border-radius: 4px; padding: 3px 10px; font-weight: bold; font-size: 11px;"
        )
        stats_layout.addWidget(self.badge_low)

        top.addWidget(self.stats_widget)
        top.addStretch()

        # Filters
        filter_frame = QFrame()
        filter_frame.setStyleSheet(f"""
            QFrame {{
                background: {ScannerTheme.BG_MID};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 4px 8px;
            }}
        """)
        filter_layout = QHBoxLayout(filter_frame)
        filter_layout.setContentsMargins(8, 4, 8, 4)

        filter_layout.addWidget(QLabel(_("Filter:")))

        self.severity_filter = QComboBox()
        self.severity_filter.addItems(
            [_("All"), _("Critical"), _("High"), _("Medium"), _("Low"), _("Info")]
        )
        self.severity_filter.currentTextChanged.connect(self._filter_table)
        filter_layout.addWidget(self.severity_filter)

        self.source_filter = QComboBox()
        self.source_filter.addItems([_("All Sources"), _("Active"), _("Passive")])
        self.source_filter.currentTextChanged.connect(self._filter_table)
        filter_layout.addWidget(self.source_filter)

        self.search_filter = QLineEdit()
        self.search_filter.setPlaceholderText(_("🔍 Search findings..."))
        self.search_filter.setStyleSheet(f"""
            QLineEdit {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 5px 10px;
                min-width: 200px;
            }}
            QLineEdit:focus {{
                border-color: {ScannerTheme.BLUE};
            }}
        """)
        self.search_filter.textChanged.connect(self._filter_table)
        filter_layout.addWidget(self.search_filter)

        self.count_label = QLabel(_("0 findings"))
        self.count_label.setStyleSheet(
            f"font-weight: bold; color: {ScannerTheme.ORANGE}; font-size: 13px;"
        )
        filter_layout.addWidget(self.count_label)

        top.addWidget(filter_frame)

        # Action buttons
        self.btn_export_report = QPushButton(_("📊 Export Report"))
        self.btn_export_report.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.BLUE};
                font-weight: bold;
                padding: 7px 18px;
                border-radius: 5px;
                border: 1px solid {ScannerTheme.BORDER};
            }}
            QPushButton:hover {{
                background: {ScannerTheme.BG_LIGHT};
                border-color: {ScannerTheme.BLUE};
            }}
            QPushButton:disabled {{ color: {ScannerTheme.TEXT_MUTED}; }}
        """)
        self.btn_export_report.setEnabled(False)
        self.btn_export_report.clicked.connect(self._export_report)
        top.addWidget(self.btn_export_report)

        clear_btn = QPushButton(_("🗑️ Clear"))
        clear_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.HIGH}22;
                color: {ScannerTheme.HIGH};
                font-weight: bold;
                padding: 7px 18px;
                border-radius: 5px;
                border: 1px solid {ScannerTheme.HIGH}44;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.HIGH}44;
            }}
        """)
        clear_btn.clicked.connect(self._clear)
        top.addWidget(clear_btn)

        findings_layout.addLayout(top)

        # Main splitter
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setStyleSheet(f"""
            QSplitter::handle {{
                background: {ScannerTheme.BORDER};
                height: 2px;
                margin: 2px 0;
            }}
        """)

        # Findings table - enhanced
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            [
                "#",
                _("Source"),
                _("Severity"),
                _("Vulnerability"),
                _("URL"),
                _("Parameter"),
                _("Confidence"),
            ]
        )

        # Table styling
        self.table.setStyleSheet(f"""
            QTableWidget {{
                background: {ScannerTheme.BG_DARK};
                alternate-background-color: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                gridline-color: {ScannerTheme.BORDER_LIGHT};
                selection-background-color: {ScannerTheme.BG_LIGHT};
                selection-color: {ScannerTheme.TEXT_PRIMARY};
            }}
            QTableWidget::item {{
                padding: 6px 10px;
                border-bottom: 1px solid {ScannerTheme.BORDER_LIGHT};
            }}
            QTableWidget::item:selected {{
                background: {ScannerTheme.BG_LIGHT};
                border-left: 3px solid {ScannerTheme.ORANGE};
            }}
            QHeaderView::section {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_SECONDARY};
                padding: 8px 10px;
                border: none;
                border-bottom: 2px solid {ScannerTheme.BORDER};
                font-weight: bold;
                font-size: 12px;
                text-transform: uppercase;
            }}
            QHeaderView::section:hover {{
                color: {ScannerTheme.TEXT_PRIMARY};
            }}
        """)

        self.table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.setColumnWidth(0, 40)
        self.table.setColumnWidth(1, 70)
        self.table.setColumnWidth(2, 80)
        self.table.setColumnWidth(5, 110)
        self.table.setColumnWidth(6, 90)
        self.table.currentCellChanged.connect(self._on_row_selected)

        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._table_context_menu)

        splitter.addWidget(self.table)

        # Detail panel - enhanced
        detail_widget = QWidget()
        detail_widget.setStyleSheet(f"background: {ScannerTheme.BG_DARK};")
        detail_layout = QVBoxLayout(detail_widget)
        detail_layout.setContentsMargins(0, 4, 0, 0)
        detail_layout.setSpacing(6)

        # Detail header with actions
        detail_header = QHBoxLayout()
        det_label = QLabel(_("📋 Finding Details"))
        det_label.setStyleSheet(
            f"font-size: 16px; font-weight: bold; color: {ScannerTheme.TEXT_PRIMARY};"
        )
        detail_header.addWidget(det_label)
        detail_header.addStretch()

        # Exploit button
        self.btn_exploit = QPushButton("💥 Exploit")
        self.btn_exploit.setStyleSheet(f"""
            QPushButton {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff0000, stop:1 #f85149);
                color: white;
                font-weight: bold;
                padding: 6px 18px;
                border-radius: 5px;
                border: none;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #f85149, stop:1 #ff7b00);
            }}
            QPushButton:disabled {{
                background: {ScannerTheme.TEXT_MUTED};
                color: {ScannerTheme.BG_MID};
            }}
        """)
        self.btn_exploit.setEnabled(False)
        self.btn_exploit.clicked.connect(lambda: self._open_exploit_dialog())
        detail_header.addWidget(self.btn_exploit)

        # Send to scanner button
        self.btn_send_scanner = QPushButton("🔍 Send to Active Scanner")
        self.btn_send_scanner.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.ORANGE};
                font-weight: bold;
                padding: 6px 16px;
                border-radius: 5px;
                border: 1px solid {ScannerTheme.ORANGE}44;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.ORANGE}22;
                border-color: {ScannerTheme.ORANGE};
            }}
            QPushButton:disabled {{
                color: {ScannerTheme.TEXT_MUTED};
                border-color: {ScannerTheme.BORDER};
            }}
        """)
        self.btn_send_scanner.setEnabled(False)
        self.btn_send_scanner.clicked.connect(self._send_selected_to_active)
        detail_header.addWidget(self.btn_send_scanner)

        detail_layout.addLayout(detail_header)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet(f"""
            QTextEdit {{
                font-family: 'Cascadia Code', Consolas, 'SF Mono', monospace;
                font-size: 13px;
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 12px;
            }}
        """)
        detail_layout.addWidget(self.detail_text)
        splitter.addWidget(detail_widget)
        splitter.setSizes([400, 300])
        findings_layout.addWidget(splitter)

        self.sub_tabs.addTab(findings_widget, f"  📋 {_('Findings')}  ")

        # ═══════════════════════════════════════════════════════
        # TAB 2: ACTIVE SCAN (Enhanced - Responsive Layout)
        # ═══════════════════════════════════════════════════════
        active_widget = QWidget()
        active_layout = QVBoxLayout(active_widget)
        active_layout.setContentsMargins(6, 10, 6, 6)
        active_layout.setSpacing(6)

        # ── Header ──
        header_widget = QWidget()
        header_widget.setFixedHeight(60)
        header_widget.setStyleSheet(
            f"background: {ScannerTheme.BG_MID}; border-radius: 8px; padding: 4px;"
        )
        header_layout = QHBoxLayout(header_widget)
        header_layout.setContentsMargins(12, 6, 12, 6)

        header_icon = QLabel("🚀")
        header_icon.setStyleSheet("font-size: 24px;")
        header_layout.addWidget(header_icon)

        header_text = QVBoxLayout()
        header_title = QLabel(_("Active Vulnerability Scanner"))
        header_title.setStyleSheet(
            f"font-size: 16px; font-weight: bold; color: {ScannerTheme.ORANGE}; padding: 0; margin: 0;"
        )
        header_text.addWidget(header_title)

        header_sub = QLabel(
            _("SQLi, XSS, RCE, LFI, SSTI, Redirect, CRLF, XXE, SSRF, NoSQLi, JWT")
        )
        header_sub.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 10px;"
        )
        header_text.addWidget(header_sub)
        header_layout.addLayout(header_text)
        header_layout.addStretch()

        active_layout.addWidget(header_widget)

        # ── Main content: Top area (Request + Config) without splitter ──
        top_area = QWidget()
        top_area.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        top_layout = QHBoxLayout(top_area)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.setSpacing(6)

        # ── Request editor (60% width) ──
        req_group = QGroupBox(_("🎯 Target Request"))
        req_group.setStyleSheet(f"""
            QGroupBox {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 8px;
                padding: 10px;
                margin-top: 8px;
                background: {ScannerTheme.BG_MID};
            }}
            QGroupBox::title {{
                color: {ScannerTheme.BLUE};
                font-weight: bold;
                font-size: 12px;
            }}
        """)
        req_layout = QVBoxLayout(req_group)
        req_layout.setSpacing(4)
        req_layout.setContentsMargins(8, 4, 8, 4)

        # Request toolbar
        req_toolbar = QHBoxLayout()
        req_toolbar.setSpacing(4)

        self.btn_paste = QPushButton("📋 Paste")
        self.btn_paste.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 3px 10px;
                font-size: 11px;
            }}
            QPushButton:hover {{ background: {ScannerTheme.BG_LIGHT}; }}
        """)
        self.btn_paste.clicked.connect(
            lambda: self.active_req_text.setText(
                self.parent().parent().clipboard().text()
                if hasattr(self.parent().parent(), "clipboard")
                else ""
            )
        )
        req_toolbar.addWidget(self.btn_paste)

        self.btn_clear_req = QPushButton("🗑️ Clear")
        self.btn_clear_req.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 3px 10px;
                font-size: 11px;
            }}
            QPushButton:hover {{ background: {ScannerTheme.HIGH}22; border-color: {ScannerTheme.HIGH}44; }}
        """)
        self.btn_clear_req.clicked.connect(lambda: self.active_req_text.clear())
        req_toolbar.addWidget(self.btn_clear_req)

        req_toolbar.addStretch()

        self.req_status = QLabel("")
        self.req_status.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 10px;"
        )
        req_toolbar.addWidget(self.req_status)

        req_layout.addLayout(req_toolbar)

        self.active_req_text = QTextEdit()
        self.active_req_text.setMinimumHeight(80)
        self.active_req_text.setStyleSheet(f"""
            QTextEdit {{
                font-family: Consolas, monospace;
                font-size: 12px;
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 6px;
                line-height: 1.3;
            }}
            QTextEdit:focus {{
                border-color: {ScannerTheme.ORANGE};
            }}
        """)
        self.active_req_text.setPlaceholderText(_("Paste raw HTTP request here..."))
        req_layout.addWidget(self.active_req_text)

        self.chk_force_https = QCheckBox(_("🔒 Force HTTPS"))
        self.chk_force_https.setStyleSheet(
            f"color: {ScannerTheme.GREEN}; font-weight: bold; font-size: 11px;"
        )
        req_layout.addWidget(self.chk_force_https)

        top_layout.addWidget(req_group, stretch=3)

        # ── Config panel (40% width) ──
        config_widget = QWidget()
        config_widget.setStyleSheet("background: transparent;")
        config_layout = QVBoxLayout(config_widget)
        config_layout.setContentsMargins(0, 0, 0, 0)
        config_layout.setSpacing(4)

        # Vulnerability checks - compact grid
        vuln_group = QGroupBox(_("🔬 Checks"))
        vuln_group.setStyleSheet(f"""
            QGroupBox {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 8px;
                margin-top: 8px;
                background: {ScannerTheme.BG_MID};
            }}
            QGroupBox::title {{
                color: {ScannerTheme.BLUE};
                font-weight: bold;
                font-size: 11px;
            }}
        """)
        vuln_grid = QGridLayout(vuln_group)
        vuln_grid.setSpacing(2)
        vuln_grid.setContentsMargins(4, 2, 4, 2)

        self.chk_sqli = QCheckBox("SQLi")
        self.chk_xss = QCheckBox("XSS")
        self.chk_rce = QCheckBox("RCE")
        self.chk_lfi = QCheckBox("LFI")
        self.chk_ssti = QCheckBox("SSTI")
        self.chk_redirect = QCheckBox("Redirect")
        self.chk_crlf = QCheckBox("CRLF")
        self.chk_oast = QCheckBox("OAST")
        self.chk_nosqli = QCheckBox("NoSQL")
        self.chk_xxe = QCheckBox("XXE")
        self.chk_ssrf = QCheckBox("SSRF")
        self.chk_jwt = QCheckBox("JWT")

        checks = [
            (self.chk_sqli, "Critical", 0, 0),
            (self.chk_xss, "Critical", 0, 1),
            (self.chk_rce, "Critical", 1, 0),
            (self.chk_lfi, "High", 1, 1),
            (self.chk_ssti, "High", 2, 0),
            (self.chk_redirect, "Medium", 2, 1),
            (self.chk_crlf, "Medium", 3, 0),
            (self.chk_oast, "High", 3, 1),
            (self.chk_nosqli, "High", 4, 0),
            (self.chk_xxe, "High", 4, 1),
            (self.chk_ssrf, "Critical", 5, 0),
            (self.chk_jwt, "High", 5, 1),
        ]

        for cb, sev, row, col in checks:
            cb.setChecked(True)
            color_map = {
                "Critical": ScannerTheme.HIGH,
                "High": ScannerTheme.ORANGE,
                "Medium": ScannerTheme.MEDIUM,
            }
            cb.setStyleSheet(f"""
                QCheckBox {{
                    color: {ScannerTheme.TEXT_PRIMARY};
                    spacing: 4px;
                    padding: 2px 4px;
                    font-size: 11px;
                }}
                QCheckBox::indicator {{
                    width: 14px;
                    height: 14px;
                    border-radius: 3px;
                    border: 2px solid {ScannerTheme.BORDER};
                    background: {ScannerTheme.BG_DARK};
                }}
                QCheckBox::indicator:checked {{
                    background: {color_map.get(sev, ScannerTheme.GREEN)};
                    border-color: {color_map.get(sev, ScannerTheme.GREEN)};
                }}
                QCheckBox::indicator:hover {{
                    border-color: {color_map.get(sev, ScannerTheme.GREEN)};
                }}
            """)
            vuln_grid.addWidget(cb, row, col)

        config_layout.addWidget(vuln_group)

        # Settings - compact
        settings_group = QGroupBox(_("⚙️ Settings"))
        settings_group.setStyleSheet(f"""
            QGroupBox {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 8px;
                margin-top: 8px;
                background: {ScannerTheme.BG_MID};
            }}
            QGroupBox::title {{
                color: {ScannerTheme.BLUE};
                font-weight: bold;
                font-size: 11px;
            }}
        """)
        settings_grid = QGridLayout(settings_group)
        settings_grid.setSpacing(4)
        settings_grid.setContentsMargins(4, 2, 4, 2)

        # Timeout
        settings_grid.addWidget(QLabel(_("Timeout:")), 0, 0)
        self.spin_timeout = QSpinBox()
        self.spin_timeout.setRange(5, 120)
        self.spin_timeout.setValue(15)
        self.spin_timeout.setFixedWidth(60)
        self.spin_timeout.setStyleSheet(f"""
            QSpinBox {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 3px;
                padding: 2px 4px;
                font-size: 11px;
            }}
            QSpinBox:focus {{ border-color: {ScannerTheme.BLUE}; }}
        """)
        settings_grid.addWidget(self.spin_timeout, 0, 1)

        # Delay
        settings_grid.addWidget(QLabel(_("Delay:")), 1, 0)
        self.spin_delay = QSpinBox()
        self.spin_delay.setRange(0, 5000)
        self.spin_delay.setValue(100)
        self.spin_delay.setFixedWidth(60)
        self.spin_delay.setStyleSheet(self.spin_timeout.styleSheet())
        settings_grid.addWidget(self.spin_delay, 1, 1)

        # Time delay
        settings_grid.addWidget(QLabel(_("Time:")), 2, 0)
        self.spin_time_delay = QSpinBox()
        self.spin_time_delay.setRange(3, 30)
        self.spin_time_delay.setValue(5)
        self.spin_time_delay.setFixedWidth(60)
        self.spin_time_delay.setStyleSheet(self.spin_timeout.styleSheet())
        settings_grid.addWidget(self.spin_time_delay, 2, 1)

        # Threads
        settings_grid.addWidget(QLabel(_("Threads:")), 3, 0)
        self.spin_threads = QSpinBox()
        self.spin_threads.setRange(1, 20)
        self.spin_threads.setValue(5)
        self.spin_threads.setFixedWidth(60)
        self.spin_threads.setStyleSheet(self.spin_timeout.styleSheet())
        settings_grid.addWidget(self.spin_threads, 3, 1)

        # OAST URL
        settings_grid.addWidget(QLabel(_("OAST:")), 4, 0)
        self.oast_url_input = QLineEdit()
        self.oast_url_input.setPlaceholderText("interact.sh")
        self.oast_url_input.setStyleSheet(f"""
            QLineEdit {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 3px;
                padding: 3px 6px;
                font-size: 11px;
            }}
            QLineEdit:focus {{ border-color: {ScannerTheme.GREEN}; }}
        """)
        settings_grid.addWidget(self.oast_url_input, 4, 1)

        config_layout.addWidget(settings_group)
        config_layout.addStretch()
        top_layout.addWidget(config_widget, stretch=2)

        active_layout.addWidget(top_area, stretch=3)

        # ── Controls Bar (Fixed height, no collapse) ──
        ctrl_widget = QWidget()
        ctrl_widget.setFixedHeight(48)
        ctrl_widget.setStyleSheet(
            f"background: {ScannerTheme.BG_MID}; border-radius: 8px; padding: 2px;"
        )
        ctrl_layout = QHBoxLayout(ctrl_widget)
        ctrl_layout.setContentsMargins(8, 4, 8, 4)
        ctrl_layout.setSpacing(6)

        self.btn_start_scan = QPushButton("🚀 Start")
        self.btn_start_scan.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.WARNING_GRADIENT};
                color: white;
                font-weight: bold;
                font-size: 13px;
                padding: 6px 20px;
                border-radius: 5px;
                border: none;
            }}
            QPushButton:hover {{ background: {ScannerTheme.DANGER_GRADIENT}; }}
            QPushButton:disabled {{ background: {ScannerTheme.TEXT_MUTED}; color: {ScannerTheme.BG_MID}; }}
        """)
        self.btn_start_scan.clicked.connect(self._start_active_scan)
        ctrl_layout.addWidget(self.btn_start_scan)

        self.btn_stop_scan = QPushButton("⏹️ Stop")
        self.btn_stop_scan.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.HIGH}22;
                color: {ScannerTheme.HIGH};
                font-weight: bold;
                padding: 6px 14px;
                border-radius: 5px;
                border: 1px solid {ScannerTheme.HIGH}44;
                font-size: 12px;
            }}
            QPushButton:hover {{ background: {ScannerTheme.HIGH}44; }}
            QPushButton:disabled {{ background: {ScannerTheme.BG_DARK}; color: {ScannerTheme.TEXT_MUTED}; }}
        """)
        self.btn_stop_scan.setEnabled(False)
        self.btn_stop_scan.setFixedWidth(80)
        self.btn_stop_scan.clicked.connect(self._stop_active_scan)
        ctrl_layout.addWidget(self.btn_stop_scan)

        # Quick attack buttons
        ctrl_layout.addWidget(separator_vertical())

        self.btn_quick_sqli = QPushButton("SQLi")
        self.btn_quick_sqli.setStyleSheet(
            quick_btn_style(ScannerTheme.HIGH)
            + "QPushButton { font-size: 10px; padding: 4px 8px; }"
        )
        self.btn_quick_sqli.clicked.connect(lambda: self._quick_check("sqli"))
        ctrl_layout.addWidget(self.btn_quick_sqli)

        self.btn_quick_xss = QPushButton("XSS")
        self.btn_quick_xss.setStyleSheet(
            quick_btn_style(ScannerTheme.ORANGE)
            + "QPushButton { font-size: 10px; padding: 4px 8px; }"
        )
        self.btn_quick_xss.clicked.connect(lambda: self._quick_check("xss"))
        ctrl_layout.addWidget(self.btn_quick_xss)

        self.btn_quick_rce = QPushButton("RCE")
        self.btn_quick_rce.setStyleSheet(
            quick_btn_style(ScannerTheme.CRITICAL)
            + "QPushButton { font-size: 10px; padding: 4px 8px; }"
        )
        self.btn_quick_rce.clicked.connect(lambda: self._quick_check("rce"))
        ctrl_layout.addWidget(self.btn_quick_rce)

        ctrl_layout.addStretch()

        self.scan_status = QLabel("")
        self.scan_status.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px; font-weight: bold;"
        )
        ctrl_layout.addWidget(self.scan_status)

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(160)
        self.progress_bar.setFixedHeight(20)
        self.progress_bar.setStyleSheet(f"""
            QProgressBar {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                background: {ScannerTheme.BG_DARK};
                text-align: center;
                color: {ScannerTheme.TEXT_PRIMARY};
                font-size: 10px;
                height: 18px;
            }}
            QProgressBar::chunk {{
                background: {ScannerTheme.WARNING_GRADIENT};
                border-radius: 3px;
            }}
        """)
        ctrl_layout.addWidget(self.progress_bar)

        active_layout.addWidget(ctrl_widget)

        # ── Log Output (scrollable, flexible) ──
        log_group = QGroupBox(_("📝 Log"))
        log_group.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        log_group.setStyleSheet(f"""
            QGroupBox {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 6px;
                margin-top: 4px;
                background: {ScannerTheme.BG_MID};
            }}
            QGroupBox::title {{
                color: {ScannerTheme.BLUE};
                font-weight: bold;
                font-size: 11px;
            }}
        """)
        log_layout = QVBoxLayout(log_group)
        log_layout.setContentsMargins(4, 4, 4, 4)
        log_layout.setSpacing(2)

        # Log toolbar
        log_toolbar = QHBoxLayout()

        self.btn_clear_log = QPushButton("🗑️ Clear")
        self.btn_clear_log.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_SECONDARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 3px;
                padding: 2px 8px;
                font-size: 10px;
            }}
            QPushButton:hover {{ background: {ScannerTheme.BG_LIGHT}; }}
        """)
        self.btn_clear_log.clicked.connect(lambda: self.log_text.clear())
        log_toolbar.addWidget(self.btn_clear_log)

        log_toolbar.addStretch()
        self.log_count_label = QLabel("0 entries")
        self.log_count_label.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 10px;"
        )
        log_toolbar.addWidget(self.log_count_label)

        log_layout.addLayout(log_toolbar)

        self.log_text = QTextEdit()
        self.log_text.setStyleSheet(f"""
            QTextEdit {{
                font-family: Consolas, monospace;
                font-size: 11px;
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_SECONDARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 6px;
                line-height: 1.3;
            }}
        """)
        self.log_text.setPlaceholderText(_("Scan output..."))
        log_layout.addWidget(self.log_text)

        active_layout.addWidget(log_group, stretch=2)

        self.sub_tabs.addTab(active_widget, f"  🚀 {_('Active Scan')}  ")

        layout.addWidget(self.sub_tabs)
        self.findings_data = []
        self._log_count = 0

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
        src_color = ScannerTheme.source_color(source)
        src_item.setForeground(QColor(src_color))
        src_item.setData(Qt.ItemDataRole.UserRole + 1, source)
        self.table.setItem(row, 1, src_item)

        # Severity with badge styling
        sev = finding["severity"]
        sev_item = QTableWidgetItem(sev)
        sev_color = ScannerTheme.severity_color(sev)
        sev_item.setForeground(QColor(sev_color))
        sev_item.setData(Qt.ItemDataRole.UserRole, sev)
        self.table.setItem(row, 2, sev_item)

        self.table.setItem(row, 3, QTableWidgetItem(finding["name"]))
        url_item = QTableWidgetItem(finding.get("url", ""))
        url_item.setToolTip(finding.get("url", ""))
        self.table.setItem(row, 4, url_item)
        self.table.setItem(row, 5, QTableWidgetItem(finding.get("parameter", "")))
        self.table.setItem(row, 6, QTableWidgetItem(finding.get("confidence", "")))

        self.count_label.setText(
            _("{count} findings").format(count=self.table.rowCount())
        )
        self._update_stats()

    def _update_stats(self):
        """Update severity statistics badges."""
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for finding in self.findings_data:
            sev = finding.get("severity", "Info")
            if sev in counts:
                counts[sev] += 1

        self.badge_critical.setText(f"{counts['Critical']} Critical")
        self.badge_high.setText(f"{counts['High']} High")
        self.badge_medium.setText(f"{counts['Medium']} Medium")
        self.badge_low.setText(f"{counts['Low']} Low")

    def _on_row_selected(self, row, col, prev_row, prev_col):
        if row < 0 or row >= len(self.findings_data):
            self.detail_text.clear()
            self.btn_exploit.setEnabled(False)
            self.btn_send_scanner.setEnabled(False)
            return

        f = self.findings_data[row]
        source = f.get("source", "Passive")
        source_color = ScannerTheme.source_color(source)
        sev = f.get("severity", "")
        sev_color = ScannerTheme.severity_color(sev)

        # Enable action buttons
        self.btn_exploit.setEnabled(True)
        self.btn_send_scanner.setEnabled(bool(f.get("raw_request")))

        # Build enhanced HTML detail view
        html = f"""
        <div style='font-family: "Segoe UI", Arial, sans-serif; padding: 10px;'>
            <div style='display: flex; align-items: center; gap: 10px; margin-bottom: 10px;'>
                <span style='font-size: 28px;'>{"🔥" if sev in ("Critical", "High") else "⚠️" if sev == "Medium" else "ℹ️"}</span>
                <h2 style='color: {sev_color}; margin: 0; font-size: 20px;'>{f["name"]}</h2>
            </div>
            <div style='display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap;'>
                <span style='background: {source_color}; color: white; padding: 3px 12px; border-radius: 4px; font-size: 12px; font-weight: bold;'>{source}</span>
                <span style='background: {sev_color}; color: white; padding: 3px 12px; border-radius: 4px; font-size: 12px; font-weight: bold;'>{sev}</span>
                <span style='background: {ScannerTheme.BG_MID}; color: {ScannerTheme.TEXT_SECONDARY}; padding: 3px 12px; border-radius: 4px; font-size: 12px;'>Confidence: {f.get("confidence", "N/A")}</span>
            </div>
            <hr style='border-color: {ScannerTheme.BORDER}; margin: 12px 0;'>

            <table style='width: 100%; border-collapse: collapse;'>
                <tr>
                    <td style='padding: 6px 0; color: {ScannerTheme.BLUE}; font-weight: bold; width: 100px;'>URL:</td>
                    <td style='padding: 6px 0; color: {ScannerTheme.TEXT_PRIMARY}; word-break: break-all;'>{f.get("url", "N/A")}</td>
                </tr>
        """

        if f.get("parameter"):
            html += f"""
                <tr>
                    <td style='padding: 6px 0; color: {ScannerTheme.BLUE}; font-weight: bold;'>Parameter:</td>
                    <td style='padding: 6px 0; color: {ScannerTheme.ORANGE};'>{f["parameter"]}</td>
                </tr>
            """
        if f.get("payload"):
            html += f"""
                <tr>
                    <td style='padding: 6px 0; color: {ScannerTheme.BLUE}; font-weight: bold;'>Payload:</td>
                    <td style='padding: 6px 0;'><code style='background: {ScannerTheme.BG_LIGHT}; color: {ScannerTheme.HIGH}; padding: 3px 8px; border-radius: 4px; font-family: Consolas, monospace;'>{self._escape(f["payload"])}</code></td>
                </tr>
            """

        html += "</table>"

        html += f"""
            <h3 style='color: {ScannerTheme.GREEN}; margin-top: 16px; margin-bottom: 8px;'>📖 Description</h3>
            <div style='background: {ScannerTheme.BG_MID}; border-left: 3px solid {ScannerTheme.GREEN}; padding: 10px 14px; border-radius: 4px; color: {ScannerTheme.TEXT_PRIMARY};'>
                {f.get("description", "N/A")}
            </div>

            <h3 style='color: {ScannerTheme.MEDIUM}; margin-top: 16px; margin-bottom: 8px;'>🔬 Evidence</h3>
            <pre style='background: {ScannerTheme.BG_LIGHT}; color: {ScannerTheme.TEXT_PRIMARY}; padding: 12px; border-radius: 6px; border: 1px solid {ScannerTheme.BORDER}; overflow-x: auto; font-family: Consolas, monospace; font-size: 12px;'>{self._escape(f.get("evidence", "N/A"))}</pre>

            <h3 style='color: {ScannerTheme.CYAN}; margin-top: 16px; margin-bottom: 8px;'>🛡️ Remediation</h3>
            <div style='background: {ScannerTheme.BG_MID}; border-left: 3px solid {ScannerTheme.CYAN}; padding: 10px 14px; border-radius: 4px; color: {ScannerTheme.TEXT_PRIMARY};'>
                {f.get("remediation", "N/A")}
            </div>
            
            <div style='margin-top: 16px; padding: 10px; background: {ScannerTheme.BG_MID}; border: 1px dashed {ScannerTheme.ORANGE}; border-radius: 6px;'>
                <span style='color: {ScannerTheme.ORANGE}; font-weight: bold;'>💡 Pro Tip:</span>
                <span style='color: {ScannerTheme.TEXT_SECONDARY}; margin-left: 8px;'>Click "💥 Exploit" to launch an automated exploit for this vulnerability, or right-click the finding row for more options.</span>
            </div>
        </div>
        """

        self.detail_text.setHtml(html)

    def _table_context_menu(self, pos):
        row = self.table.rowAt(pos.y())
        if row < 0 or row >= len(self.findings_data):
            return

        finding = self.findings_data[row]
        raw_req = finding.get("raw_request")

        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 4px;
            }}
            QMenu::item {{
                padding: 8px 24px;
                border-radius: 4px;
            }}
            QMenu::item:selected {{
                background: {ScannerTheme.BG_LIGHT};
                color: {ScannerTheme.ORANGE};
            }}
            QMenu::separator {{
                height: 1px;
                background: {ScannerTheme.BORDER};
                margin: 4px 8px;
            }}
        """)

        # Exploit action
        exploit_action = QAction("💥 Exploit This Vulnerability", self)
        exploit_action.triggered.connect(lambda: self._open_exploit_dialog_for_row(row))
        menu.addAction(exploit_action)

        menu.addSeparator()

        send_active = QAction("🔍 Send to Active Scanner", self)
        if not raw_req:
            send_active.setEnabled(False)
        else:
            send_active.triggered.connect(lambda: self._send_finding_to_active(raw_req))
        menu.addAction(send_active)

        menu.addSeparator()

        # Copy actions
        copy_name = QAction("📋 Copy Vulnerability Name", self)
        copy_name.triggered.connect(
            lambda: self._copy_to_clipboard(finding.get("name", ""))
        )
        menu.addAction(copy_name)

        copy_url = QAction("📋 Copy URL", self)
        copy_url.triggered.connect(
            lambda: self._copy_to_clipboard(finding.get("url", ""))
        )
        menu.addAction(copy_url)

        copy_payload = QAction("📋 Copy Payload", self)
        copy_payload.triggered.connect(
            lambda: self._copy_to_clipboard(finding.get("payload", ""))
        )
        menu.addAction(copy_payload)

        menu.addSeparator()

        # Export actions
        export_json = QAction("📊 Export as JSON", self)
        export_json.triggered.connect(
            lambda: self._export_single_finding(finding, "json")
        )
        menu.addAction(export_json)

        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _copy_to_clipboard(self, text):
        if hasattr(self.parent().parent(), "clipboard"):
            self.parent().parent().clipboard().setText(text)

    def _open_exploit_dialog_for_row(self, row):
        if row < 0 or row >= len(self.findings_data):
            return
        finding = self.findings_data[row]
        self._open_exploit_dialog(finding)

    def _open_exploit_dialog(self, finding=None):
        if finding is None:
            # Use current selected finding
            row = self.table.currentRow()
            if row < 0 or row >= len(self.findings_data):
                return
            finding = self.findings_data[row]

        dialog = ExploitDialog(finding, self)
        result = dialog.exec()

        if result == QDialog.DialogCode.Accepted and dialog.selected_exploit:
            # Launch exploit
            payloads = dialog.selected_exploit_data.get("payloads", [])
            formatted = [
                ExploitationEngine.format_payload(
                    p,
                    collaborator=dialog.collab_input.text(),
                    ip=dialog.ip_input.text(),
                    port=dialog.port_input.text(),
                )
                for p in payloads
            ]

            # Show payload in log and detail
            msg = QMessageBox(self)
            msg.setWindowTitle("💥 Exploit Ready")
            msg.setText(f"Exploit prepared for: {finding.get('name', 'Unknown')}")
            msg.setInformativeText(
                f"Payloads have been copied. Use 'Send to Active Scanner' to execute.\n\nFirst payload:\n{formatted[0][:200] if formatted else 'None'}"
            )
            msg.setDetailedText("\n---\n".join(formatted))
            msg.setStyleSheet(f"""
                QMessageBox {{
                    background: {ScannerTheme.BG_DARK};
                    color: {ScannerTheme.TEXT_PRIMARY};
                }}
                QLabel {{
                    color: {ScannerTheme.TEXT_PRIMARY};
                }}
                QTextEdit {{
                    background: {ScannerTheme.BG_MID};
                    color: {ScannerTheme.TEXT_PRIMARY};
                    font-family: Consolas, monospace;
                }}
            """)
            msg.exec()

    def _send_selected_to_active(self):
        """Send the currently selected finding's raw request to active scanner."""
        row = self.table.currentRow()
        if row < 0 or row >= len(self.findings_data):
            return
        finding = self.findings_data[row]
        raw_req = finding.get("raw_request")
        if raw_req:
            self._send_finding_to_active(raw_req)

    def _send_finding_to_active(self, raw_req):
        self.load_request_for_scan(raw_req)

    def _escape(self, text):
        return str(text).replace("<", "<").replace(">", ">")

    def _filter_table(self):
        severity = self.severity_filter.currentText()
        source = self.source_filter.currentText()
        search = (
            self.search_filter.text().lower() if hasattr(self, "search_filter") else ""
        )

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
            # Text search
            if search:
                found = False
                for col in range(self.table.columnCount()):
                    item = self.table.item(row, col)
                    if item and search in item.text().lower():
                        found = True
                        break
                if not found:
                    show = False
            self.table.setRowHidden(row, not show)

    def _clear(self):
        self.table.setRowCount(0)
        self.findings_data.clear()
        self.scanner.findings.clear()
        self.detail_text.clear()
        self.count_label.setText(_("0 findings"))
        self._update_stats()
        self.btn_exploit.setEnabled(False)
        self.btn_send_scanner.setEnabled(False)

    # ═══════════════ ACTIVE SCANNING ═══════════════

    def load_request_for_scan(self, raw_request):
        """Load a request into the active scanner (from Proxy 'Send to Scanner')."""
        self.active_req_text.setPlainText(raw_request)
        self.sub_tabs.setCurrentIndex(1)  # Switch to Active Scan tab
        self.req_status.setText("✅ Request loaded")
        self.req_status.setStyleSheet(f"color: {ScannerTheme.GREEN}; font-size: 11px;")

    def _quick_check(self, check_type):
        """Quick check for a specific vulnerability type."""
        # Enable only the selected check
        self.chk_sqli.setChecked(check_type == "sqli")
        self.chk_xss.setChecked(check_type == "xss")
        self.chk_rce.setChecked(check_type == "rce")
        self.chk_lfi.setChecked(check_type == "lfi")
        self.chk_ssti.setChecked(check_type == "ssti")
        self.chk_redirect.setChecked(check_type == "redirect")
        self.chk_crlf.setChecked(check_type == "crlf")
        self.chk_oast.setChecked(False)
        self.chk_nosqli.setChecked(False)
        self.chk_xxe.setChecked(False)
        self.chk_ssrf.setChecked(False)
        self.chk_jwt.setChecked(False)

        # Start scan automatically
        self._start_active_scan()

    def _start_active_scan(self):
        raw = self.active_req_text.toPlainText().strip()
        if not raw:
            self.scan_status.setText(_("❌ Please provide a request to scan"))
            self.scan_status.setStyleSheet(
                f"color: {ScannerTheme.HIGH}; font-weight: bold;"
            )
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
            "threads": self.spin_threads.value(),
        }

        self.log_text.clear()
        self._log_count = 0
        self.progress_bar.setValue(0)
        self.btn_start_scan.setEnabled(False)
        self.btn_stop_scan.setEnabled(True)
        self.scan_status.setText(_("🔄 Scanning..."))
        self.scan_status.setStyleSheet(
            f"color: {ScannerTheme.MEDIUM}; font-weight: bold;"
        )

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
            self._cleanup_active_worker()
            self.scan_status.setText(_("⏹️ Scan stopped"))

    def _cleanup_active_worker(self):
        """Clean up the active scan worker thread safely."""
        if self.active_worker:
            if self.active_worker.isRunning():
                self.active_worker.cancel()
                self.active_worker.quit()
                if not self.active_worker.wait(3000):  # Wait up to 3 seconds
                    self.active_worker.terminate()
                    self.active_worker.wait()
            self.active_worker = None

    def _on_scan_log(self, msg):
        self._log_count += 1
        self.log_count_label.setText(f"{self._log_count} entries")

        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)

        # Colorize log messages
        if "FOUND" in msg or "🔴" in msg:
            formatted = f'<span style="color: {ScannerTheme.HIGH};">{msg}</span>'
        elif "ERROR" in msg or "❌" in msg:
            formatted = f'<span style="color: {ScannerTheme.CRITICAL};">{msg}</span>'
        elif "✓" in msg or "complete" in msg.lower():
            formatted = f'<span style="color: {ScannerTheme.GREEN};">{msg}</span>'
        elif "→" in msg or "Testing" in msg:
            formatted = f'<span style="color: {ScannerTheme.BLUE};">{msg}</span>'
        elif "Baseline" in msg:
            formatted = f'<span style="color: {ScannerTheme.MEDIUM};">{msg}</span>'
        else:
            formatted = (
                f'<span style="color: {ScannerTheme.TEXT_SECONDARY};">{msg}</span>'
            )

        cursor.insertHtml(f"{formatted}<br>")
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

        # Color progress based on percentage
        if pct < 50:
            color = ScannerTheme.BLUE
        elif pct < 80:
            color = ScannerTheme.MEDIUM
        else:
            color = ScannerTheme.GREEN

        self.scan_status.setText(f"{stage}: {current}/{total} ({pct}%)")
        self.scan_status.setStyleSheet(f"color: {color}; font-weight: bold;")

    def _on_scan_error(self, msg):
        self._on_scan_log(f"❌ ERROR: {msg}")
        self.scan_status.setText(f"Error: {msg}")
        self.scan_status.setStyleSheet(
            f"color: {ScannerTheme.HIGH}; font-weight: bold;"
        )

    def _on_scan_finished(self, count):
        self.btn_start_scan.setEnabled(True)
        self.btn_stop_scan.setEnabled(False)
        self.progress_bar.setValue(self.progress_bar.maximum())

        if count > 0:
            self.scan_status.setText(
                _("✅ Scan complete — {count} vulnerabilities found!").format(
                    count=count
                )
            )
            self.scan_status.setStyleSheet(
                f"color: {ScannerTheme.HIGH}; font-weight: bold; font-size: 14px;"
            )
            # Switch to findings tab to show results
            self.sub_tabs.setCurrentIndex(0)
        else:
            self.scan_status.setText(_("✅ Scan complete — No vulnerabilities found"))
            self.scan_status.setStyleSheet(
                f"color: {ScannerTheme.GREEN}; font-weight: bold; font-size: 14px;"
            )

        self._on_scan_log(f"\n{'═' * 50}")
        self._on_scan_log(f"✅ Scan finished — {count} vulnerabilities found")
        self._on_scan_log(f"{'═' * 50}")

    # ═══════════════ REPORT EXPORT ═══════════════

    def _export_report(self):
        """Export scan findings as a professional report."""
        if not self.findings_data:
            QMessageBox.information(
                self,
                _("Export Report"),
                _("No findings to export. Run a scan first to generate findings."),
            )
            return

        target = self.findings_data[0].get("url", "unknown")
        if not target or target == "unknown":
            target = "cloudixsai_proxy_scan"

        from datetime import datetime

        default_name = (
            f"cloudixsai_proxy_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        )

        file_path, selected_filter = QFileDialog.getSaveFileName(
            self,
            _("Save Scan Report"),
            default_name,
            "HTML Report (*.html);;JSON Report (*.json);;SARIF Report (*.sarif);;Text Report (*.txt)",
        )

        if not file_path:
            return

        ext = file_path.rsplit(".", 1)[-1].lower() if "." in file_path else "html"
        if ext not in ("html", "json", "sarif", "txt"):
            ext = "html"
            file_path += ".html"

        parent_dir = os.path.dirname(file_path)
        if parent_dir and not os.path.exists(parent_dir):
            try:
                os.makedirs(parent_dir, exist_ok=True)
            except Exception as e:
                QMessageBox.critical(
                    self,
                    _("Export Error"),
                    _("Cannot create directory: {error}").format(error=str(e)),
                )
                return

        try:
            from core.report_engine import ReportEngine

            report_engine = ReportEngine(scan_target=target, tool_version="2.0.0")
            saved_path = report_engine.generate(
                self.findings_data, output_format=ext, output_path=file_path
            )

            QMessageBox.information(
                self,
                _("Report Exported"),
                _(
                    "✅ Report saved successfully!\n\n{path}\n\nYou can open this file in your browser to view the results."
                ).format(path=saved_path),
            )
        except Exception as e:
            import traceback

            error_detail = traceback.format_exc()
            QMessageBox.critical(
                self,
                _("Export Error"),
                _(
                    "Failed to export report.\n\nError: {error}\n\nDetails:\n{detail}"
                ).format(
                    error=str(e),
                    detail=error_detail[:500] if error_detail else "No details",
                ),
            )

    def _export_single_finding(self, finding, fmt="json"):
        """Export a single finding to file."""
        from datetime import datetime

        default_name = f"finding_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{fmt}"

        file_path = QFileDialog.getSaveFileName(
            self, _("Export Finding"), default_name, f"*.{fmt}"
        )[0]

        if not file_path:
            return

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                if fmt == "json":
                    json.dump(finding, f, indent=2, default=str)
                else:
                    f.write(str(finding))

            QMessageBox.information(
                self, _("Exported"), f"Finding exported to {file_path}"
            )
        except Exception as e:
            QMessageBox.critical(self, _("Export Error"), str(e))
