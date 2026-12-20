"""
CloudixsAI Proxy - Repeater Tab UI
Send, modify, and resend HTTP requests with full control.
Enhanced with: syntax highlighting, request history, response formatting,
progress indicators, keyboard shortcuts, professional dark theme.
"""

import json
import time

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QKeySequence
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.i18n import _
from core.repeater_engine import RepeaterEngine
from ui.repeater_highlighter import HttpHighlighter
from ui.scanner_theme import ScannerTheme
from ui.scanner_widgets import separator_vertical

# ─────────────────────────────────────────────────────────
# Repeater Worker (Background Thread)
# ─────────────────────────────────────────────────────────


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


# ─────────────────────────────────────────────────────────
# Response Formatting Utilities
# ─────────────────────────────────────────────────────────


def _prettify_json(text):
    """Try to format JSON text with indentation."""
    try:
        # Find JSON in the response body (after headers)
        parts = text.split("\n\n", 1)
        if len(parts) == 2:
            headers, body = parts
            parsed = json.loads(body)
            formatted = json.dumps(parsed, indent=2, ensure_ascii=False)
            return headers + "\n\n" + formatted
        else:
            parsed = json.loads(text)
            return json.dumps(parsed, indent=2, ensure_ascii=False)
    except (json.JSONDecodeError, ValueError):
        return text


def _format_hex(text):
    """Convert text to hex dump view."""
    try:
        # Find body after headers
        parts = text.split("\n\n", 1)
        if len(parts) == 2:
            headers = parts[0]
            body = parts[1].encode("utf-8")
        else:
            headers = ""
            body = text.encode("utf-8")

        hex_lines = [f"  {headers}\n\n"] if headers else []
        hex_lines.append(
            "Offset   00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F  ASCII\n"
        )
        hex_lines.append("-" * 80 + "\n")

        for i in range(0, len(body), 16):
            chunk = body[i : i + 16]
            offset = f"{i:08X}  "
            hex_str = " ".join(f"{b:02X}" for b in chunk)
            hex_str = hex_str.ljust(47)
            ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            hex_lines.append(f"{offset}{hex_str}  {ascii_str}\n")

        return "".join(hex_lines)
    except Exception:
        return text


# ─────────────────────────────────────────────────────────
# Request History Widget
# ─────────────────────────────────────────────────────────


class RequestHistoryWidget(QWidget):
    """Side panel showing sent request history."""

    request_selected = pyqtSignal(str, object)  # raw_request, result_data

    def __init__(self, parent=None):
        super().__init__(parent)
        self._history = []  # List of (request_text, result_data, timestamp)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)

        header = QHBoxLayout()
        header.setSpacing(4)
        icon = QLabel("📜")
        icon.setStyleSheet("font-size: 14px;")
        header.addWidget(icon)
        lbl = QLabel(_("History"))
        lbl.setStyleSheet(
            f"font-weight: bold; color: {ScannerTheme.TEXT_PRIMARY}; font-size: 13px;"
        )
        header.addWidget(lbl)
        header.addStretch()

        self.count_label = QLabel("0")
        self.count_label.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        header.addWidget(self.count_label)

        clear_btn = QPushButton("✕")
        clear_btn.setFixedSize(20, 20)
        clear_btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {ScannerTheme.TEXT_SECONDARY};
                border: none;
                font-size: 12px;
                font-weight: bold;
                padding: 0;
            }}
            QPushButton:hover {{
                color: {ScannerTheme.HIGH};
                background: {ScannerTheme.HIGH}22;
                border-radius: 10px;
            }}
        """)
        clear_btn.clicked.connect(self._clear_history)
        header.addWidget(clear_btn)

        layout.addLayout(header)

        self.list_widget = QListWidget()
        self.list_widget.setStyleSheet(f"""
            QListWidget {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                font-family: Consolas, monospace;
                font-size: 11px;
            }}
            QListWidget::item {{
                padding: 6px 8px;
                border-bottom: 1px solid {ScannerTheme.BORDER_LIGHT};
            }}
            QListWidget::item:selected {{
                background: {ScannerTheme.BG_LIGHT};
                border-left: 3px solid {ScannerTheme.ORANGE};
            }}
            QListWidget::item:hover {{
                background: {ScannerTheme.BG_MID};
            }}
        """)
        self.list_widget.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.list_widget.customContextMenuRequested.connect(self._context_menu)
        self.list_widget.itemDoubleClicked.connect(self._on_item_double_clicked)
        layout.addWidget(self.list_widget)

    def add_entry(self, request_text, result_data):
        """Add a new history entry."""
        timestamp = time.time()
        self._history.append((request_text, result_data, timestamp))

        # Create preview text
        method = "?"
        url = "?"
        status = ""
        if result_data and result_data.get("success"):
            status = f" [{result_data.get('status_code', '?')}]"
            # Extract method and URL from request
            first_line = request_text.strip().split("\n")[0] if request_text else ""
            parts = first_line.split()
            if len(parts) >= 2:
                method = parts[0]
                url = parts[1] if len(parts) > 1 else "?"

        preview = f"{method} {url[:60]}{'...' if len(url) > 60 else ''}{status}"
        item = QListWidgetItem(preview)
        item.setData(Qt.ItemDataRole.UserRole, len(self._history) - 1)

        # Color code by status
        if result_data and result_data.get("success"):
            sc = result_data.get("status_code", 0)
            if sc < 300:
                item.setForeground(QColor(ScannerTheme.GREEN))
            elif sc < 400:
                item.setForeground(QColor(ScannerTheme.BLUE))
            elif sc < 500:
                item.setForeground(QColor(ScannerTheme.ORANGE))
            else:
                item.setForeground(QColor(ScannerTheme.HIGH))
        elif result_data:
            item.setForeground(QColor(ScannerTheme.HIGH))

        self.list_widget.insertItem(0, item)
        self.count_label.setText(str(self.list_widget.count()))

    def _on_item_double_clicked(self, item):
        """Emit signal to load selected request."""
        idx = item.data(Qt.ItemDataRole.UserRole)
        if idx is not None and 0 <= idx < len(self._history):
            req, result, _ = self._history[idx]
            self.request_selected.emit(req, result)

    def _context_menu(self, pos):
        """Context menu for history items."""
        item = self.list_widget.itemAt(pos)
        if not item:
            return
        menu = QMenu()
        menu.setStyleSheet(f"""
            QMenu {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                padding: 4px;
            }}
            QMenu::item {{
                padding: 6px 24px;
                border-radius: 3px;
            }}
            QMenu::item:selected {{
                background: {ScannerTheme.BG_LIGHT};
            }}
            QMenu::separator {{
                height: 1px;
                background: {ScannerTheme.BORDER};
                margin: 4px 8px;
            }}
        """)

        load_action = QAction(_("Load Request"), self)
        load_action.triggered.connect(lambda: self._on_item_double_clicked(item))
        menu.addAction(load_action)

        copy_action = QAction(_("Copy Request"), self)
        copy_action.triggered.connect(self._copy_request)
        menu.addAction(copy_action)

        menu.addSeparator()

        delete_action = QAction(_("Delete"), self)
        delete_action.triggered.connect(lambda: self._delete_item(item))
        menu.addAction(delete_action)

        menu.exec(self.list_widget.mapToGlobal(pos))

    def _copy_request(self):
        """Copy selected request to clipboard."""
        item = self.list_widget.currentItem()
        if item:
            idx = item.data(Qt.ItemDataRole.UserRole)
            if idx is not None and 0 <= idx < len(self._history):
                req, _, _ = self._history[idx]
                QApplication.clipboard().setText(req)

    def _delete_item(self, item):
        """Delete a single history entry."""
        idx = item.data(Qt.ItemDataRole.UserRole)
        if idx is not None and 0 <= idx < len(self._history):
            self._history.pop(idx)
            self.list_widget.takeItem(self.list_widget.row(item))
            self.count_label.setText(str(self.list_widget.count()))

    def _clear_history(self):
        """Clear all history entries."""
        self._history.clear()
        self.list_widget.clear()
        self.count_label.setText("0")


# ─────────────────────────────────────────────────────────
# Repeater Tab (Main Container)
# ─────────────────────────────────────────────────────────


class RepeaterTab(QWidget):
    """Repeater tab - send and modify HTTP requests."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.engine = RepeaterEngine()
        self.tabs = QTabWidget()
        self.tab_counter = 0
        self._init_ui()
        self._add_repeater_tab()
        self._setup_shortcuts()

    def _init_ui(self):
        """Initialize the main UI layout."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        # Title bar
        title_bar = QFrame()
        title_bar.setStyleSheet(f"""
            QFrame {{
                background: {ScannerTheme.BG_MID};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 8px;
                padding: 4px;
            }}
        """)
        title_layout = QHBoxLayout(title_bar)
        title_layout.setContentsMargins(12, 6, 12, 6)
        title_layout.setSpacing(8)

        icon = QLabel("🔄")
        icon.setStyleSheet("font-size: 20px;")
        title_layout.addWidget(icon)

        title = QLabel(_("HTTP Repeater"))
        title.setStyleSheet(f"""
            font-size: 18px;
            font-weight: bold;
            color: {ScannerTheme.ORANGE};
        """)
        title_layout.addWidget(title)

        subtitle = QLabel(_("Manually craft and resend HTTP requests"))
        subtitle.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        title_layout.addWidget(subtitle)

        title_layout.addStretch()

        # Status indicator
        self.connection_status = QLabel("● " + _("Ready"))
        self.connection_status.setStyleSheet(f"""
            color: {ScannerTheme.GREEN};
            font-weight: bold;
            font-size: 11px;
            padding: 3px 10px;
            background: {ScannerTheme.GREEN}15;
            border: 1px solid {ScannerTheme.GREEN}30;
            border-radius: 4px;
        """)
        title_layout.addWidget(self.connection_status)

        # New Tab button with style
        new_tab_btn = QPushButton("  + " + _("New Tab") + "  ")
        new_tab_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.BLUE};
                font-weight: bold;
                padding: 6px 16px;
                border: 1px solid {ScannerTheme.BLUE}44;
                border-radius: 5px;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.BLUE}22;
                border-color: {ScannerTheme.BLUE};
            }}
        """)
        new_tab_btn.clicked.connect(self._add_repeater_tab)
        title_layout.addWidget(new_tab_btn)

        layout.addWidget(title_bar)

        # Tab widget
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                background: {ScannerTheme.BG_DARK};
            }}
            QTabBar::tab {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.TEXT_SECONDARY};
                padding: 8px 20px;
                border: 1px solid {ScannerTheme.BORDER};
                border-bottom: none;
                margin-right: 2px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-weight: bold;
                font-size: 12px;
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
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self._close_tab)
        layout.addWidget(self.tabs)

    def _setup_shortcuts(self):
        """Set up keyboard shortcuts for the repeater."""
        # Ctrl+Enter to send request
        send_shortcut = QAction(self)
        send_shortcut.setShortcut(QKeySequence("Ctrl+Return"))
        send_shortcut.triggered.connect(self._send_current_tab)
        self.addAction(send_shortcut)

        # Ctrl+N for new tab
        new_shortcut = QAction(self)
        new_shortcut.setShortcut(QKeySequence("Ctrl+N"))
        new_shortcut.triggered.connect(self._add_repeater_tab)
        self.addAction(new_shortcut)

        # Ctrl+W to close tab
        close_shortcut = QAction(self)
        close_shortcut.setShortcut(QKeySequence("Ctrl+W"))
        close_shortcut.triggered.connect(self._close_current_tab)
        self.addAction(close_shortcut)

    def _send_current_tab(self):
        """Send the request in the current active tab."""
        current = self.tabs.currentWidget()
        if current and isinstance(current, RepeaterSubTab):
            current._send()

    def _close_current_tab(self):
        """Close the current tab."""
        idx = self.tabs.currentIndex()
        if idx >= 0:
            self._close_tab(idx)

    def _close_tab(self, index):
        """Close a tab by index."""
        if self.tabs.count() <= 1:
            return  # Keep at least one tab
        widget = self.tabs.widget(index)
        self.tabs.removeTab(index)
        if widget:
            widget.deleteLater()

    def _add_repeater_tab(self, raw_request=None):
        """Add a new repeater sub-tab."""
        self.tab_counter += 1
        tab = RepeaterSubTab(self.engine, raw_request, parent_tab=self)
        self.tabs.addTab(tab, _("Request #{count}").format(count=self.tab_counter))
        self.tabs.setCurrentWidget(tab)

    def load_request(self, raw_request):
        """Load a request from proxy history (Send to Repeater)."""
        self._add_repeater_tab(raw_request)


# ─────────────────────────────────────────────────────────
# Repeater Sub-Tab (Individual Request/Response Panel)
# ─────────────────────────────────────────────────────────


class RepeaterSubTab(QWidget):
    """Individual repeater request/response panel with enhanced UI."""

    def __init__(self, engine, raw_request=None, parent=None, parent_tab=None):
        super().__init__(parent)
        self.engine = engine
        self.parent_tab = (
            parent_tab  # Reference to RepeaterTab for global status updates
        )
        self.worker = None
        self._current_result = None
        self._init_ui(raw_request)
        self._setup_highlighters()

    def _init_ui(self, raw_request):
        """Initialize the sub-tab UI with split layout."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        # ═══════════ TOP CONTROLS BAR ═══════════
        ctrl_bar = QFrame()
        ctrl_bar.setStyleSheet(f"""
            QFrame {{
                background: {ScannerTheme.BG_MID};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 2px;
            }}
        """)
        ctrl = QHBoxLayout(ctrl_bar)
        ctrl.setContentsMargins(8, 4, 8, 4)
        ctrl.setSpacing(6)

        # Send button (primary action)
        self.send_btn = QPushButton(_("▶ Send"))
        self.send_btn.setStyleSheet(f"""
            QPushButton {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #238636, stop:1 #2ea043);
                color: white;
                font-weight: bold;
                padding: 7px 24px;
                border: none;
                border-radius: 5px;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #2ea043, stop:1 #3fb950);
            }}
            QPushButton:disabled {{
                background: {ScannerTheme.TEXT_MUTED};
                color: {ScannerTheme.BG_MID};
            }}
            QPushButton:pressed {{
                background: #1a6b2e;
            }}
        """)
        self.send_btn.clicked.connect(self._send)
        ctrl.addWidget(self.send_btn)

        # Stop button
        self.stop_btn = QPushButton(_("⏹ Stop"))
        self.stop_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.HIGH}22;
                color: {ScannerTheme.HIGH};
                font-weight: bold;
                padding: 7px 16px;
                border: 1px solid {ScannerTheme.HIGH}44;
                border-radius: 5px;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.HIGH}44;
            }}
            QPushButton:disabled {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_MUTED};
                border-color: {ScannerTheme.BORDER};
            }}
        """)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_request)
        ctrl.addWidget(self.stop_btn)

        ctrl.addWidget(separator_vertical())

        # Follow redirects
        self.follow_redirect = QCheckBox(_("Follow Redirects"))
        self.follow_redirect.setChecked(True)
        self.follow_redirect.setStyleSheet(f"""
            QCheckBox {{
                color: {ScannerTheme.TEXT_PRIMARY};
                spacing: 6px;
                font-size: 12px;
                padding: 2px 0;
            }}
            QCheckBox::indicator {{
                width: 16px;
                height: 16px;
                border-radius: 3px;
                border: 2px solid {ScannerTheme.BORDER};
                background: {ScannerTheme.BG_DARK};
            }}
            QCheckBox::indicator:checked {{
                background: {ScannerTheme.GREEN};
                border-color: {ScannerTheme.GREEN};
            }}
            QCheckBox::indicator:hover {{
                border-color: {ScannerTheme.BLUE};
            }}
        """)
        ctrl.addWidget(self.follow_redirect)

        # Timeout
        timeout_lbl = QLabel(_("Timeout:"))
        timeout_lbl.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        ctrl.addWidget(timeout_lbl)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(1, 120)
        self.timeout_spin.setValue(30)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setStyleSheet(f"""
            QSpinBox {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 3px 6px;
                font-size: 11px;
                min-width: 60px;
            }}
            QSpinBox:focus {{
                border-color: {ScannerTheme.ORANGE};
            }}
        """)
        ctrl.addWidget(self.timeout_spin)

        ctrl.addStretch()

        # Response format selector
        format_lbl = QLabel(_("View:"))
        format_lbl.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        ctrl.addWidget(format_lbl)

        self.format_combo = QComboBox()
        self.format_combo.addItems([_("Raw"), _("JSON"), _("Hex")])
        self.format_combo.setStyleSheet(f"""
            QComboBox {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 3px 10px;
                font-size: 11px;
                min-width: 80px;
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
        """)
        self.format_combo.currentTextChanged.connect(self._apply_format)
        ctrl.addWidget(self.format_combo)

        # Copy response button
        copy_resp_btn = QPushButton(_("📋 Copy Response"))
        copy_resp_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 4px 12px;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.BG_LIGHT};
                border-color: {ScannerTheme.BLUE};
            }}
        """)
        copy_resp_btn.clicked.connect(self._copy_response)
        ctrl.addWidget(copy_resp_btn)

        layout.addWidget(ctrl_bar)

        # ═══════════ MAIN SPLITTER: Request + History ═══════════
        main_splitter = QSplitter(Qt.Orientation.Horizontal)
        main_splitter.setStyleSheet(f"""
            QSplitter::handle {{
                background: {ScannerTheme.BORDER};
                width: 2px;
                margin: 2px 4px;
            }}
        """)

        # ─── Left: Request Editor + Controls ───
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(4)

        # Request section header
        req_header = QHBoxLayout()
        req_header.setSpacing(6)
        req_icon = QLabel("📤")
        req_icon.setStyleSheet("font-size: 14px;")
        req_header.addWidget(req_icon)
        req_lbl = QLabel(_("Request"))
        req_lbl.setStyleSheet(f"""
            font-size: 14px;
            font-weight: bold;
            color: {ScannerTheme.BLUE};
        """)
        req_header.addWidget(req_lbl)
        req_header.addStretch()

        # Request action buttons
        clear_req_btn = QPushButton(_("🗑 Clear"))
        clear_req_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_SECONDARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 3px;
                padding: 2px 8px;
                font-size: 10px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.HIGH}22;
                color: {ScannerTheme.HIGH};
                border-color: {ScannerTheme.HIGH}44;
            }}
        """)
        clear_req_btn.clicked.connect(lambda: self.req_text.clear())
        req_header.addWidget(clear_req_btn)

        paste_req_btn = QPushButton(_("📋 Paste"))
        paste_req_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_SECONDARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 3px;
                padding: 2px 8px;
                font-size: 10px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.BG_LIGHT};
                color: {ScannerTheme.TEXT_PRIMARY};
            }}
        """)
        paste_req_btn.clicked.connect(
            lambda: self.req_text.setPlainText(QApplication.clipboard().text())
        )
        req_header.addWidget(paste_req_btn)

        left_layout.addLayout(req_header)

        # Request text editor
        self.req_text = QTextEdit()
        default_req = raw_request or (
            "GET /get HTTP/1.1\n"
            "Host: httpbin.org\n"
            "User-Agent: CloudixsAI-Proxy/1.0\n"
            "Accept: */*\n\n"
        )
        self.req_text.setPlainText(default_req)
        self.req_text.setStyleSheet(f"""
            QTextEdit {{
                font-family: 'Cascadia Code', 'Consolas', monospace;
                font-size: 12px;
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 10px;
                line-height: 1.4;
                selection-background-color: {ScannerTheme.BG_LIGHT};
            }}
            QTextEdit:focus {{
                border-color: {ScannerTheme.ORANGE};
            }}
        """)
        self.req_text.setMinimumHeight(120)
        self.req_text.setPlaceholderText(_("Enter raw HTTP request here..."))
        left_layout.addWidget(self.req_text, 1)

        # ─── Right: Splitter (Response + History) ───
        right_splitter = QSplitter(Qt.Orientation.Vertical)
        right_splitter.setStyleSheet(f"""
            QSplitter::handle {{
                background: {ScannerTheme.BORDER};
                height: 2px;
                margin: 2px 4px;
            }}
        """)

        # ─── Response Section ───
        res_widget = QWidget()
        res_layout = QVBoxLayout(res_widget)
        res_layout.setContentsMargins(0, 0, 0, 0)
        res_layout.setSpacing(4)

        # Response header with status
        res_header = QHBoxLayout()
        res_header.setSpacing(6)
        res_icon = QLabel("📥")
        res_icon.setStyleSheet("font-size: 14px;")
        res_header.addWidget(res_icon)
        res_lbl = QLabel(_("Response"))
        res_lbl.setStyleSheet(f"""
            font-size: 14px;
            font-weight: bold;
            color: {ScannerTheme.GREEN};
        """)
        res_header.addWidget(res_lbl)

        # Status indicator
        self.status_label = QLabel(_("Ready"))
        self.status_label.setStyleSheet(f"""
            color: {ScannerTheme.TEXT_SECONDARY};
            font-size: 11px;
            padding: 2px 8px;
        """)
        res_header.addWidget(self.status_label)

        res_header.addStretch()

        # Response actions
        clear_res_btn = QPushButton(_("🗑 Clear"))
        clear_res_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_SECONDARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 3px;
                padding: 2px 8px;
                font-size: 10px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.HIGH}22;
                color: {ScannerTheme.HIGH};
                border-color: {ScannerTheme.HIGH}44;
            }}
        """)
        clear_res_btn.clicked.connect(lambda: self.res_text.clear())
        res_header.addWidget(clear_res_btn)

        res_layout.addLayout(res_header)

        # Response text editor (read-only with syntax highlighting)
        self.res_text = QTextEdit()
        self.res_text.setReadOnly(True)
        self.res_text.setPlaceholderText(
            _(
                "Response will appear here after sending...\n\nTip: Use Ctrl+Enter to send quickly"
            )
        )
        self.res_text.setStyleSheet(f"""
            QTextEdit {{
                font-family: 'Cascadia Code', 'Consolas', monospace;
                font-size: 12px;
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.TEXT_PRIMARY};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 6px;
                padding: 10px;
                line-height: 1.4;
            }}
        """)
        res_layout.addWidget(self.res_text, 1)

        # Response stats bar
        self.stats_bar = QFrame()
        self.stats_bar.setStyleSheet(f"""
            QFrame {{
                background: {ScannerTheme.BG_MID};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 2px;
            }}
        """)
        self.stats_bar.setFixedHeight(28)
        stats_layout = QHBoxLayout(self.stats_bar)
        stats_layout.setContentsMargins(10, 2, 10, 2)
        stats_layout.setSpacing(16)

        self.stat_status = QLabel("")
        self.stat_status.setStyleSheet(
            f"color: {ScannerTheme.TEXT_PRIMARY}; font-weight: bold; font-size: 11px;"
        )
        stats_layout.addWidget(self.stat_status)

        stats_layout.addWidget(separator_vertical())

        self.stat_length = QLabel("")
        self.stat_length.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        stats_layout.addWidget(self.stat_length)

        stats_layout.addWidget(separator_vertical())

        self.stat_time = QLabel("")
        self.stat_time.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        stats_layout.addWidget(self.stat_time)

        stats_layout.addWidget(separator_vertical())

        self.stat_url = QLabel("")
        self.stat_url.setStyleSheet(
            f"color: {ScannerTheme.TEXT_SECONDARY}; font-size: 11px;"
        )
        stats_layout.addWidget(self.stat_url, 1)

        stats_layout.addStretch()

        # Send to Intruder button
        self.send_intruder_btn = QPushButton(_("🚀 Send to Intruder"))
        self.send_intruder_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_DARK};
                color: {ScannerTheme.ORANGE};
                font-weight: bold;
                font-size: 10px;
                padding: 3px 10px;
                border: 1px solid {ScannerTheme.ORANGE}44;
                border-radius: 3px;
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
        self.send_intruder_btn.setEnabled(False)
        self.send_intruder_btn.clicked.connect(self._send_to_intruder)
        stats_layout.addWidget(self.send_intruder_btn)

        res_layout.addWidget(self.stats_bar)

        right_splitter.addWidget(res_widget)

        # ─── History Panel ───
        self.history_widget = RequestHistoryWidget()
        self.history_widget.request_selected.connect(self._load_history_request)
        right_splitter.addWidget(self.history_widget)

        right_splitter.setSizes([500, 200])

        main_splitter.addWidget(left_widget)
        main_splitter.addWidget(right_splitter)
        main_splitter.setSizes([500, 500])

        layout.addWidget(main_splitter)

    def _setup_highlighters(self):
        """Attach syntax highlighters to request and response editors."""
        self._req_highlighter = HttpHighlighter(self.req_text.document())
        self._res_highlighter = HttpHighlighter(self.res_text.document())

    # ── Request Actions ──

    def _send(self):
        """Send the HTTP request in a background thread."""
        raw = self.req_text.toPlainText().strip()
        if not raw:
            QMessageBox.warning(self, _("Empty Request"), _("Request cannot be empty."))
            return

        self.send_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.send_btn.setText(_("⏳ Sending..."))
        self.status_label.setText(_("Connecting..."))
        self.status_label.setStyleSheet(f"""
            color: {ScannerTheme.ORANGE};
            font-weight: bold;
            font-size: 11px;
        """)
        if self.parent_tab:
            self.parent_tab.connection_status.setText("● " + _("Sending..."))
            self.parent_tab.connection_status.setStyleSheet(f"""
                color: {ScannerTheme.ORANGE};
                font-weight: bold;
                font-size: 11px;
                padding: 3px 10px;
                background: {ScannerTheme.ORANGE}15;
                border: 1px solid {ScannerTheme.ORANGE}30;
                border-radius: 4px;
            """)

        self.engine.timeout = self.timeout_spin.value()
        self.engine.follow_redirects = self.follow_redirect.isChecked()

        self.worker = RepeaterWorker(self.engine, raw)
        self.worker.finished.connect(self._on_response)
        self.worker.start()

    def _stop_request(self):
        """Stop the current request."""
        if self.worker and self.worker.isRunning():
            self.worker.terminate()
            self.worker.wait()
            self._reset_send_button()
            self.status_label.setText(_("Cancelled"))
            self.status_label.setStyleSheet(f"""
                color: {ScannerTheme.ORANGE};
                font-weight: bold;
                font-size: 11px;
            """)
            if self.parent_tab:
                self.parent_tab.connection_status.setText("● " + _("Cancelled"))
                self.parent_tab.connection_status.setStyleSheet(f"""
                    color: {ScannerTheme.ORANGE};
                    font-weight: bold;
                    font-size: 11px;
                    padding: 3px 10px;
                    background: {ScannerTheme.ORANGE}15;
                    border: 1px solid {ScannerTheme.ORANGE}30;
                    border-radius: 4px;
                """)

    def _reset_send_button(self):
        """Reset the send button to its normal state."""
        self.send_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.send_btn.setText(_("▶ Send"))

    def _on_response(self, result):
        """Handle the response from the background worker."""
        self._reset_send_button()
        self._current_result = result

        if result.get("success"):
            raw_response = result["raw_response"]
            self.res_text.setPlainText(raw_response)
            self.res_text.verticalScrollBar().setValue(0)

            sc = result["status_code"]
            cl = result.get("content_length", 0)
            ms = result.get("elapsed_ms", 0)
            url = result.get("url", "")
            method = result.get("method", "")

            # Color code by status
            if sc < 300:
                status_color = ScannerTheme.GREEN
                status_icon = "✅"
            elif sc < 400:
                status_color = ScannerTheme.BLUE
                status_icon = "↪️"
            elif sc < 500:
                status_color = ScannerTheme.ORANGE
                status_icon = "⚠️"
            else:
                status_color = ScannerTheme.HIGH
                status_icon = "❌"

            self.status_label.setText(
                f"{status_icon} {_('Status: {sc}').format(sc=sc)}"
            )
            self.status_label.setStyleSheet(f"""
                color: {status_color};
                font-weight: bold;
                font-size: 11px;
            """)

            # Update stats bar
            self.stat_status.setText(f"HTTP {sc}")
            self.stat_status.setStyleSheet(
                f"color: {status_color}; font-weight: bold; font-size: 12px;"
            )
            self.stat_length.setText(_("Length: {cl} bytes").format(cl=cl))
            self.stat_time.setText(_("Time: {ms} ms").format(ms=ms))
            self.stat_url.setText(f"{method} {url}")

            # Connection status
            if self.parent_tab:
                self.parent_tab.connection_status.setText("✅ " + _("Connected"))
                self.parent_tab.connection_status.setStyleSheet(f"""
                    color: {ScannerTheme.GREEN};
                    font-weight: bold;
                    font-size: 11px;
                    padding: 3px 10px;
                    background: {ScannerTheme.GREEN}15;
                    border: 1px solid {ScannerTheme.GREEN}30;
                    border-radius: 4px;
                """)

            # Enable Send to Intruder button
            self.send_intruder_btn.setEnabled(True)

            # Add to history
            raw = self.req_text.toPlainText().strip()
            self.history_widget.add_entry(raw, result)

        else:
            error = result.get("error", _("Unknown error"))
            self.res_text.setPlainText(f"❌ {_('Error')}: {error}")

            self.status_label.setText(f"❌ {_('Error')}")
            self.status_label.setStyleSheet(f"""
                color: {ScannerTheme.HIGH};
                font-weight: bold;
                font-size: 11px;
            """)

            self.stat_status.setText(_("Error"))
            self.stat_status.setStyleSheet(
                f"color: {ScannerTheme.HIGH}; font-weight: bold; font-size: 12px;"
            )
            self.stat_length.setText("")
            self.stat_time.setText("")
            self.stat_url.setText("")

            if self.parent_tab:
                self.parent_tab.connection_status.setText("❌ " + _("Error"))
                self.parent_tab.connection_status.setStyleSheet(f"""
                    color: {ScannerTheme.HIGH};
                    font-weight: bold;
                    font-size: 11px;
                    padding: 3px 10px;
                    background: {ScannerTheme.HIGH}15;
                    border: 1px solid {ScannerTheme.HIGH}30;
                    border-radius: 4px;
                """)

            self.send_intruder_btn.setEnabled(False)

            # Add error to history too
            raw = self.req_text.toPlainText().strip()
            self.history_widget.add_entry(raw, result)

    # ── Response Formatting ──

    def _apply_format(self, fmt):
        """Apply the selected format to the response view."""
        if not self._current_result or not self._current_result.get("success"):
            return

        raw = self._current_result["raw_response"]
        if fmt == _("Raw"):
            self.res_text.setPlainText(raw)
        elif fmt == _("JSON"):
            self.res_text.setPlainText(_prettify_json(raw))
        elif fmt == _("Hex"):
            self.res_text.setPlainText(_format_hex(raw))

    def _copy_response(self):
        """Copy the current response to clipboard."""
        text = self.res_text.toPlainText()
        if text:
            QApplication.clipboard().setText(text)

    def _send_to_intruder(self):
        """Send the current request to the Intruder tab."""
        main_window = self.window()
        if main_window and hasattr(main_window, "send_to_intruder"):
            raw = self.req_text.toPlainText().strip()
            main_window.send_to_intruder(raw)

    def _load_history_request(self, request_text, result_data):
        """Load a request from history."""
        self.req_text.setPlainText(request_text)
        if result_data:
            self._on_response(result_data)
