"""
CloudixsAI Proxy - Intruder/Fuzzer Tab UI
Automated payload injection with advanced payload management.
- Smart wordlist selection based on request analysis
- Multi-wordlist per payload position
- Payload processors (URL encode, Base64, hash, case, etc.)
- Custom variables (static lists, ranges, templates, random, files)
- Prefix/Suffix per payload set
- Config save/load
- Enhanced results table with sorting, filtering, highlighting
"""

from PyQt6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QSplitter,
    QTextEdit,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QProgressBar,
    QSpinBox,
    QFileDialog,
    QGroupBox,
    QComboBox,
    QTabWidget,
    QLineEdit,
    QCheckBox,
    QMenu,
    QMessageBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer
from PyQt6.QtGui import QColor, QAction

from core.intruder_engine import IntruderWorker
from core.intruder_payload_manager import PayloadManager, WORDLIST_DIR
from core.intruder_processors import RawProcessor
from core.i18n import _
from ui.intruder_payload_widgets import (
    SmartWordlistDialog,
    CustomVariableListWidget,
    PayloadSetPanel,
)

import os
import json
import re
import hashlib
from collections import Counter


# ─────────────────────────────────────────────────────────
# Results Filter Widget
# ─────────────────────────────────────────────────────────


class ResultsFilterWidget(QWidget):
    """Filter bar for results table."""

    filter_changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._init_ui()

    def _init_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        layout.addWidget(QLabel(_("Search:")))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText(_("Filter payloads..."))
        self.search_input.setMaximumWidth(200)
        self.search_input.textChanged.connect(self.filter_changed.emit)
        layout.addWidget(self.search_input)

        layout.addWidget(QLabel(_("Status:")))
        self.status_filter = QComboBox()
        self.status_filter.addItems([_("All"), "2xx", "3xx", "4xx", "5xx", "0 (Error)"])
        self.status_filter.currentTextChanged.connect(self.filter_changed.emit)
        layout.addWidget(self.status_filter)

        layout.addWidget(QLabel(_("Min Length:")))
        self.min_length = QSpinBox()
        self.min_length.setRange(0, 999999)
        self.min_length.setValue(0)
        self.min_length.setMaximumWidth(80)
        self.min_length.valueChanged.connect(self.filter_changed.emit)
        layout.addWidget(self.min_length)

        layout.addWidget(QLabel(_("Max Length:")))
        self.max_length = QSpinBox()
        self.max_length.setRange(0, 999999)
        self.max_length.setValue(0)
        self.max_length.setMaximumWidth(80)
        self.max_length.setSpecialValueText(_("Any"))
        self.max_length.valueChanged.connect(self.filter_changed.emit)
        layout.addWidget(self.max_length)

        # Highlight interesting (non-200, non-0) responses
        self.highlight_check = QCheckBox(_("Highlight Interesting"))
        self.highlight_check.setChecked(True)
        layout.addWidget(self.highlight_check)

        layout.addStretch()

        # Export
        export_btn = QPushButton(_("Export..."))
        export_btn.clicked.connect(self._export_results)
        layout.addWidget(export_btn)

        clear_btn = QPushButton(_("Clear"))
        clear_btn.clicked.connect(self._clear_results)
        layout.addWidget(clear_btn)

    def _export_results(self):
        """Export results to CSV."""
        parent = self.window()
        if not parent:
            return
        intruder_tab = None
        for child in parent.findChildren(QWidget):
            from ui.intruder_tab import IntruderTab

            if isinstance(child, IntruderTab):
                intruder_tab = child
                break

        if not intruder_tab:
            return

        path, _filter = QFileDialog.getSaveFileName(
            self,
            _("Export Results"),
            "intruder_results.csv",
            _("CSV Files (*.csv);;All Files (*)"),
        )
        if not path:
            return

        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("#,Payload,Status,Length,Time(ms),Error\n")
                for row in range(intruder_tab.results_table.rowCount()):
                    items = []
                    for col in range(intruder_tab.results_table.columnCount()):
                        item = intruder_tab.results_table.item(row, col)
                        items.append(item.text() if item else "")
                    f.write(",".join(f'"{i}"' for i in items) + "\n")
            QMessageBox.information(
                self, _("Export"), _("Results exported to {path}").format(path=path)
            )
        except Exception as e:
            QMessageBox.warning(self, _("Export Error"), str(e))

    def _clear_results(self):
        parent = self.window()
        if not parent:
            return
        for child in parent.findChildren(QWidget):
            from ui.intruder_tab import IntruderTab

            if isinstance(child, IntruderTab):
                child.results_table.setRowCount(0)
                break


# ─────────────────────────────────────────────────────────
# Attack Configuration Dialog
# ─────────────────────────────────────────────────────────


class AttackConfigDialog(QDialog):
    """Dialog for configuring attack-level settings."""

    def __init__(self, payload_manager: PayloadManager, parent=None):
        super().__init__(parent)
        self.payload_manager = payload_manager
        self.setWindowTitle(_("Intruder Configuration"))
        self.setMinimumSize(500, 400)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        # Save/Load config
        config_group = QGroupBox(_("Configuration Management"))
        config_layout = QHBoxLayout(config_group)
        save_cfg = QPushButton(_("Save Config..."))
        save_cfg.clicked.connect(self._save_config)
        load_cfg = QPushButton(_("Load Config..."))
        load_cfg.clicked.connect(self._load_config)
        config_layout.addWidget(save_cfg)
        config_layout.addWidget(load_cfg)
        layout.addWidget(config_group)

        # Custom Variables Manager
        var_group = QGroupBox(_("Custom Variables"))
        var_layout = QVBoxLayout(var_group)
        self.var_widget = CustomVariableListWidget(self.payload_manager)
        var_layout.addWidget(self.var_widget)
        layout.addWidget(var_group)

        # Thread settings
        thread_group = QGroupBox(_("Thread & Performance Settings"))
        thread_layout = QFormLayout(thread_group)
        self.thread_count = QSpinBox()
        self.thread_count.setRange(1, 100)
        self.thread_count.setValue(10)
        thread_layout.addRow(_("Max Threads:"), self.thread_count)

        self.timeout = QSpinBox()
        self.timeout.setRange(1, 120)
        self.timeout.setValue(15)
        self.timeout.setSuffix(" " + _("seconds"))
        thread_layout.addRow(_("Request Timeout:"), self.timeout)

        layout.addWidget(thread_group)

        # Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)

    def _save_config(self):
        path, _filter = QFileDialog.getSaveFileName(
            self,
            _("Save Intruder Config"),
            "intruder_config.json",
            _("JSON Files (*.json);;All Files (*)"),
        )
        if path:
            data = self.payload_manager.to_dict()
            data["thread_count"] = self.thread_count.value()
            data["timeout"] = self.timeout.value()
            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
                QMessageBox.information(
                    self,
                    _("Config Saved"),
                    _("Configuration saved to {path}").format(path=path),
                )
            except Exception as e:
                QMessageBox.warning(self, _("Error"), str(e))

    def _load_config(self):
        path, _filter = QFileDialog.getOpenFileName(
            self,
            _("Load Intruder Config"),
            "intruder_config.json",
            _("JSON Files (*.json);;All Files (*)"),
        )
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self.payload_manager.from_dict(data)
                self.var_widget.refresh()
                # Update thread settings
                if "thread_count" in data:
                    self.thread_count.setValue(data["thread_count"])
                if "timeout" in data:
                    self.timeout.setValue(data["timeout"])
                QMessageBox.information(
                    self,
                    _("Config Loaded"),
                    _("Configuration loaded from {path}").format(path=path),
                )
            except Exception as e:
                QMessageBox.warning(self, _("Error Loading Config"), str(e))

    def get_thread_count(self) -> int:
        return self.thread_count.value()

    def get_timeout(self) -> int:
        return self.timeout.value()


# ─────────────────────────────────────────────────────────
# MAIN INTRUDER TAB
# ─────────────────────────────────────────────────────────


class IntruderTab(QWidget):
    """Intruder tab - automated payload fuzzing with advanced payload management."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.payload_manager = PayloadManager()
        self.current_set_editors = {}  # set_id -> PayloadSetPanel
        self.all_results = []  # Store all results for filtering
        self._auto_config_path = os.path.join(
            WORDLIST_DIR, "..", "intruder_auto_config.json"
        )
        self._last_request_hash = ""  # Track request changes to avoid re-applying
        self._init_ui()
        self._auto_load_config()
        # Auto-apply smart wordlists after UI is ready
        QTimer.singleShot(500, self._auto_apply_smart_wordlists)

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(6, 6, 6, 6)

        title = QLabel(_("Intruder / Fuzzer"))
        title.setObjectName("sectionTitle")
        main_layout.addWidget(title)

        # Main vertical splitter
        main_splitter = QSplitter(Qt.Orientation.Vertical)

        # ═══════ TOP: Request Editor + Payload Tabs ═══════
        top_splitter = QSplitter(Qt.Orientation.Horizontal)

        # ─── Request Editor ───
        req_group = QGroupBox(_("Target Request (use § as injection point)"))
        req_layout = QVBoxLayout(req_group)
        self.req_text = QTextEdit()
        self.req_text.setPlainText(
            "GET /search?q=§test§ HTTP/1.1\n"
            "Host: httpbin.org\n"
            "User-Agent: CloudixsAI-Proxy/1.0\n"
            "Accept: */*\n\n"
        )
        self.req_text.textChanged.connect(self._on_request_changed)
        req_layout.addWidget(self.req_text)

        # Request helpers
        req_helpers = QHBoxLayout()
        smart_wl_btn = QPushButton(_("Smart Wordlist"))
        smart_wl_btn.setStyleSheet("""
            QPushButton { background-color: #238636; color: white; font-weight: bold; }
            QPushButton:hover { background-color: #2ea043; }
        """)
        smart_wl_btn.clicked.connect(self._smart_wordlist_for_request)
        req_helpers.addWidget(smart_wl_btn)

        clear_req_btn = QPushButton(_("Clear"))
        clear_req_btn.clicked.connect(lambda: self.req_text.clear())
        req_helpers.addWidget(clear_req_btn)

        req_helpers.addStretch()

        # Marker Quick-Insert buttons
        req_helpers.addWidget(QLabel(_("Insert §:")))
        for label in ["§", "§param§", "§path§", "§body§"]:
            btn = QPushButton(label)
            btn.setFixedWidth(60)
            btn.clicked.connect(lambda checked, t=label: self._insert_at_cursor(t))
            req_helpers.addWidget(btn)

        req_layout.addLayout(req_helpers)
        top_splitter.addWidget(req_group)

        # ─── Right: Payload Tabs ───
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)

        # Attack Type
        attack_layout = QHBoxLayout()
        attack_layout.addWidget(QLabel(_("Attack Type:")))
        self.attack_type_combo = QComboBox()
        self.attack_type_combo.addItems(
            ["Sniper", "Battering Ram", "Pitchfork", "Cluster Bomb"]
        )
        self.attack_type_combo.currentTextChanged.connect(self._on_attack_type_changed)
        attack_layout.addWidget(self.attack_type_combo)
        attack_layout.addStretch()

        # Config button
        config_btn = QPushButton(_("Config & Variables"))
        config_btn.clicked.connect(self._open_config_dialog)
        attack_layout.addWidget(config_btn)

        right_layout.addLayout(attack_layout)

        # Payload Set Tab Widget
        self.payload_tabs = QTabWidget()
        self.payload_tabs.setDocumentMode(True)
        self.payload_tabs.setMovable(True)
        self.payload_tabs.tabCloseRequested.connect(self._remove_payload_tab)

        # Add initial payload set
        self._add_payload_set(0, "Set 1")

        right_layout.addWidget(self.payload_tabs, 1)

        # Add/Remove set buttons
        set_btn_layout = QHBoxLayout()
        add_set_btn = QPushButton(_("+ Add Payload Set"))
        add_set_btn.clicked.connect(self._add_new_payload_set)
        set_btn_layout.addWidget(add_set_btn)
        set_btn_layout.addStretch()

        # Quick wordlist for current set
        quick_wl_btn = QPushButton(_("Smart Wordlist for Current Set"))
        quick_wl_btn.clicked.connect(self._smart_wordlist_for_current_set)
        set_btn_layout.addWidget(quick_wl_btn)

        right_layout.addLayout(set_btn_layout)

        top_splitter.addWidget(right_panel)
        top_splitter.setSizes([500, 500])

        main_splitter.addWidget(top_splitter)

        # ═══════ MIDDLE: Controls ═══════
        ctrl_widget = QWidget()
        ctrl = QHBoxLayout(ctrl_widget)
        ctrl.setContentsMargins(4, 4, 4, 4)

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
        self.throttle_spin.setSuffix(" ms")
        ctrl.addWidget(self.throttle_spin)

        # Payload count display
        self.payload_count = QLabel(_("Ready"))
        self.payload_count.setStyleSheet("color: #ff7b00; font-weight: bold;")
        ctrl.addWidget(self.payload_count)

        ctrl.addStretch()

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(300)
        ctrl.addWidget(self.progress_bar)

        main_splitter.addWidget(ctrl_widget)

        # ═══════ BOTTOM: Results ═══════
        results_group = QGroupBox(_("Results"))
        results_layout = QVBoxLayout(results_group)

        # Filter bar
        self.results_filter = ResultsFilterWidget()
        self.results_filter.filter_changed.connect(self._apply_results_filter)
        results_layout.addWidget(self.results_filter)

        # Results table with more columns
        self.results_table = QTableWidget(0, 6)
        self.results_table.setHorizontalHeaderLabels(
            ["#", _("Payload"), _("Status"), _("Length"), _("Time (ms)"), _("Error")]
        )
        self.results_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.results_table.setAlternatingRowColors(True)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.setSortingEnabled(True)
        self.results_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.results_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.results_table.customContextMenuRequested.connect(
            self._results_context_menu
        )

        results_layout.addWidget(self.results_table)
        main_splitter.addWidget(results_group)

        main_splitter.setSizes([400, 50, 350])
        main_layout.addWidget(main_splitter)

    # ── Request Helpers ──

    def _insert_at_cursor(self, text):
        """Insert text at current cursor position in the request editor."""
        cursor = self.req_text.textCursor()
        cursor.insertText(text)
        self.req_text.setFocus()

    def _on_request_changed(self):
        """When request changes, auto-detect and apply relevant wordlists."""
        req = self.req_text.toPlainText().strip()
        if not req:
            return
        # Compute hash to avoid re-applying on every keystroke
        current_hash = hashlib.md5(req.encode()).hexdigest()
        if current_hash == self._last_request_hash:
            return
        self._last_request_hash = current_hash

        # Only auto-apply if current sets have no wordlist files loaded
        # (user hasn't manually configured anything yet)
        has_manual_config = any(
            editor.payload_set.wordlist_files or editor.payload_set.manual_payloads
            for editor in self.current_set_editors.values()
        )
        if not has_manual_config:
            # Auto-detect from request text
            suggestions = self.payload_manager.smart_detect_wordlist(req)
            if suggestions:
                # Top suggestion only (most relevant)
                top_category = suggestions[0]
                files = self.payload_manager.get_wordlist_files_for_category(
                    top_category
                )
                if files:
                    for set_id, editor in self.current_set_editors.items():
                        for f in files:
                            if f not in editor.payload_set.wordlist_files:
                                editor.payload_set.add_wordlist(f)
                        editor._populate()
                    self._update_payload_count()
                    # Auto-save config
                    self._auto_save_config()

    def _auto_apply_smart_wordlists(self):
        """Called on startup to automatically apply smart wordlists for the default request."""
        self._on_request_changed()

    def _auto_save_config(self):
        """Auto-save current intruder configuration to a persistent JSON file."""
        try:
            data = self.payload_manager.to_dict()
            data["request_text"] = self.req_text.toPlainText()
            data["attack_type"] = self.attack_type_combo.currentText()
            data["throttle_ms"] = self.throttle_spin.value()
            config_path = os.path.abspath(self._auto_config_path)
            os.makedirs(os.path.dirname(config_path), exist_ok=True)
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass  # Silently fail - auto-save is best-effort

    def _auto_load_config(self):
        """Auto-load intruder configuration from persistent JSON file."""
        config_path = os.path.abspath(self._auto_config_path)
        if not os.path.exists(config_path):
            return
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            # Load payload sets and custom variables
            if "payload_sets" in data or "custom_variables" in data:
                self.payload_manager.from_dict(data)
            # Restore request text (if present and current is default)
            if "request_text" in data and data["request_text"].strip():
                current = self.req_text.toPlainText().strip()
                default = "GET /search?q=§test§ HTTP/1.1\nHost: httpbin.org\nUser-Agent: CloudixsAI-Proxy/1.0\nAccept: */*\n\n"
                if current == default.strip():
                    self.req_text.blockSignals(True)
                    self.req_text.setPlainText(data["request_text"])
                    self.req_text.blockSignals(False)
            # Restore attack type
            if "attack_type" in data:
                idx = self.attack_type_combo.findText(data["attack_type"])
                if idx >= 0:
                    self.attack_type_combo.setCurrentIndex(idx)
            # Restore throttle
            if "throttle_ms" in data:
                self.throttle_spin.setValue(data["throttle_ms"])
            # Refresh all editors
            for editor in self.current_set_editors.values():
                editor._populate()
            self._update_payload_count()
        except Exception:
            pass  # Silently fail

    def _smart_wordlist_for_request(self):
        """Open smart wordlist selection for the request, applying to all sets."""
        dialog = SmartWordlistDialog(
            self.payload_manager, request_text=self.req_text.toPlainText(), parent=self
        )
        if dialog.exec() == QDialog.DialogCode.Accepted:
            files = dialog.get_selected_files()
            if not files:
                return
            # Apply to all current sets
            for set_id, editor in self.current_set_editors.items():
                for f in files:
                    editor.payload_set.add_wordlist(f)
                editor._populate()
            self._update_payload_count()

    def _smart_wordlist_for_current_set(self):
        """Open smart wordlist selection for the currently visible set."""
        current_idx = self.payload_tabs.currentIndex()
        if current_idx < 0:
            return
        set_id = self.payload_tabs.widget(current_idx).property("set_id")
        if set_id is None:
            return
        editor = self.current_set_editors.get(set_id)
        if editor:
            editor._smart_selection()

    # ── Payload Set Management ──

    def _add_payload_set(self, set_id: int, name: str):
        """Create a payload set tab with its editor panel."""
        pset = self.payload_manager.get_or_create_set(set_id, name=name)

        scroll = QWidget()
        scroll.setProperty("set_id", set_id)
        scroll_layout = QVBoxLayout(scroll)

        editor = PayloadSetPanel(pset, self.payload_manager, parent=self)
        editor.changed.connect(self._update_payload_count)
        scroll_layout.addWidget(editor)
        scroll_layout.addStretch()

        # Make tabs closeable after first set
        self.payload_tabs.addTab(scroll, name)
        if self.payload_tabs.count() > 1:
            self.payload_tabs.setTabsClosable(True)
        else:
            self.payload_tabs.setTabsClosable(False)

        self.current_set_editors[set_id] = editor

    def _add_new_payload_set(self):
        """Add a new payload position set."""
        # Count injection markers to determine max sets needed
        req = self.req_text.toPlainText()
        pattern = re.compile(r"§(.*?)§")
        matches_count = len(list(pattern.finditer(req)))
        if matches_count == 0 and "§" in req:
            matches_count = 1

        # Find next available set_id
        existing_ids = set(self.current_set_editors.keys())
        next_id = 0
        while next_id in existing_ids:
            next_id += 1

        name = f"Set {next_id + 1}"
        self._add_payload_set(next_id, name)

        # Update attack type if needed
        self._on_attack_type_changed(self.attack_type_combo.currentText())

    def _remove_payload_tab(self, index):
        """Remove a payload set tab."""
        if self.payload_tabs.count() <= 1:
            return  # Keep at least one

        widget = self.payload_tabs.widget(index)
        set_id = widget.property("set_id")
        if set_id is not None:
            self.payload_manager.remove_set(set_id)
            if set_id in self.current_set_editors:
                del self.current_set_editors[set_id]

        self.payload_tabs.removeTab(index)

        if self.payload_tabs.count() <= 1:
            self.payload_tabs.setTabsClosable(False)

        self._update_payload_count()

    def _on_attack_type_changed(self, text):
        """When attack type changes, ensure correct number of payload sets."""
        req = self.req_text.toPlainText()
        pattern = re.compile(r"§(.*?)§")
        count = len(list(pattern.finditer(req)))
        if count == 0 and "§" in req:
            count = 1

        if text in ["Pitchfork", "Cluster Bomb"]:
            # Needs multiple payload sets based on injection points
            target_sets = max(1, count)
        else:
            # Sniper and Battering Ram use only 1 set
            target_sets = 1

        current_count = len(self.current_set_editors)

        if target_sets > current_count:
            for i in range(current_count, target_sets):
                name = f"Set {i + 1}"
                # Find unused set_id
                existing_ids = set(self.current_set_editors.keys())
                next_id = 0
                while next_id in existing_ids:
                    next_id += 1
                self._add_payload_set(next_id, name)
        elif target_sets < current_count:
            # Remove extra tabs
            while self.payload_tabs.count() > target_sets:
                self._remove_payload_tab(self.payload_tabs.count() - 1)

    # ── Config Dialog ──

    def _open_config_dialog(self):
        """Open configuration dialog for variables, threads, save/load."""
        dialog = AttackConfigDialog(self.payload_manager, parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            # Refresh variable combo in all payload set editors
            for editor in self.current_set_editors.values():
                editor._refresh_variable_combo()
                editor._update_stats()
            self._update_payload_count()

    # ── Payload Count ──

    def _update_payload_count(self):
        """Update the total payload count display."""
        resolved = self.payload_manager.resolve_all_payloads()
        total_per_set = {k: len(v) for k, v in resolved.items()}

        # Calculate total based on attack type
        attack_type = self.attack_type_combo.currentText()
        if attack_type == "Sniper":
            total = total_per_set.get(0, 0) * len(resolved.get(0, []))
            if total == 0:
                total = sum(total_per_set.values())
        elif attack_type == "Battering Ram":
            total = total_per_set.get(0, 0) if 0 in total_per_set else 0
        elif attack_type == "Pitchfork":
            if total_per_set:
                total = min(total_per_set.values())
            else:
                total = 0
        elif attack_type == "Cluster Bomb":
            total = 1
            for v in total_per_set.values():
                total *= v
        else:
            total = sum(total_per_set.values())

        set_count = len(self.current_set_editors)
        self.payload_count.setText(
            _("~{total} requests across {sets} payload sets").format(
                total=total, sets=set_count
            )
        )

    # ── Start / Stop ──

    def load_request(self, raw_request):
        """Load a request from proxy history."""
        self.req_text.setPlainText(raw_request)

    def _start_attack(self):
        """Start the intruder attack with current configuration."""
        raw = self.req_text.toPlainText().strip()
        if not raw:
            QMessageBox.warning(self, _("Error"), _("Request cannot be empty."))
            return

        # Check injection points
        pattern = re.compile(r"§(.*?)§")
        matches = list(pattern.finditer(raw))
        if not matches and "§" not in raw:
            QMessageBox.warning(
                self,
                _("Error"),
                _(
                    "No § injection markers found. Place § markers where payloads should be injected."
                ),
            )
            return

        attack_type = self.attack_type_combo.currentText()

        # Resolve all payloads via PayloadManager
        resolved = self.payload_manager.resolve_all_payloads()

        if not resolved:
            QMessageBox.warning(self, _("Error"), _("No payloads configured."))
            return

        # Build payloads_list for engine
        payloads_list = []
        processors = []
        for set_id in sorted(resolved.keys()):
            payloads_list.append(resolved[set_id])
            pset = self.payload_manager.get_set(set_id)
            if pset and pset.processor:
                processors.append(pset.processor)
            else:
                processors.append(RawProcessor())

        if not payloads_list:
            return

        # Validate payload counts for attack type
        if attack_type == "Sniper":
            if not payloads_list[0]:
                QMessageBox.warning(self, _("Error"), _("Payload Set 1 is empty."))
                return
        elif attack_type in ["Pitchfork", "Cluster Bomb"]:
            for i, ps in enumerate(payloads_list):
                if not ps:
                    QMessageBox.warning(
                        self, _("Error"), _("Payload Set {n} is empty.").format(n=i + 1)
                    )
                    return

        # Clear previous results
        self.all_results.clear()
        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)

        # Calculate total
        if attack_type == "Sniper":
            total = len(payloads_list[0]) * max(1, len(matches))
        elif attack_type == "Battering Ram":
            total = len(payloads_list[0])
        elif attack_type == "Pitchfork":
            total = min([len(s) for s in payloads_list])
        elif attack_type == "Cluster Bomb":
            total = 1
            for s in payloads_list:
                total *= len(s)
        else:
            total = sum(len(s) for s in payloads_list)

        self.progress_bar.setMaximum(total)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.payload_count.setText(_("Running {count} requests...").format(count=total))

        # Create and start worker
        self.worker = IntruderWorker(
            raw,
            payloads_list,
            attack_type=attack_type,
            marker="§",
            processors=processors,
        )
        self.worker.throttle_ms = self.throttle_spin.value()
        self.worker.signals.result.connect(self._on_result)
        self.worker.signals.progress.connect(self._on_progress)
        self.worker.signals.finished.connect(self._on_finished)
        self.worker.start()

    def _stop_attack(self):
        """Stop the running attack."""
        if self.worker:
            self.worker.cancel()

    def _on_result(self, data):
        """Handle a single result."""
        self.all_results.append(data)
        self._append_result_row(data)

    def _append_result_row(self, data):
        """Add a result row to the table."""
        # Check if this row passes current filter
        if not self._passes_filter(data):
            return

        row = 0
        current_count = self.results_table.rowCount()
        self.results_table.insertRow(row)

        # Number
        num_item = QTableWidgetItem(str(current_count + 1))
        num_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_table.setItem(row, 0, num_item)

        # Payload
        self.results_table.setItem(row, 1, QTableWidgetItem(data["payload"]))

        # Status code
        status = str(data["status_code"])
        s_item = QTableWidgetItem(status)
        s_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

        # Color-code status
        if data["error"]:
            s_item.setForeground(QColor("#f85149"))
            s_item.setToolTip(data["error"])
        elif status.startswith("2"):
            s_item.setForeground(QColor("#3fb950"))
        elif status.startswith("3"):
            s_item.setForeground(QColor("#58a6ff"))
        elif status.startswith("4"):
            s_item.setForeground(QColor("#f0883e"))
        elif status.startswith("5"):
            s_item.setForeground(QColor("#f85149"))
        elif status == "0":
            s_item.setForeground(QColor("#8b949e"))

        self.results_table.setItem(row, 2, s_item)

        # Length
        length_item = QTableWidgetItem(str(data["length"]))
        length_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_table.setItem(row, 3, length_item)

        # Time
        time_item = QTableWidgetItem(str(data["elapsed_ms"]))
        time_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_table.setItem(row, 4, time_item)

        # Error
        error_item = QTableWidgetItem(data.get("error", ""))
        if data.get("error"):
            error_item.setForeground(QColor("#f85149"))
        self.results_table.setItem(row, 5, error_item)

        # Highlight row if interesting (not 200, not error-0)
        if self.results_filter.highlight_check.isChecked() and data.get(
            "status_code", 0
        ) not in [200, 0]:
            for col in range(self.results_table.columnCount()):
                item = self.results_table.item(row, col)
                if item:
                    item.setBackground(QColor("#1f3a5f"))

    def _on_progress(self, current, total):
        """Update progress indicators."""
        self.progress_bar.setValue(current)
        self.payload_count.setText(
            _("Progress: {current}/{total}").format(current=current, total=total)
        )

    def _on_finished(self):
        """Handle attack completion."""
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        count = len(self.all_results)
        # Count interesting results
        interesting = sum(
            1 for r in self.all_results if r.get("status_code", 0) not in [200, 0]
        )
        self.payload_count.setText(
            _("Completed - {total} results ({interesting} interesting)").format(
                total=count, interesting=interesting
            )
        )

    # ── Results Filtering ──

    def _passes_filter(self, data: dict) -> bool:
        """Check if a result passes current filter criteria."""
        filter_w = self.results_filter

        # Text search
        search_text = filter_w.search_input.text().lower()
        if search_text:
            if search_text not in data.get("payload", "").lower():
                if search_text not in str(data.get("status_code", "")):
                    if search_text not in data.get("error", "").lower():
                        return False

        # Status filter
        status_filter = filter_w.status_filter.currentText()
        if status_filter != _("All"):
            status_str = str(data.get("status_code", ""))
            if status_filter == "0 (Error)":
                if status_str != "0":
                    return False
            elif not status_str.startswith(status_filter[0]):
                return False

        # Length filter
        length = data.get("length", 0)
        min_len = filter_w.min_length.value()
        max_len = filter_w.max_length.value()
        if length < min_len:
            return False
        if max_len > 0 and length > max_len:
            return False

        return True

    def _apply_results_filter(self):
        """Re-apply the filter to all results and rebuild table."""
        # Save sort column/order
        sort_col = self.results_table.horizontalHeader().sortIndicatorSection()
        sort_order = self.results_table.horizontalHeader().sortIndicatorOrder()

        self.results_table.setSortingEnabled(False)
        self.results_table.setRowCount(0)

        for data in self.all_results:
            if self._passes_filter(data):
                self._append_result_row(data)

        self.results_table.setSortingEnabled(True)
        # Try to restore sort
        if sort_col >= 0:
            self.results_table.sortItems(sort_col, sort_order)

        count = self.results_table.rowCount()
        total = len(self.all_results)
        self.progress_bar.setFormat(
            _("{filtered} / {total} results shown").format(filtered=count, total=total)
        )

    # ── Results Context Menu ──

    def _results_context_menu(self, pos):
        """Show context menu for results table."""
        menu = QMenu()

        # Send to Repeater
        send_action = QAction(_("Send to Repeater"), self)
        send_action.triggered.connect(self._send_selected_to_repeater)
        menu.addAction(send_action)

        # Copy payload
        copy_action = QAction(_("Copy Payload"), self)
        copy_action.triggered.connect(self._copy_selected_payload)
        menu.addAction(copy_action)

        menu.addSeparator()

        # Show unique status codes
        status_action = QAction(_("Show Status Summary"), self)
        status_action.triggered.connect(self._show_status_summary)
        menu.addAction(status_action)

        menu.addSeparator()

        # Clear
        clear_action = QAction(_("Clear Results"), self)
        clear_action.triggered.connect(lambda: self.results_table.setRowCount(0))
        menu.addAction(clear_action)

        menu.exec(self.results_table.mapToGlobal(pos))

    def _send_selected_to_repeater(self):
        """Send selected result's request to Repeater tab."""
        selected = self.results_table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        payload = (
            self.results_table.item(row, 1).text()
            if self.results_table.item(row, 1)
            else ""
        )

        # Find main window and repeater tab
        main_window = self.window()
        if main_window and hasattr(main_window, "send_to_repeater"):
            original = self.req_text.toPlainText()
            # Replace § markers with the actual payload for this position
            modified = original.replace("§", payload)
            main_window.send_to_repeater(modified)

    def _copy_selected_payload(self):
        """Copy selected payload to clipboard."""
        selected = self.results_table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        payload = (
            self.results_table.item(row, 1).text()
            if self.results_table.item(row, 1)
            else ""
        )
        if payload:
            from PyQt6.QtWidgets import QApplication

            QApplication.clipboard().setText(payload)

    def _show_status_summary(self):
        """Show a summary of status codes in results."""
        status_counts = Counter(r.get("status_code", 0) for r in self.all_results)
        total = len(self.all_results)

        summary = _("Status Code Summary ({total} total):\n\n").format(total=total)
        for status in sorted(status_counts.keys(), key=lambda x: str(x)):
            count = status_counts[status]
            pct = (count / total * 100) if total > 0 else 0
            summary += f"  {status}: {count} ({pct:.1f}%)\n"

        QMessageBox.information(self, _("Status Summary"), summary)
