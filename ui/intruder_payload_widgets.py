"""
CloudixsAI Proxy - Intruder Payload UI Widgets
Advanced widgets for payload management: multi-wordlist, processors, custom variables.
"""

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMenu,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedLayout,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import _
from core.intruder_payload_manager import (
    WORDLIST_DIR,
    CustomVariable,
    PayloadManager,
    PayloadSet,
)
from core.intruder_processors import (
    BUILTIN_PROCESSORS,
    PayloadProcessor,
    get_processor_by_name,
)
from core.logging_utils import get_logger

logger = get_logger("intruder_payload_widgets")


# ─────────────────────────────────────────────────────────
# Wordlist Selection Dialog
# ─────────────────────────────────────────────────────────


class SmartWordlistDialog(QDialog):
    """Dialog for smart wordlist selection - suggests relevant wordlists and allows browsing all."""

    def __init__(
        self, payload_manager: PayloadManager, request_text: str = "", parent=None
    ):
        super().__init__(parent)
        self.payload_manager = payload_manager
        self.request_text = request_text
        self.selected_categories: list = []
        self._custom_file_paths: list = []  # Cached custom file paths (survives dialog close)
        self.setWindowTitle(_("Smart Wordlist Selection"))
        self.setMinimumSize(650, 500)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        # Smart Suggestions header
        header = QLabel(_("Wordlist Selection"))
        header.setObjectName("sectionTitle")
        layout.addWidget(header)

        # Smart detected suggestions
        if self.request_text:
            suggestions = self.payload_manager.smart_detect_wordlist(self.request_text)
            if suggestions:
                suggest_label = QLabel(
                    _("Smart Suggestions (based on request analysis):")
                )
                suggest_label.setStyleSheet(
                    "color: #3fb950; font-weight: bold; font-size: 12px;"
                )
                layout.addWidget(suggest_label)

                suggest_layout = QHBoxLayout()
                for key in suggestions[:5]:
                    info = self._get_info(key)
                    btn = QPushButton(info["label"] if info else key)
                    btn.setToolTip(info.get("description", "") if info else "")
                    btn.setStyleSheet("""
                        QPushButton {
                            background-color: #238636; color: white; border-radius: 4px;
                            padding: 8px 14px; font-weight: bold;
                        }
                        QPushButton:hover { background-color: #2ea043; }
                    """)
                    btn.clicked.connect(lambda checked, k=key: self._quick_add(k))
                    suggest_layout.addWidget(btn)
                suggest_layout.addStretch()
                layout.addLayout(suggest_layout)

                suggestion_sep = QFrame()
                suggestion_sep.setFrameShape(QFrame.Shape.HLine)
                suggestion_sep.setStyleSheet("color: #30363d;")
                layout.addWidget(suggestion_sep)

        # Tab widget: Browse Categories / Custom Files
        tabs = QTabWidget()
        self._create_browse_tab(tabs)
        self._create_custom_tab(tabs)
        self._create_current_tab(tabs)
        layout.addWidget(tabs)

        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        ok_btn = QPushButton(_("Load Selected"))
        ok_btn.setObjectName("sendBtn")
        ok_btn.clicked.connect(self.accept)
        cancel_btn = QPushButton(_("Cancel"))
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(ok_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addLayout(btn_layout)

    def _get_info(self, key):
        options = self.payload_manager.get_wordlist_options()
        for opt in options:
            if opt["key"] == key:
                return opt
        return None

    def _quick_add(self, key):
        """Quick-add a wordlist category to current selection."""
        if key not in self.selected_categories:
            self.selected_categories.append(key)
            self._refresh_current_list()

    def _create_browse_tab(self, tabs):
        """Browse tab: shows all wordlist categories organized by type."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; }")

        container = QWidget()
        cat_layout = QVBoxLayout(container)

        options = self.payload_manager.get_wordlist_options()
        for opt in options:
            group = QGroupBox(opt["label"])
            group.setToolTip(opt.get("description", ""))
            group.setCheckable(True)
            group.setChecked(opt["key"] in self.selected_categories)
            group.toggled.connect(
                lambda checked, k=opt["key"]: self._on_category_toggled(k, checked)
            )

            group_layout = QVBoxLayout(group)

            # Files info
            files_str = ", ".join(opt.get("files", []))
            file_label = QLabel(_("Files: {files}").format(files=files_str))
            file_label.setStyleSheet("color: #8b949e; font-size: 11px;")
            group_layout.addWidget(file_label)

            desc_label = QLabel(opt.get("description", ""))
            desc_label.setStyleSheet("color: #c9d1d9; font-size: 12px;")
            desc_label.setWordWrap(True)
            group_layout.addWidget(desc_label)

            # Sample count
            sample_files = self.payload_manager.get_wordlist_files_for_category(
                opt["key"]
            )
            total_lines = 0
            for sf in sample_files:
                try:
                    with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                        total_lines += sum(
                            1 for line in f if line.strip() and not line.startswith("#")
                        )
                except OSError as exc:
                    logger.warning("Unable to read wordlist %s: %s", sf, exc)
            count_label = QLabel(_("~{count} payloads").format(count=total_lines))
            count_label.setStyleSheet(
                "color: #ff7b00; font-size: 12px; font-weight: bold;"
            )
            group_layout.addWidget(count_label)

            cat_layout.addWidget(group)

        cat_layout.addStretch()
        scroll.setWidget(container)
        tabs.addTab(scroll, _("Browse Categories"))

    def _create_custom_tab(self, tabs):
        """Custom tab: user can select individual wordlist files from the wordlists directory."""
        container = QWidget()
        layout = QVBoxLayout(container)

        add_btn = QPushButton(_("Add Custom Wordlist File..."))
        add_btn.clicked.connect(self._browse_custom_file)
        layout.addWidget(add_btn)

        self.custom_file_list = QListWidget()
        layout.addWidget(self.custom_file_list)

        layout.addStretch()
        tabs.addTab(container, _("Custom Files"))

    def _create_current_tab(self, tabs):
        """Current tab: shows currently selected wordlist categories."""
        container = QWidget()
        layout = QVBoxLayout(container)

        self.current_list = QTreeWidget()
        self.current_list.setHeaderLabels([_("Category"), _("Files")])
        self.current_list.setAlternatingRowColors(True)
        layout.addWidget(self.current_list)

        remove_selected = QPushButton(_("Remove Selected"))
        remove_selected.clicked.connect(self._remove_selected)
        layout.addWidget(remove_selected)

        tabs.addTab(container, _("Current Selection"))

    def _on_category_toggled(self, key, checked):
        if checked and key not in self.selected_categories:
            self.selected_categories.append(key)
        elif not checked and key in self.selected_categories:
            self.selected_categories.remove(key)
        self._refresh_current_list()

    def _refresh_current_list(self):
        self.current_list.clear()
        for key in self.selected_categories:
            info = self._get_info(key)
            if info:
                item = QTreeWidgetItem(
                    [info["label"], ", ".join(info.get("files", []))]
                )
                item.setData(0, Qt.ItemDataRole.UserRole, key)
                self.current_list.addTopLevelItem(item)

    def _browse_custom_file(self):
        path, _filter = QFileDialog.getOpenFileName(
            self,
            _("Select Wordlist File"),
            WORDLIST_DIR,
            _("Text Files (*.txt);;All Files (*)"),
        )
        if path:
            self.custom_file_list.addItem(path)
            self._custom_file_paths.append(path)

    def _remove_selected(self):
        for item in self.current_list.selectedItems():
            key = item.data(0, Qt.ItemDataRole.UserRole)
            if key in self.selected_categories:
                self.selected_categories.remove(key)
        self._refresh_current_list()

    def get_selected_files(self) -> list:
        """Return list of full file paths selected. Uses cached paths to survive dialog close."""
        files = []
        for key in self.selected_categories:
            files.extend(self.payload_manager.get_wordlist_files_for_category(key))
        files.extend(self._custom_file_paths)
        return list(set(files))


# ─────────────────────────────────────────────────────────
# Payload Processor Selector Widget
# ─────────────────────────────────────────────────────────


class PayloadProcessorWidget(QWidget):
    """Widget for selecting and configuring a payload processor."""

    changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._processor = get_processor_by_name("Raw")
        self._init_ui()

    def _init_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        layout.addWidget(QLabel(_("Processor:")))
        self.processor_combo = QComboBox()
        self.processor_combo.setMinimumWidth(200)
        for proc in BUILTIN_PROCESSORS:
            self.processor_combo.addItem(proc.name, proc.__class__.__name__)
        self.processor_combo.currentTextChanged.connect(self._on_processor_changed)
        layout.addWidget(self.processor_combo)

        self.desc_label = QLabel(self._processor.description)
        self.desc_label.setStyleSheet("color: #8b949e; font-size: 11px;")
        layout.addWidget(self.desc_label)
        layout.addStretch()

    def _on_processor_changed(self, name):
        self._processor = get_processor_by_name(name)
        self.desc_label.setText(self._processor.description)
        self.changed.emit()

    def get_processor(self) -> PayloadProcessor:
        return self._processor

    def set_processor(self, processor: PayloadProcessor):
        idx = self.processor_combo.findText(processor.name)
        if idx >= 0:
            self.processor_combo.setCurrentIndex(idx)
        self._processor = processor


# ─────────────────────────────────────────────────────────
# Prefix/Suffix Widget
# ─────────────────────────────────────────────────────────


class PrefixSuffixWidget(QWidget):
    """Widget for configuring prefix and suffix for payloads."""

    changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._init_ui()

    def _init_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        layout.addWidget(QLabel(_("Prefix:")))
        self.prefix_input = QLineEdit()
        self.prefix_input.setPlaceholderText(_("e.g. ' OR '1'='"))
        self.prefix_input.setMaximumWidth(150)
        self.prefix_input.textChanged.connect(self.changed.emit)
        layout.addWidget(self.prefix_input)

        layout.addWidget(QLabel(_("Suffix:")))
        self.suffix_input = QLineEdit()
        self.suffix_input.setPlaceholderText(_("e.g. '--"))
        self.suffix_input.setMaximumWidth(150)
        self.suffix_input.textChanged.connect(self.changed.emit)
        layout.addWidget(self.suffix_input)

        layout.addWidget(QLabel(_("NOTE: prefix/suffix applied BEFORE processor")))
        layout.addStretch()

    def get_prefix(self) -> str:
        return self.prefix_input.text()

    def get_suffix(self) -> str:
        return self.suffix_input.text()

    def set_prefix(self, prefix: str):
        self.prefix_input.setText(prefix)

    def set_suffix(self, suffix: str):
        self.suffix_input.setText(suffix)


# ─────────────────────────────────────────────────────────
# Custom Variable Editor Dialog
# ─────────────────────────────────────────────────────────


class CustomVariableDialog(QDialog):
    """Dialog for creating/editing custom variables."""

    def __init__(self, variable: CustomVariable = None, parent=None):
        super().__init__(parent)
        self.variable = variable or CustomVariable()
        self.setWindowTitle(
            _("Custom Variable: {name}").format(
                name=self.variable.name or _("New Variable")
            )
        )
        self.setMinimumWidth(500)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        # Name
        name_layout = QHBoxLayout()
        name_layout.addWidget(QLabel(_("Variable Name:")))
        self.name_input = QLineEdit(self.variable.name)
        self.name_input.setPlaceholderText("e.g. USER_ID")
        self.name_input.textChanged.connect(self._on_change)
        name_layout.addWidget(self.name_input)
        layout.addLayout(name_layout)

        # Type selection
        type_group = QGroupBox(_("Variable Type"))
        type_layout = QVBoxLayout(type_group)

        self.type_buttons = QButtonGroup(self)
        self.static_radio = QRadioButton(_("Static List (enter values manually)"))
        self.range_radio = QRadioButton(_("Numeric Range"))
        self.template_radio = QRadioButton(_("String Template"))
        self.random_radio = QRadioButton(_("Random Strings"))
        self.file_radio = QRadioButton(_("Load from File"))

        for rb in [
            self.static_radio,
            self.range_radio,
            self.template_radio,
            self.random_radio,
            self.file_radio,
        ]:
            type_layout.addWidget(rb)
            self.type_buttons.addButton(rb)

        self.static_radio.setChecked(True)
        self.type_buttons.buttonClicked.connect(self._on_type_changed)
        layout.addWidget(type_group)

        # Stacked input area
        self.stack_widget = QWidget()
        self.stack_layout = QStackedLayout(self.stack_widget)

        # Page 0: Static list
        self.static_text = QTextEdit()
        self.static_text.setPlaceholderText(_("Enter values, one per line"))
        self.static_text.setMaximumHeight(150)
        if self.variable._values and not self.variable._generator_config:
            self.static_text.setPlainText("\n".join(self.variable._values))
        self.stack_layout.addWidget(self.static_text)

        # Page 1: Range
        range_widget = QWidget()
        range_layout = QFormLayout(range_widget)
        self.range_start = QSpinBox()
        self.range_start.setRange(-99999, 99999)
        self.range_start.setValue(0)
        self.range_end = QSpinBox()
        self.range_end.setRange(-99999, 99999)
        self.range_end.setValue(100)
        self.range_step = QSpinBox()
        self.range_step.setRange(1, 99999)
        self.range_step.setValue(1)
        range_layout.addRow(_("Start:"), self.range_start)
        range_layout.addRow(_("End:"), self.range_end)
        range_layout.addRow(_("Step:"), self.range_step)
        self.stack_layout.addWidget(range_widget)

        # Page 2: Template
        template_widget = QWidget()
        template_layout = QFormLayout(template_widget)
        self.template_input = QLineEdit("{0}")
        self.template_input.setPlaceholderText(_("e.g. user{0}@domain.com"))
        self.template_substitutions = QTextEdit()
        self.template_substitutions.setPlaceholderText(
            _("Substitution values, one per line")
        )
        self.template_substitutions.setMaximumHeight(100)
        template_layout.addRow(_("Template:"), self.template_input)
        template_layout.addRow(_("Substitutions:"), self.template_substitutions)
        self.stack_layout.addWidget(template_widget)

        # Page 3: Random
        random_widget = QWidget()
        random_layout = QFormLayout(random_widget)
        self.random_length = QSpinBox()
        self.random_length.setRange(1, 256)
        self.random_length.setValue(8)
        self.random_count = QSpinBox()
        self.random_count.setRange(1, 10000)
        self.random_count.setValue(10)
        self.random_charset = QLineEdit("abcdefghijklmnopqrstuvwxyz0123456789")
        random_layout.addRow(_("Length:"), self.random_length)
        random_layout.addRow(_("Count:"), self.random_count)
        random_layout.addRow(_("Charset:"), self.random_charset)
        self.stack_layout.addWidget(random_widget)

        # Page 4: File
        file_widget = QWidget()
        file_layout = QHBoxLayout(file_widget)
        self.file_path_input = QLineEdit()
        self.file_path_input.setPlaceholderText(_("Select a file..."))
        file_browse_btn = QPushButton(_("Browse..."))
        file_browse_btn.clicked.connect(self._browse_file)
        file_layout.addWidget(self.file_path_input)
        file_layout.addWidget(file_browse_btn)
        self.stack_layout.addWidget(file_widget)

        self.stack_layout.setCurrentIndex(0)
        layout.addWidget(self.stack_widget)

        # Buttons
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_change(self):
        pass

    def _on_type_changed(self, button):
        self.stack_layout.setCurrentIndex(self.type_buttons.buttons().index(button))

    def _browse_file(self):
        path, _filter = QFileDialog.getOpenFileName(self, _("Select Variable File"))
        if path:
            self.file_path_input.setText(path)

    def _on_accept(self):
        self.variable.name = self.name_input.text().strip()
        if not self.variable.name:
            QMessageBox.warning(self, _("Error"), _("Variable name cannot be empty."))
            return

        if self.static_radio.isChecked():
            self.variable.set_static_list(
                [
                    line.strip()
                    for line in self.static_text.toPlainText().split("\n")
                    if line.strip()
                ]
            )
        elif self.range_radio.isChecked():
            self.variable.set_range(
                self.range_start.value(),
                self.range_end.value(),
                self.range_step.value(),
            )
        elif self.template_radio.isChecked():
            self.variable.set_template(
                self.template_input.text(),
                [
                    line.strip()
                    for line in self.template_substitutions.toPlainText().split("\n")
                    if line.strip()
                ],
            )
        elif self.random_radio.isChecked():
            self.variable.set_random(
                self.random_length.value(),
                self.random_count.value(),
                self.random_charset.text(),
            )
        elif self.file_radio.isChecked():
            self.variable.set_file(self.file_path_input.text())

        self.accept()


# ─────────────────────────────────────────────────────────
# Custom Variable Manager Widget
# ─────────────────────────────────────────────────────────


class CustomVariableListWidget(QWidget):
    """Widget for managing custom variables."""

    changed = pyqtSignal()

    def __init__(self, payload_manager: PayloadManager, parent=None):
        super().__init__(parent)
        self.payload_manager = payload_manager
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        header_layout = QHBoxLayout()
        header_layout.addWidget(QLabel(_("Custom Variables:")))
        header_layout.addStretch()

        add_btn = QPushButton(_("+ New"))
        add_btn.setStyleSheet("""
            QPushButton { background-color: #238636; color: white; padding: 4px 12px; font-weight: bold; }
            QPushButton:hover { background-color: #2ea043; }
        """)
        add_btn.clicked.connect(self._add_variable)
        header_layout.addWidget(add_btn)

        del_btn = QPushButton(_("Delete"))
        del_btn.setObjectName("dangerBtn")
        del_btn.clicked.connect(self._delete_variable)
        header_layout.addWidget(del_btn)

        layout.addLayout(header_layout)

        self.variable_list = QTreeWidget()
        self.variable_list.setHeaderLabels([_("Name"), _("Type"), _("Items")])
        self.variable_list.setAlternatingRowColors(True)
        self.variable_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.variable_list.customContextMenuRequested.connect(self._show_context_menu)
        self.variable_list.itemDoubleClicked.connect(self._edit_variable)
        self.variable_list.setRootIsDecorated(False)
        layout.addWidget(self.variable_list)

    def refresh(self):
        self.variable_list.clear()
        for name, var in self.payload_manager.custom_variables.items():
            values = var.get_values()
            type_str = (
                "Static"
                if not var._generator_config
                else var._generator_config.get("type", "Unknown").capitalize()
            )
            item = QTreeWidgetItem([name, type_str, str(len(values))])
            item.setData(0, Qt.ItemDataRole.UserRole, name)
            self.variable_list.addTopLevelItem(item)

    def _add_variable(self):
        dialog = CustomVariableDialog(parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            var = dialog.variable
            self.payload_manager.add_custom_variable(var.name, var)
            self.refresh()
            self.changed.emit()

    def _edit_variable(self, item, column):
        name = item.data(0, Qt.ItemDataRole.UserRole)
        var = self.payload_manager.get_variable(name)
        if var:
            dialog = CustomVariableDialog(var, parent=self)
            if dialog.exec() == QDialog.DialogCode.Accepted:
                # If name changed, re-register
                new_name = dialog.variable.name
                if new_name != name:
                    self.payload_manager.remove_custom_variable(name)
                self.payload_manager.add_custom_variable(new_name, dialog.variable)
                self.refresh()
                self.changed.emit()

    def _delete_variable(self):
        item = self.variable_list.currentItem()
        if item:
            name = item.data(0, Qt.ItemDataRole.UserRole)
            self.payload_manager.remove_custom_variable(name)
            self.refresh()
            self.changed.emit()

    def _show_context_menu(self, pos):
        item = self.variable_list.itemAt(pos)
        if not item:
            return
        menu = QMenu()
        edit_action = QAction(_("Edit Variable"), self)
        edit_action.triggered.connect(lambda: self._edit_variable(item, 0))
        menu.addAction(edit_action)
        delete_action = QAction(_("Delete Variable"), self)
        delete_action.triggered.connect(self._delete_variable)
        menu.addAction(delete_action)
        menu.exec(self.variable_list.mapToGlobal(pos))


# ─────────────────────────────────────────────────────────
# Payload Set Editor Panel (inside intruder tab)
# ─────────────────────────────────────────────────────────


class PayloadSetPanel(QGroupBox):
    """Panel for editing a single PayloadSet with full configuration."""

    changed = pyqtSignal()

    def __init__(
        self, payload_set: PayloadSet, payload_manager: PayloadManager, parent=None
    ):
        super().__init__(parent)
        self.payload_set = payload_set
        self.payload_manager = payload_manager
        self.setTitle(_("Payload Set: {name}").format(name=payload_set.name))
        self._init_ui()
        self._populate()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        # Name + Processor row
        top_row = QHBoxLayout()

        top_row.addWidget(QLabel(_("Name:")))
        self.name_input = QLineEdit(self.payload_set.name)
        self.name_input.textChanged.connect(self._on_name_changed)
        top_row.addWidget(self.name_input)

        # Processor selector
        self.processor_widget = PayloadProcessorWidget()
        self.processor_widget.set_processor(self.payload_set.processor)
        self.processor_widget.changed.connect(self._on_processor_changed)
        top_row.addWidget(self.processor_widget)
        layout.addLayout(top_row)

        # Prefix/Suffix
        self.prefix_suffix = PrefixSuffixWidget()
        self.prefix_suffix.set_prefix(self.payload_set.prefix)
        self.prefix_suffix.set_suffix(self.payload_set.suffix)
        self.prefix_suffix.changed.connect(self._on_prefix_suffix_changed)
        layout.addWidget(self.prefix_suffix)

        # Splitter: Wordlist files + Manual payloads
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Wordlist files
        files_widget = QWidget()
        files_layout = QVBoxLayout(files_widget)

        files_header = QHBoxLayout()
        files_header.addWidget(QLabel(_("Wordlist Files:")))
        files_header.addStretch()
        add_file_btn = QPushButton(_("+ Add Wordlist"))
        add_file_btn.clicked.connect(self._add_wordlist_file)
        files_header.addWidget(add_file_btn)

        smart_btn = QPushButton(_("Smart Selection..."))
        smart_btn.clicked.connect(self._smart_selection)
        files_header.addWidget(smart_btn)

        remove_file_btn = QPushButton(_("Remove"))
        remove_file_btn.clicked.connect(self._remove_wordlist_file)
        files_header.addWidget(remove_file_btn)

        files_layout.addLayout(files_header)

        self.wordlist_list = QListWidget()
        self.wordlist_list.setAlternatingRowColors(True)
        files_layout.addWidget(self.wordlist_list)

        # Wordlist stats label
        self.wordlist_stats = QLabel("")
        self.wordlist_stats.setStyleSheet("color: #8b949e; font-size: 11px;")
        files_layout.addWidget(self.wordlist_stats)

        splitter.addWidget(files_widget)

        # Right: Manual payloads
        manual_widget = QWidget()
        manual_layout = QVBoxLayout(manual_widget)
        manual_layout.addWidget(QLabel(_("Manual Payloads (one per line):")))

        self.manual_text = QTextEdit()
        self.manual_text.setPlainText(self.payload_set.get_manual_payloads_text())
        self.manual_text.textChanged.connect(self._on_manual_changed)
        manual_layout.addWidget(self.manual_text)

        splitter.addWidget(manual_widget)

        splitter.setSizes([300, 300])
        layout.addWidget(splitter, 1)

        # Custom variables for this set
        var_layout = QHBoxLayout()
        var_layout.addWidget(QLabel(_("Custom Variables (select to include):")))
        self.variable_combo = QComboBox()
        self.variable_combo.setMinimumWidth(200)
        self.variable_combo.currentTextChanged.connect(self._on_variable_selected)
        var_layout.addWidget(self.variable_combo)
        add_var_btn = QPushButton(_("Add >>"))
        add_var_btn.clicked.connect(self._add_variable_ref)
        var_layout.addWidget(add_var_btn)
        remove_var_btn = QPushButton(_("Remove"))
        remove_var_btn.clicked.connect(self._remove_variable_ref)
        var_layout.addWidget(remove_var_btn)
        var_layout.addStretch()
        layout.addLayout(var_layout)

        self.selected_vars_list = QListWidget()
        self.selected_vars_list.setMaximumHeight(80)
        layout.addWidget(self.selected_vars_list)

        # Payload count
        self.count_label = QLabel("")
        self.count_label.setStyleSheet(
            "color: #ff7b00; font-size: 12px; font-weight: bold;"
        )
        layout.addWidget(self.count_label)

    def _populate(self):
        """Populate UI from payload_set data."""
        # Wordlist files
        self.wordlist_list.clear()
        for fpath in self.payload_set.wordlist_files:
            self.wordlist_list.addItem(fpath)

        # Manual payloads
        self.manual_text.blockSignals(True)
        self.manual_text.setPlainText(self.payload_set.get_manual_payloads_text())
        self.manual_text.blockSignals(False)

        # Selected variables
        self.selected_vars_list.clear()
        for vname in self.payload_set.custom_variable_names:
            self.selected_vars_list.addItem(vname)

        self._refresh_variable_combo()
        self._update_stats()

    def _refresh_variable_combo(self):
        self.variable_combo.clear()
        for name in self.payload_manager.custom_variables.keys():
            if name not in self.payload_set.custom_variable_names:
                self.variable_combo.addItem(name)

    def _on_name_changed(self, text):
        self.payload_set.name = text
        self.setTitle(_("Payload Set: {name}").format(name=text))
        self.changed.emit()

    def _on_processor_changed(self):
        self.payload_set.processor = self.processor_widget.get_processor()
        self._update_stats()
        self.changed.emit()

    def _on_prefix_suffix_changed(self):
        self.payload_set.prefix = self.prefix_suffix.get_prefix()
        self.payload_set.suffix = self.prefix_suffix.get_suffix()
        self._update_stats()
        self.changed.emit()

    def _on_manual_changed(self):
        self.payload_set.set_manual_payloads_from_text(self.manual_text.toPlainText())
        self._update_stats()
        self.changed.emit()

    def _add_wordlist_file(self):
        path, _filter = QFileDialog.getOpenFileName(
            self,
            _("Select Wordlist File"),
            WORDLIST_DIR,
            _("Text Files (*.txt);;All Files (*)"),
        )
        if path:
            self.payload_set.add_wordlist(path)
            self.wordlist_list.addItem(path)
            self._update_stats()
            self.changed.emit()

    def _smart_selection(self):
        """Open smart wordlist selection dialog."""
        parent_tab = self._find_intruder_tab()
        request_text = ""
        if parent_tab and hasattr(parent_tab, "req_text"):
            request_text = parent_tab.req_text.toPlainText()

        dialog = SmartWordlistDialog(self.payload_manager, request_text, parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            files = dialog.get_selected_files()
            for f in files:
                self.payload_set.add_wordlist(f)
                self.wordlist_list.addItem(f)
            self._update_stats()
            self.changed.emit()

    def _find_intruder_tab(self):
        """Walk up the widget hierarchy to find the IntruderTab."""
        p = self.parent()
        while p:
            from ui.intruder_tab import IntruderTab

            if isinstance(p, IntruderTab):
                return p
            p = p.parent()
        return None

    def _remove_wordlist_file(self):
        item = self.wordlist_list.currentItem()
        if item:
            fpath = item.text()
            self.payload_set.remove_wordlist(fpath)
            self.wordlist_list.takeItem(self.wordlist_list.row(item))
            self._update_stats()
            self.changed.emit()

    def _on_variable_selected(self, name):
        pass  # Handled by add button

    def _add_variable_ref(self):
        name = self.variable_combo.currentText()
        if name and name not in self.payload_set.custom_variable_names:
            self.payload_set.custom_variable_names.append(name)
            self.selected_vars_list.addItem(name)
            self._refresh_variable_combo()
            self._update_stats()
            self.changed.emit()

    def _remove_variable_ref(self):
        item = self.selected_vars_list.currentItem()
        if item:
            name = item.text()
            if name in self.payload_set.custom_variable_names:
                self.payload_set.custom_variable_names.remove(name)
            self.selected_vars_list.takeItem(self.selected_vars_list.row(item))
            self._refresh_variable_combo()
            self._update_stats()
            self.changed.emit()

    def _update_stats(self):
        """Update wordlist stats label and payload count."""
        line_count = 0
        for fpath in self.payload_set.wordlist_files:
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    line_count += sum(
                        1 for line in f if line.strip() and not line.startswith("#")
                    )
            except OSError as exc:
                logger.warning("Unable to read wordlist %s: %s", fpath, exc)
        manual_count = len(self.payload_set.manual_payloads)
        var_count = sum(
            len(self.payload_manager.get_variable(n).get_values())
            for n in self.payload_set.custom_variable_names
            if self.payload_manager.get_variable(n)
        )
        total = line_count + manual_count + var_count
        self.wordlist_stats.setText(
            _(
                "{files} files, {manual} manual, {vars} variables = ~{total} payloads"
            ).format(
                files=len(self.payload_set.wordlist_files),
                manual=manual_count,
                vars=len(self.payload_set.custom_variable_names),
                total=total,
            )
        )
        self.count_label.setText(
            _("Total: {total} payloads (before processing)").format(total=total)
        )
