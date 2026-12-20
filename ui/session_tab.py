"""
CloudixsAI Proxy - Session & Correlation Tab UI
Allows configuring rules to auto-extract and inject dynamic tokens.
"""

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import _
from core.session_engine import SessionEngine


class SessionTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.engine = SessionEngine.get_instance()
        self.current_rule_id = None
        self._init_ui()
        self._refresh_table()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        title = QLabel(_("Correlation Engine & Session Rules"))
        title.setObjectName("sectionTitle")
        layout.addWidget(title)

        desc = QLabel(
            _(
                "Automatically extract dynamic variables (like CSRF tokens) from responses and inject them into subsequent requests."
            )
        )
        desc.setStyleSheet("color: #8b949e; margin-bottom: 8px;")
        layout.addWidget(desc)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # ── Left: Rules Table ──
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(0, 0, 0, 0)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            [
                _("Enabled"),
                _("Name"),
                _("Target Name"),
                _("Location"),
                _("Current Value"),
            ]
        )
        self.table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_rule_selected)
        left_layout.addWidget(self.table)

        btn_layout = QHBoxLayout()
        self.btn_new = QPushButton(_("New Rule"))
        self.btn_new.clicked.connect(self._clear_form)
        self.btn_delete = QPushButton(_("Delete Rule"))
        self.btn_delete.setObjectName("dangerBtn")
        self.btn_delete.setEnabled(False)
        self.btn_delete.clicked.connect(self._delete_rule)
        btn_layout.addWidget(self.btn_new)
        btn_layout.addWidget(self.btn_delete)
        btn_layout.addStretch()
        left_layout.addLayout(btn_layout)

        splitter.addWidget(left_widget)

        # ── Right: Rule Editor ──
        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(0, 0, 0, 0)

        editor_group = QGroupBox(_("Rule Editor"))
        editor_layout = QVBoxLayout(editor_group)

        grid = QGridLayout()
        grid.setSpacing(10)

        grid.addWidget(QLabel(_("Rule Name:")), 0, 0)
        self.txt_name = QLineEdit()
        grid.addWidget(self.txt_name, 0, 1)

        grid.addWidget(QLabel(_("Enabled:")), 1, 0)
        self.chk_enabled = QCheckBox()
        self.chk_enabled.setChecked(True)
        grid.addWidget(self.chk_enabled, 1, 1)

        line1 = QFrame()
        line1.setFrameShape(QFrame.Shape.HLine)
        line1.setStyleSheet("color: #30363d;")
        grid.addWidget(line1, 2, 0, 1, 2)

        lbl_ext = QLabel(_("Extraction (From Response)"))
        lbl_ext.setStyleSheet("color: #58a6ff; font-weight: bold;")
        grid.addWidget(lbl_ext, 3, 0, 1, 2)

        grid.addWidget(QLabel(_("Regex Pattern:")), 4, 0)
        self.txt_regex = QLineEdit()
        self.txt_regex.setPlaceholderText('e.g. name="csrf_token" value="(.*?)"')
        grid.addWidget(self.txt_regex, 4, 1)

        lbl_ext_tip = QLabel(_("Must contain exactly one capture group (.*?)"))
        lbl_ext_tip.setStyleSheet("color: #8b949e; font-size: 11px;")
        grid.addWidget(lbl_ext_tip, 5, 1)

        line2 = QFrame()
        line2.setFrameShape(QFrame.Shape.HLine)
        line2.setStyleSheet("color: #30363d;")
        grid.addWidget(line2, 6, 0, 1, 2)

        lbl_inj = QLabel(_("Injection (Into Request)"))
        lbl_inj.setStyleSheet("color: #ff7b00; font-weight: bold;")
        grid.addWidget(lbl_inj, 7, 0, 1, 2)

        grid.addWidget(QLabel(_("Target Location:")), 8, 0)
        self.cmb_target = QComboBox()
        self.cmb_target.addItems(["Header", "Body", "Query"])
        grid.addWidget(self.cmb_target, 8, 1)

        grid.addWidget(QLabel(_("Parameter/Header Name:")), 9, 0)
        self.txt_target_name = QLineEdit()
        self.txt_target_name.setPlaceholderText("e.g. csrf_token or Authorization")
        grid.addWidget(self.txt_target_name, 9, 1)

        editor_layout.addLayout(grid)
        editor_layout.addSpacing(15)

        self.btn_save = QPushButton(_("Save Rule"))
        self.btn_save.setObjectName("successBtn")
        self.btn_save.clicked.connect(self._save_rule)
        editor_layout.addWidget(self.btn_save)
        editor_layout.addStretch()

        right_layout.addWidget(editor_group)
        splitter.addWidget(right_widget)

        splitter.setSizes([450, 400])
        layout.addWidget(splitter)

    def _refresh_table(self):
        self.table.setRowCount(0)
        for r in self.engine.get_rules():
            row = self.table.rowCount()
            self.table.insertRow(row)

            chk = QTableWidgetItem("✓" if r.enabled else "✗")
            chk.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            chk.setData(Qt.ItemDataRole.UserRole, r.id)
            self.table.setItem(row, 0, chk)

            self.table.setItem(row, 1, QTableWidgetItem(r.name))
            self.table.setItem(row, 2, QTableWidgetItem(r.target_name))
            self.table.setItem(row, 3, QTableWidgetItem(r.inject_target))

            val = r.current_value if r.current_value else "<None>"
            val_item = QTableWidgetItem(val)
            val_item.setStyleSheet(
                "color: #3fb950;" if r.current_value else "color: #8b949e;"
            )
            self.table.setItem(row, 4, val_item)

    def _clear_form(self):
        self.current_rule_id = None
        self.table.clearSelection()
        self.txt_name.clear()
        self.chk_enabled.setChecked(True)
        self.txt_regex.clear()
        self.cmb_target.setCurrentIndex(0)
        self.txt_target_name.clear()
        self.btn_save.setText(_("Add Rule"))

    def _on_rule_selected(self):
        selected = self.table.selectedItems()
        if not selected:
            self.btn_delete.setEnabled(False)
            return

        self.btn_delete.setEnabled(True)
        row = selected[0].row()
        rule_id = self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)

        for r in self.engine.get_rules():
            if r.id == rule_id:
                self.current_rule_id = r.id
                self.txt_name.setText(r.name)
                self.chk_enabled.setChecked(r.enabled)
                self.txt_regex.setText(r.extract_regex)
                self.cmb_target.setCurrentText(r.inject_target)
                self.txt_target_name.setText(r.target_name)
                self.btn_save.setText(_("Update Rule"))
                break

    def _save_rule(self):
        name = self.txt_name.text().strip()
        regex = self.txt_regex.text().strip()
        target_name = self.txt_target_name.text().strip()

        if not name or not regex or not target_name:
            QMessageBox.warning(
                self, _("Error"), _("Please fill in all required fields.")
            )
            return

        if self.current_rule_id is None:
            self.engine.add_rule(
                name=name,
                enabled=self.chk_enabled.isChecked(),
                extract_regex=regex,
                inject_target=self.cmb_target.currentText(),
                target_name=target_name,
            )
        else:
            self.engine.update_rule(
                rule_id=self.current_rule_id,
                name=name,
                enabled=self.chk_enabled.isChecked(),
                extract_regex=regex,
                inject_target=self.cmb_target.currentText(),
                target_name=target_name,
            )

        self._refresh_table()
        self._clear_form()

    def _delete_rule(self):
        if self.current_rule_id is not None:
            self.engine.remove_rule(self.current_rule_id)
            self._refresh_table()
            self._clear_form()
