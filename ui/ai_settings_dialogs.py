"""AI settings dialogs for CloudixsAI Proxy."""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QBrush, QColor
from PyQt6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.ai_env import (
    apply_ai_env_to_os,
    format_ai_provider_error,
    get_model_provider_overrides,
    normalize_model_id,
)
from core.i18n import _


class AIKeyDialog(QDialog):
    def __init__(self, db, parent=None, key_data=None):
        super().__init__(parent)
        self.db = db
        self.key_data = key_data
        self.setWindowTitle(_("API Key Settings"))
        self.setMinimumWidth(400)
        self._init_ui()

    def _init_ui(self):
        self.setStyleSheet("""
            QDialog { background-color: #0d1117; color: #e6edf3; }
            QLabel { color: #e6edf3; font-weight: bold; }
            QLineEdit {
                background-color: #161b22; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 6px; padding: 8px;
            }
            QLineEdit:focus { border-color: #58a6ff; }
            QPushButton {
                background-color: #21262d; color: #c9d1d9;
                border: 1px solid #30363d; border-radius: 6px; padding: 8px 16px; font-weight: bold;
            }
            QPushButton:hover { background-color: #30363d; border-color: #8b949e; }
        """)
        layout = QFormLayout(self)

        self.provider_lbl = QLabel(
            self.key_data["provider_name"] if self.key_data else ""
        )
        self.api_key_input = QLineEdit()
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_id_input = QLineEdit()
        self.base_url_input = QLineEdit()
        self.base_url_input.setPlaceholderText(_("Optional Custom Base URL"))

        if self.key_data:
            self.api_key_input.setText(self.key_data["api_key"])
            self.api_key_id_input.setText(self.key_data.get("api_key_id", ""))
            self.base_url_input.setText(self.key_data["base_url"])

        layout.addRow(_("Provider:"), self.provider_lbl)
        if self.key_data and self.key_data.get("api_key_id_env_name"):
            layout.addRow(_("API Key ID:"), self.api_key_id_input)
        if not self.key_data or self.key_data.get("api_key_env_name"):
            layout.addRow(_("API Key:"), self.api_key_input)
        if not self.key_data or self.key_data.get("base_url_env_name"):
            layout.addRow(_("Base URL:"), self.base_url_input)

        btn_layout = QHBoxLayout()
        save_btn = QPushButton(_("Save"))
        save_btn.setStyleSheet("background-color: #238636; color: white; border: none;")
        save_btn.clicked.connect(self.accept)
        cancel_btn = QPushButton(_("Cancel"))
        cancel_btn.clicked.connect(self.reject)

        btn_layout.addWidget(save_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addRow(btn_layout)

    def get_data(self):
        return {
            "api_key": self.api_key_input.text().strip(),
            "base_url": self.base_url_input.text().strip(),
            "api_key_id": self.api_key_id_input.text().strip(),
        }


class AIModelDialog(QDialog):
    def __init__(self, db, parent=None, model_data=None):
        super().__init__(parent)
        self.db = db
        self.model_data = model_data
        self.setWindowTitle(_("AI Model Settings"))
        self.setMinimumWidth(400)
        self._init_ui()

    def _init_ui(self):
        self.setStyleSheet("""
            QDialog { background-color: #0d1117; color: #e6edf3; }
            QLabel { color: #e6edf3; font-weight: bold; }
            QLineEdit {
                background-color: #161b22; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 6px; padding: 8px;
            }
            QLineEdit:focus { border-color: #58a6ff; }
            QPushButton {
                background-color: #21262d; color: #c9d1d9;
                border: 1px solid #30363d; border-radius: 6px; padding: 8px 16px; font-weight: bold;
            }
            QPushButton:hover { background-color: #30363d; border-color: #8b949e; }
        """)
        layout = QFormLayout(self)

        self.model_id_input = QLineEdit()
        self.model_id_input.setPlaceholderText(_("e.g. gpt-4o, gemini/gemini-1.5-pro"))

        self.display_name_input = QLineEdit()
        self.display_name_input.setPlaceholderText(_("e.g. GPT-4o"))

        if self.model_data:
            self.model_id_input.setText(self.model_data["model_id"])
            self.model_id_input.setEnabled(False)
            self.display_name_input.setText(self.model_data["display_name"])

        layout.addRow(_("Model ID (litellm format):"), self.model_id_input)
        layout.addRow(_("Display Name:"), self.display_name_input)

        btn_layout = QHBoxLayout()
        save_btn = QPushButton(_("Save"))
        save_btn.setStyleSheet("background-color: #238636; color: white; border: none;")
        save_btn.clicked.connect(self.accept)
        cancel_btn = QPushButton(_("Cancel"))
        cancel_btn.clicked.connect(self.reject)

        btn_layout.addWidget(save_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addRow(btn_layout)

    def get_data(self):
        return {
            "model_id": self.model_id_input.text().strip(),
            "display_name": self.display_name_input.text().strip(),
        }


class AISettingsDialog(QDialog):
    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        self.setWindowTitle(_("AI Settings"))
        self.resize(600, 500)
        self._init_ui()
        self.load_data()

    def _init_ui(self):
        self.setStyleSheet("""
            QDialog { background-color: #0d1117; color: #e6edf3; }
            QLabel { color: #e6edf3; font-weight: bold; }
            QLineEdit {
                background-color: #161b22; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 6px; padding: 8px;
            }
            QLineEdit:focus { border-color: #58a6ff; }
            QPushButton {
                background-color: #21262d; color: #c9d1d9;
                border: 1px solid #30363d; border-radius: 6px; padding: 8px 16px; font-weight: bold;
            }
            QPushButton:hover { background-color: #30363d; border-color: #8b949e; }
            QTabWidget::pane { border: 1px solid #30363d; border-radius: 6px; background: #0d1117; }
            QTabBar::tab {
                background: #161b22; color: #8b949e; padding: 8px 16px;
                border: 1px solid #30363d; border-bottom: none;
                border-top-left-radius: 6px; border-top-right-radius: 6px; margin-right: 2px;
            }
            QTabBar::tab:selected { background: #0d1117; color: #ff7b00; border-bottom: 2px solid #ff7b00; }
            QListWidget {
                background-color: #161b22; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 6px; padding: 5px;
            }
            QListWidget::item { padding: 10px; border-bottom: 1px solid #21262d; }
            QListWidget::item:selected { background-color: #1f3a5f; color: white; border-radius: 4px; }
            QTableWidget {
                background-color: #161b22; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 6px;
                gridline-color: #30363d;
            }
            QTableWidget::item:selected { background-color: #1f3a5f; color: white; }
            QHeaderView::section {
                background-color: #0d1117; color: #8b949e;
                border: none; border-right: 1px solid #30363d;
                border-bottom: 1px solid #30363d; padding: 6px; font-weight: bold;
            }
        """)
        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()

        keys_tab = QWidget()
        keys_layout = QVBoxLayout(keys_tab)
        self.keys_list = QListWidget()
        keys_layout.addWidget(self.keys_list)

        k_btn_layout = QHBoxLayout()
        k_edit_btn = QPushButton(_("Edit API Key"))
        k_edit_btn.clicked.connect(self._edit_key)
        k_btn_layout.addWidget(k_edit_btn)
        keys_layout.addLayout(k_btn_layout)
        self.tabs.addTab(keys_tab, _("API Keys"))

        models_tab = QWidget()
        models_layout = QVBoxLayout(models_tab)

        self.m_search_input = QLineEdit()
        self.m_search_input.setPlaceholderText(_("Search models by name or ID..."))
        self.m_search_input.textChanged.connect(self._filter_models)
        models_layout.addWidget(self.m_search_input)

        self.models_table = QTableWidget(0, 3)
        self.models_table.setHorizontalHeaderLabels(
            [_("Active"), _("Status"), _("Model")]
        )
        self.models_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.models_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.models_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch
        )
        self.models_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.models_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.models_table.verticalHeader().setVisible(False)
        self.models_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.models_table.setAlternatingRowColors(True)
        models_layout.addWidget(self.models_table)

        m_btn_layout = QHBoxLayout()
        m_discover_btn = QPushButton(_("Discover Models"))
        m_discover_btn.setStyleSheet("background-color: #2ea043; color: white;")
        m_discover_btn.clicked.connect(self._discover_models)
        m_add_btn = QPushButton(_("Add Model"))
        m_add_btn.clicked.connect(self._add_model)
        m_toggle_btn = QPushButton(_("Toggle Enable"))
        m_toggle_btn.clicked.connect(self._toggle_model)
        m_test_btn = QPushButton(_("Test Connection"))
        m_test_btn.clicked.connect(self._test_model)
        m_del_btn = QPushButton(_("Delete Model"))
        m_del_btn.clicked.connect(self._del_model)

        m_btn_layout.addWidget(m_discover_btn)
        m_btn_layout.addWidget(m_add_btn)
        m_btn_layout.addWidget(m_toggle_btn)
        m_btn_layout.addWidget(m_test_btn)
        m_btn_layout.addWidget(m_del_btn)
        models_layout.addLayout(m_btn_layout)
        self.tabs.addTab(models_tab, _("Models"))

        layout.addWidget(self.tabs)

    def load_data(self):
        self.keys = self.db.get_ai_keys()
        self.keys_list.clear()
        for k in self.keys:
            status = "🔑 Set" if k["api_key"] else "❌ Missing"
            if k["provider_name"] == "Ollama":
                status = "✅ Local"
            self.keys_list.addItem(f"{k['provider_name']} [{status}]")

        self.models = self.db.get_ai_models()
        self.models_table.setRowCount(0)

        for i, model in enumerate(self.models):
            self.models_table.insertRow(i)

            enabled_item = QTableWidgetItem("✅" if model["is_enabled"] else "❌")
            enabled_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            working_item = QTableWidgetItem("🟢" if model["is_working"] else "⚪")
            working_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            name_str = f"{model['display_name']} ({model['model_id']})"
            name_item = QTableWidgetItem(name_str)
            if not model["is_enabled"]:
                name_item.setForeground(QBrush(QColor(150, 150, 150)))

            enabled_item.setData(Qt.ItemDataRole.UserRole, model)
            self.models_table.setItem(i, 0, enabled_item)
            self.models_table.setItem(i, 1, working_item)
            self.models_table.setItem(i, 2, name_item)

        self._filter_models(self.m_search_input.text())

    def _filter_models(self, text):
        query = text.lower().strip()
        for i in range(self.models_table.rowCount()):
            item = self.models_table.item(i, 2)
            if not item:
                continue
            self.models_table.setRowHidden(i, query not in item.text().lower())

    def _edit_key(self):
        idx = self.keys_list.currentRow()
        if idx < 0:
            return
        key_data = self.keys[idx]
        dlg = AIKeyDialog(self.db, self, key_data)
        if dlg.exec():
            data = dlg.get_data()
            self.db.update_ai_key(
                key_data["id"],
                data["api_key"],
                data["base_url"],
                data.get("api_key_id", ""),
            )
            self.load_data()

    def _discover_models(self):
        try:
            import litellm

            QMessageBox.information(
                self,
                _("Discovering"),
                _("Fetching models from litellm... This might take a second."),
            )
            discovered = set(litellm.model_list)
            existing = {m["model_id"] for m in self.db.get_ai_models()}
            to_add = []

            bad_prefixes = (
                "oci/",
                "bedrock/",
                "sagemaker/",
                "vertex_ai/",
                "azure/",
                "watsonx/",
                "cloudflare/",
                "hosted_vllm/",
                "anyscale/",
                "databricks/",
                "huggingface/",
                "voyage/",
                "nlp_cloud/",
                "replicate/",
                "together_ai/",
                "baseten/",
                "deepinfra/",
                "ai21/",
            )

            for model_id in discovered:
                model_id = normalize_model_id(model_id)
                if model_id.startswith(bad_prefixes):
                    continue
                if model_id not in existing:
                    to_add.append((model_id, model_id))

            if to_add:
                self.db.add_ai_models_bulk(to_add)
                QMessageBox.information(
                    self,
                    _("Success"),
                    _(
                        f"Discovered and added {len(to_add)} new models!\nThey are disabled by default."
                    ),
                )
                self.load_data()
            else:
                QMessageBox.information(
                    self,
                    _("Success"),
                    _(
                        "No new models found. You already have all supported litellm models in your database!"
                    ),
                )
        except Exception as exc:
            QMessageBox.critical(self, _("Error"), f"Failed to discover models: {exc}")

    def _add_model(self):
        dlg = AIModelDialog(self.db, self)
        if dlg.exec():
            data = dlg.get_data()
            if not data["model_id"] or not data["display_name"]:
                return
            self.db.add_ai_model(
                normalize_model_id(data["model_id"]), data["display_name"]
            )
            self.load_data()

    def _toggle_model(self):
        row = self.models_table.currentRow()
        if row < 0:
            return
        model = self.models_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        self.db.update_ai_model_status(model["id"], is_enabled=not model["is_enabled"])
        self.load_data()

    def _del_model(self):
        row = self.models_table.currentRow()
        if row < 0:
            return
        model = self.models_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        self.db.delete_ai_model(model["id"])
        self.load_data()

    def _test_model(self):
        row = self.models_table.currentRow()
        if row < 0:
            return
        model = self.models_table.item(row, 0).data(Qt.ItemDataRole.UserRole)

        QMessageBox.information(
            self,
            _("Testing"),
            _(
                f"Testing connection to {model['display_name']}...\nPlease check the console for logs or wait for completion."
            ),
        )

        from litellm import completion

        keys = self.db.get_ai_keys()
        apply_ai_env_to_os(keys)

        try:
            kwargs = {
                "model": model["model_id"],
                "messages": [{"role": "user", "content": "Say 'OK'"}],
                "max_tokens": 10,
            }
            kwargs.update(get_model_provider_overrides(model["model_id"], keys))

            completion(**kwargs)
            self.db.update_ai_model_status(model["id"], is_working=True)
            QMessageBox.information(self, _("Success"), _("Connection successful!"))
        except Exception as exc:
            self.db.update_ai_model_status(model["id"], is_working=False)
            QMessageBox.critical(
                self,
                _("Error"),
                f"Connection failed:\n{format_ai_provider_error(exc, model['model_id'], keys)}",
            )

        self.load_data()
