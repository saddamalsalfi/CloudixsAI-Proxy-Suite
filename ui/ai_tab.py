"""
CloudixsAI Proxy - AI Assistant Tab
Provides a chat interface and provider management.
"""

from PyQt6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QSplitter,
    QListWidget,
    QTextBrowser,
    QTextEdit,
    QPushButton,
    QLabel,
    QComboBox,
    QTabWidget,
    QListWidgetItem,
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QTextCursor
from core.ai_engine import AIEngine
from core.i18n import _
from ui.ai_settings_dialogs import AISettingsDialog
from ui.ai_tool_executor import AIToolExecutor
import markdown


class AITab(QWidget):
    """Main AI Assistant Tab."""

    def __init__(self, db_manager, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.ai_engine = AIEngine(db_manager)
        self.tool_executor = AIToolExecutor(self.db, self._append_message, self.window)
        self.current_session_id = None
        self.prompt_presets = []
        self._init_ui()
        self.load_sessions()
        self._load_prompt_presets()

    def _module_display_map(self):
        return {
            "general": _("General"),
            "proxy": _("Proxy"),
            "browser": _("Browser"),
            "target": _("Target"),
            "repeater": _("Repeater"),
            "intruder": _("Intruder"),
            "scanner": _("Scanner"),
            "decoder": _("Decoder"),
            "sessions": _("Sessions"),
            "ai_assistant": _("AI Assistant"),
        }

    def _refresh_session_list(self, select_session_id=None):
        if select_session_id is None:
            select_session_id = self.current_session_id

        self.session_list.blockSignals(True)
        self.session_list.clear()
        self.sessions = self.db.get_ai_sessions()

        target_row = -1
        for idx, session in enumerate(self.sessions):
            self.session_list.addItem(session["title"])
            if session["id"] == select_session_id:
                target_row = idx

        if target_row == -1 and self.sessions:
            target_row = 0

        if target_row >= 0:
            self.session_list.setCurrentRow(target_row)

        self.session_list.blockSignals(False)

    def _init_ui(self):
        layout = QHBoxLayout(self)
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # --- Left Panel (History) ---
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)

        self.left_tabs = QTabWidget()
        self.left_tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #30363d;
                background: #0d1117;
                border-radius: 6px;
            }
            QTabBar::tab {
                background: #161b22;
                color: #8b949e;
                padding: 8px 16px;
                border: 1px solid #30363d;
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 2px;
                font-weight: bold;
            }
            QTabBar::tab:selected {
                background: #0d1117;
                color: #ff7b00;
                border-bottom: 2px solid #ff7b00;
            }
            QTabBar::tab:hover:!selected {
                background: #1c2333;
            }
        """)

        chats_tab = QWidget()
        chats_layout = QVBoxLayout(chats_tab)
        chats_layout.setSpacing(10)
        chats_layout.setContentsMargins(10, 15, 10, 10)

        new_chat_btn = QPushButton(_("➕ New Chat"))
        new_chat_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #238636, stop:1 #2ea043);
                color: white;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 10px;
                font-size: 13px;
            }
            QPushButton:hover { background: #2ea043; }
            QPushButton:pressed { background: #238636; }
        """)
        new_chat_btn.clicked.connect(self._new_chat)
        chats_layout.addWidget(new_chat_btn)

        self.session_list = QListWidget()
        self.session_list.setStyleSheet("""
            QListWidget {
                background-color: #161b22;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 5px;
                outline: none;
            }
            QListWidget::item {
                padding: 12px 10px;
                border-bottom: 1px solid #21262d;
                border-radius: 4px;
                margin-bottom: 2px;
            }
            QListWidget::item:selected {
                background-color: #1f3a5f;
                color: white;
                border: 1px solid #1f6feb;
            }
            QListWidget::item:hover:!selected {
                background-color: #1c2333;
            }
        """)
        self.session_list.currentRowChanged.connect(self._load_selected_session)
        chats_layout.addWidget(self.session_list)

        secondary_btn_style = """
            QPushButton {
                background-color: #21262d;
                color: #c9d1d9;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 8px;
                font-size: 13px;
            }
            QPushButton:hover { background-color: #30363d; border-color: #8b949e; }
            QPushButton:pressed { background-color: #0d1117; }
        """

        del_chat_btn = QPushButton(_("🗑️ Delete Chat"))
        del_chat_btn.setStyleSheet(secondary_btn_style)
        del_chat_btn.clicked.connect(self._delete_chat)
        chats_layout.addWidget(del_chat_btn)

        settings_btn = QPushButton(_("⚙️ AI Providers Settings"))
        settings_btn.setStyleSheet(secondary_btn_style)
        settings_btn.clicked.connect(self._open_settings)
        chats_layout.addWidget(settings_btn)

        self.left_tabs.addTab(chats_tab, _("Chats"))

        presets_tab = QWidget()
        presets_layout = QVBoxLayout(presets_tab)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel(_("Module:")))
        self.preset_module_filter = QComboBox()
        self.preset_module_filter.addItem(_("All Modules"), "")
        for module_key, label in self._module_display_map().items():
            self.preset_module_filter.addItem(label, module_key)
        self.preset_module_filter.currentIndexChanged.connect(self._load_prompt_presets)
        filter_row.addWidget(self.preset_module_filter)

        filter_row.addWidget(QLabel(_("Type:")))
        self.preset_kind_filter = QComboBox()
        self.preset_kind_filter.addItem(_("All Types"), "")
        self.preset_kind_filter.addItem(_("Command"), "command")
        self.preset_kind_filter.addItem(_("Prompt"), "prompt")
        self.preset_kind_filter.currentIndexChanged.connect(self._load_prompt_presets)
        filter_row.addWidget(self.preset_kind_filter)
        presets_layout.addLayout(filter_row)

        self.preset_list = QListWidget()
        self.preset_list.setStyleSheet("""
            QListWidget {
                background-color: #161b22;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 5px;
                outline: none;
            }
            QListWidget::item {
                padding: 10px;
                border-bottom: 1px solid #21262d;
                border-radius: 4px;
            }
            QListWidget::item:selected {
                background-color: #3b2313;
                color: #ff7b00;
                font-weight: bold;
                border: 1px solid #ff7b00;
            }
            QListWidget::item:hover:!selected {
                background-color: #1c2333;
            }
        """)
        self.preset_list.currentItemChanged.connect(self._on_prompt_preset_selected)
        self.preset_list.itemDoubleClicked.connect(
            lambda _item: self._insert_selected_preset()
        )
        presets_layout.addWidget(self.preset_list)

        preview_label = QLabel(_("Preset Preview"))
        preview_label.setStyleSheet(
            "font-weight: bold; color: #8b949e; margin-top: 10px;"
        )
        presets_layout.addWidget(preview_label)

        self.preset_preview = QTextBrowser()
        self.preset_preview.setStyleSheet("""
            QTextBrowser {
                background-color: #161b22;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 10px;
            }
        """)
        self.preset_preview.setOpenExternalLinks(True)
        self.preset_preview.setMinimumHeight(180)
        presets_layout.addWidget(self.preset_preview)

        preset_btns = QHBoxLayout()
        self.insert_preset_btn = QPushButton(_("Insert Preset"))
        self.insert_preset_btn.setStyleSheet(secondary_btn_style)
        self.insert_preset_btn.clicked.connect(self._insert_selected_preset)
        preset_btns.addWidget(self.insert_preset_btn)

        self.run_preset_btn = QPushButton(_("Run Preset"))
        self.run_preset_btn.setStyleSheet("""
            QPushButton {
                background-color: #ff7b00;
                color: #0d1117;
                font-weight: bold;
                border: none;
                border-radius: 6px;
                padding: 8px;
                font-size: 13px;
            }
            QPushButton:hover { background-color: #ff9500; }
        """)
        self.run_preset_btn.clicked.connect(self._run_selected_preset)
        preset_btns.addWidget(self.run_preset_btn)
        presets_layout.addLayout(preset_btns)

        self.left_tabs.addTab(presets_tab, _("Prompt Library"))
        left_layout.addWidget(self.left_tabs)

        splitter.addWidget(left_widget)

        # --- Right Panel (Chat) ---
        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)

        self.chat_display = QTextBrowser()
        self.chat_display.setOpenExternalLinks(True)
        self.chat_display.setStyleSheet("""
            QTextBrowser {
                background-color: #0d1117;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 8px;
                padding: 15px;
                font-size: 14px;
            }
        """)
        right_layout.addWidget(self.chat_display)

        input_container = QVBoxLayout()

        # Model Selection
        model_layout = QHBoxLayout()
        lbl_model = QLabel(_("Active Model:"))
        lbl_model.setStyleSheet("color: #8b949e; font-weight: bold;")
        model_layout.addWidget(lbl_model)

        self.cmb_model = QComboBox()
        self.cmb_model.setStyleSheet("""
            QComboBox {
                background-color: #161b22;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 6px 12px;
                min-width: 200px;
                font-size: 13px;
            }
            QComboBox:hover { border-color: #8b949e; }
            QComboBox::drop-down { border: none; }
            QComboBox QAbstractItemView {
                background-color: #161b22;
                color: #e6edf3;
                selection-background-color: #1f6feb;
                selection-color: white;
                border: 1px solid #30363d;
                border-radius: 4px;
            }
        """)
        self.cmb_model.currentIndexChanged.connect(self._on_model_changed)
        model_layout.addWidget(self.cmb_model)
        model_layout.addStretch()
        input_container.addLayout(model_layout)

        input_layout = QHBoxLayout()
        self.chat_input = QTextEdit()
        self.chat_input.setFixedHeight(80)
        self.chat_input.setPlaceholderText(
            _(
                "Ask CloudixsAI Assistant... (Press Enter to send, Shift+Enter for new line)"
            )
        )
        self.chat_input.setStyleSheet("""
            QTextEdit {
                background-color: #161b22;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 8px;
                padding: 10px;
                font-size: 14px;
            }
            QTextEdit:focus {
                border: 1px solid #58a6ff;
                background-color: #0d1117;
            }
        """)
        self.chat_input.installEventFilter(self)

        self.send_btn = QPushButton(_("Send"))
        self.send_btn.setFixedHeight(80)
        self.send_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #1f6feb, stop:1 #388bfd);
                color: white;
                font-weight: bold;
                border: none;
                border-radius: 8px;
                padding: 0 25px;
                font-size: 15px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #388bfd, stop:1 #58a6ff);
            }
            QPushButton:pressed { background: #1f6feb; }
            QPushButton:disabled {
                background: #21262d;
                color: #8b949e;
            }
        """)
        self.send_btn.clicked.connect(self._send_message)

        input_layout.addWidget(self.chat_input)
        input_layout.addWidget(self.send_btn)

        input_container.addLayout(input_layout)
        right_layout.addLayout(input_container)

        splitter.addWidget(right_widget)
        splitter.setSizes([340, 900])
        layout.addWidget(splitter)

    def _get_selected_prompt_preset(self):
        item = self.preset_list.currentItem()
        if not item:
            return None
        return item.data(Qt.ItemDataRole.UserRole)

    def _load_prompt_presets(self):
        language_code = self.db.get_setting("language", "en")
        module_name = (
            self.preset_module_filter.currentData()
            if hasattr(self, "preset_module_filter")
            else ""
        )
        preset_kind = (
            self.preset_kind_filter.currentData()
            if hasattr(self, "preset_kind_filter")
            else ""
        )
        selected_key = None
        selected_item = (
            self.preset_list.currentItem() if hasattr(self, "preset_list") else None
        )
        if selected_item:
            preset = selected_item.data(Qt.ItemDataRole.UserRole)
            if preset:
                selected_key = preset["preset_key"]

        self.prompt_presets = self.db.get_prompt_presets(
            module_name=module_name or None,
            preset_kind=preset_kind or None,
            language_code=language_code,
            enabled_only=True,
        )

        self.preset_list.blockSignals(True)
        self.preset_list.clear()
        selected_row = -1

        for idx, preset in enumerate(self.prompt_presets):
            icon = "⚡" if preset["preset_kind"] == "command" else "📝"
            item = QListWidgetItem(f"{icon} {preset['display_title']}")
            item.setData(Qt.ItemDataRole.UserRole, preset)
            item.setToolTip(
                ", ".join(preset["tags"]) if preset["tags"] else preset["display_title"]
            )
            self.preset_list.addItem(item)
            if preset["preset_key"] == selected_key:
                selected_row = idx

        self.preset_list.blockSignals(False)

        if selected_row >= 0:
            self.preset_list.setCurrentRow(selected_row)
        elif self.prompt_presets:
            self.preset_list.setCurrentRow(0)
        else:
            self.preset_preview.setHtml(
                f"<div style='color:#8b949e'>{_('No presets found for the selected filters.')}</div>"
            )

    def _on_prompt_preset_selected(self, current, previous):
        _previous_item = previous
        if not current:
            self.preset_preview.setHtml(
                f"<div style='color:#8b949e'>{_('No preset selected.')}</div>"
            )
            return

        preset = current.data(Qt.ItemDataRole.UserRole)
        if not preset:
            self.preset_preview.setHtml(
                f"<div style='color:#8b949e'>{_('No preset selected.')}</div>"
            )
            return

        module_label = self._module_display_map().get(
            preset["module_name"], preset["module_name"]
        )
        kind_label = _("Command") if preset["preset_kind"] == "command" else _("Prompt")
        tags_text = ", ".join(preset["tags"]) if preset["tags"] else "—"

        try:
            content_html = markdown.markdown(
                preset["display_content"], extensions=["fenced_code", "tables"]
            )
        except Exception:
            content_html = preset["display_content"].replace("\n", "<br>")

        html = f"""
        <div style='color:#e6edf3;'>
            <h3 style='margin-bottom:6px; color:#ff7b00;'>{preset["display_title"]}</h3>
            <div style='margin-bottom:8px; color:#8b949e;'>
                <b>{_("Module:")}</b> {module_label} &nbsp;|&nbsp;
                <b>{_("Type:")}</b> {kind_label}
            </div>
            <div style='margin-bottom:10px; color:#58a6ff;'><b>{_("Tags:")}</b> {tags_text}</div>
            <div>{content_html}</div>
        </div>
        """
        self.preset_preview.setHtml(html)

    def _insert_selected_preset(self):
        preset = self._get_selected_prompt_preset()
        if not preset:
            return

        content = preset["display_content"].strip()
        existing = self.chat_input.toPlainText().strip()
        if existing:
            self.chat_input.setPlainText(f"{existing}\n\n{content}")
        else:
            self.chat_input.setPlainText(content)
        self.chat_input.setFocus()

    def _run_selected_preset(self):
        preset = self._get_selected_prompt_preset()
        if not preset:
            return
        if not self.current_session_id:
            self._new_chat()
        self.chat_input.setPlainText(preset["display_content"].strip())
        self._send_message()

    def eventFilter(self, obj, event):
        from PyQt6.QtCore import QEvent, Qt

        if obj is self.chat_input and event.type() == QEvent.Type.KeyPress:
            if event.key() == Qt.Key.Key_Return or event.key() == Qt.Key.Key_Enter:
                if event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
                    # Allow new line on Shift+Enter
                    return super().eventFilter(obj, event)
                else:
                    # Send message on Enter
                    self._send_message()
                    return True  # Event handled, prevent default newline insertion
        return super().eventFilter(obj, event)

    def load_sessions(self):
        self._refresh_session_list()

        if not self.sessions:
            self._new_chat()
        else:
            current_row = self.session_list.currentRow()
            if current_row < 0:
                self.session_list.setCurrentRow(0)
                current_row = 0
            self._load_selected_session(current_row)

        self._load_model_combobox()
        self._load_prompt_presets()

    def _load_model_combobox(self):
        self.cmb_model.blockSignals(True)
        self.cmb_model.clear()
        models = self.db.get_ai_models()
        saved_model = self.db.get_setting("active_ai_model", "")

        target_idx = -1
        for idx, m in enumerate(models):
            if m["is_enabled"]:
                status = "🟢" if m["is_working"] else "⚪"
                self.cmb_model.addItem(f"{status} {m['display_name']}", m["model_id"])
                if m["model_id"] == saved_model:
                    target_idx = self.cmb_model.count() - 1

        if target_idx >= 0:
            self.cmb_model.setCurrentIndex(target_idx)
        self.cmb_model.blockSignals(False)

    def _on_model_changed(self, idx):
        if idx >= 0:
            model_id = self.cmb_model.itemData(idx)
            if model_id:
                self.db.set_setting("active_ai_model", model_id)

    def _new_chat(self):
        self.current_session_id = self.db.create_ai_session(_("New Chat"))
        self.load_sessions()
        self.chat_display.clear()
        self._append_message(
            "system",
            "Hello! I am CloudixsAI Assistant. How can I help you secure your target today?",
        )

    def _delete_chat(self):
        idx = self.session_list.currentRow()
        if idx < 0:
            return
        session_id = self.sessions[idx]["id"]
        self.db.delete_ai_session(session_id)
        self.load_sessions()

    def _load_selected_session(self, idx):
        if idx < 0:
            return
        self.current_session_id = self.sessions[idx]["id"]
        self.chat_display.clear()
        messages = self.db.get_ai_messages(self.current_session_id)
        if not messages:
            self._append_message(
                "system",
                "Hello! I am CloudixsAI Assistant. How can I help you secure your target today?",
            )
        for msg in messages:
            self._append_message(msg["role"], msg["content"])

    def _open_settings(self):
        dlg = AISettingsDialog(self.db, self)
        dlg.exec()
        self._load_model_combobox()

    def _append_message(self, role, content):
        import json

        if role == "system":
            color = "#8b949e"
            name = "System"
        elif role == "user":
            color = "#58a6ff"
            name = "You"
        elif role == "assistant":
            color = "#3fb950"
            name = "CloudixsAI Assistant"
        elif role == "assistant_tool_call":
            color = "#d29922"
            name = "🛠️ Agent Action"
            try:
                data = json.loads(content)
                if isinstance(data, dict) and "tool_calls" in data:
                    calls = []
                    for tc in data["tool_calls"]:
                        fn_name = tc.get("function", {}).get("name", "unknown")
                        calls.append(f"`{fn_name}()`")
                    content = "Requested tool execution: " + ", ".join(calls)
            except Exception:
                content = "Executing tool..."
        elif role == "tool":
            color = "#8b949e"
            name = "🔧 Tool Result"
            try:
                data = json.loads(content)
                res_content = data.get("content", "")
                if len(res_content) > 1000:
                    res_content = res_content[:1000] + "\n\n... [Output Truncated]"
                content = f"```text\n{res_content}\n```"
            except Exception:
                if len(content) > 1000:
                    content = content[:1000] + "\n\n... [Output Truncated]"
                content = f"```text\n{content}\n```"
        else:
            color = "#8b949e"
            name = role

        # Prevent catastrophic backtracking in markdown
        if len(content) > 50000:
            content = content[:50000] + "\n\n... [Content Truncated due to length]"

        # Convert Markdown to HTML
        try:
            html_content = markdown.markdown(
                content, extensions=["fenced_code", "tables"]
            )
        except Exception:
            html_content = content.replace("\n", "<br>")

        html = f"""
        <div style="margin-bottom: 15px;">
            <b style="color: {color};">{name}:</b><br>
            <div style="margin-top: 5px; color: #e6edf3;">{html_content}</div>
        </div>
        <hr style="border: 0; border-top: 1px solid #30363d; margin: 10px 0;">
        """
        cursor = self.chat_display.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertHtml(html)
        cursor.insertBlock()
        self.chat_display.setTextCursor(cursor)

        # Scroll to bottom because newest messages are shown last
        scrollbar = self.chat_display.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def _send_message(self):
        text = self.chat_input.toPlainText().strip()
        if not text or not self.current_session_id:
            return

        self.chat_input.clear()
        self._append_message("user", text)
        self.db.add_ai_message(self.current_session_id, "user", text)
        self._refresh_session_list(self.current_session_id)

        # Disable input while waiting
        self.chat_input.setEnabled(False)
        self.send_btn.setEnabled(False)
        self.send_btn.setText(_("Thinking..."))

        # Auto-update title if it's the first message
        messages = self.db.get_ai_messages(self.current_session_id)
        if len(messages) == 1:
            title = text[:30] + "..." if len(text) > 30 else text
            cursor = self.db.conn.cursor()
            cursor.execute(
                "UPDATE ai_sessions SET title=? WHERE id=?",
                (title, self.current_session_id),
            )
            self.db.conn.commit()
            self._refresh_session_list(self.current_session_id)

        model_id = self.cmb_model.currentData()

        self.ai_engine.generate_response(
            self.current_session_id,
            model_id,
            self._on_ai_response,
            self._on_ai_error,
            tool_callback=self._on_ai_tool_call,
        )

    def _on_ai_tool_call(self, message):
        import json

        # Save the assistant's tool call request
        self.db.add_ai_message(
            self.current_session_id, "assistant_tool_call", json.dumps(message)
        )
        self._refresh_session_list(self.current_session_id)
        self.tool_executor.execute_tool_calls(
            self.current_session_id, message.get("tool_calls", [])
        )

        model_id = self.cmb_model.currentData()

        # Re-trigger the AI to process the tool results
        self.ai_engine.generate_response(
            self.current_session_id,
            model_id,
            self._on_ai_response,
            self._on_ai_error,
            tool_callback=self._on_ai_tool_call,
        )

    def _on_ai_response(self, content):
        self.db.add_ai_message(self.current_session_id, "assistant", content)
        self._refresh_session_list(self.current_session_id)
        self._append_message("assistant", content)
        self._restore_input()

    def _on_ai_error(self, err_msg):
        self._append_message("system", f"**Error:** {err_msg}")
        self._restore_input()

    def _restore_input(self):
        self.chat_input.setEnabled(True)
        self.send_btn.setEnabled(True)
        self.send_btn.setText(_("Send"))
        self.chat_input.setFocus()
