"""
CloudixsAI Proxy - Proxy Tab UI
Displays intercepted HTTP traffic and allows modifying paused requests.
"""

from PyQt6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QLabel,
    QPushButton,
    QHeaderView,
    QMenu,
    QLineEdit,
    QTabWidget,
    QListWidget,
    QComboBox,
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QAction
from core.i18n import _
from core.logging_utils import get_logger
from ui.proxy_utils import (
    build_absolute_url,
    build_curl_command,
    build_intercept_request,
    build_intercept_response,
    build_raw_request,
    build_response_text,
)
from ui.proxy_widgets import SmartTextEdit


logger = get_logger("proxy_tab")


class ProxyTab(QWidget):
    """Proxy tab containing Intercept and HTTP History sub-tabs."""

    send_to_repeater = pyqtSignal(str)
    send_to_intruder = pyqtSignal(str)
    send_to_decoder = pyqtSignal(str)
    send_to_scanner = pyqtSignal(dict)
    send_to_active_scanner = pyqtSignal(str)
    entry_count_changed = pyqtSignal(int)

    def __init__(self, db_manager, proxy_engine=None):
        super().__init__()
        self.db = db_manager
        self.proxy_engine = proxy_engine

        self.entries_cache = {}
        self.pending_intercepts_cache = {}
        self.pending_response_intercepts_cache = {}
        self.current_intercept_id = None
        self.current_intercept_type = None
        self._init_ui()
        self._load_history()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.sub_tabs = QTabWidget()
        self.sub_tabs.setStyleSheet("""
            QTabWidget::pane { border: none; background: #0d1117; }
            QTabBar::tab {
                background: #161b22; color: #8b949e; padding: 8px 20px;
                border: 1px solid #21262d; border-bottom: none;
                margin-right: 2px;
            }
            QTabBar::tab:selected { background: #0d1117; color: #ff7b00; border-bottom: 2px solid #ff7b00; }
        """)

        # ── Intercept Tab ──
        self.intercept_tab = QWidget()
        self._build_intercept_ui()
        self.sub_tabs.addTab(self.intercept_tab, _("Intercept"))

        # ── HTTP History Tab ──
        self.history_tab = QWidget()
        self._build_history_ui()
        self.sub_tabs.addTab(self.history_tab, _("HTTP history"))

        # ── Options Tab ──
        self.options_tab = QWidget()
        self._build_options_ui()
        self.sub_tabs.addTab(self.options_tab, _("Options"))

        self.sub_tabs.currentChanged.connect(self._on_tab_changed)

        layout.addWidget(self.sub_tabs)

    def _build_intercept_ui(self):
        layout = QVBoxLayout(self.intercept_tab)
        layout.setContentsMargins(10, 10, 10, 10)

        # Top Bar Controls
        control_bar = QHBoxLayout()

        self.btn_toggle_intercept = QPushButton(_("Intercept is on"))
        self.btn_toggle_intercept.setCheckable(True)
        self.btn_toggle_intercept.setFixedSize(160, 35)
        self.btn_toggle_intercept.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; font-weight: bold;}
            QPushButton:checked { background-color: #3fb950; color: white; border-color: #2ea043; }
        """)

        is_intercept_on = self.db.get_setting("intercept_enabled", "True") == "True"
        self.btn_toggle_intercept.setChecked(is_intercept_on)
        self.btn_toggle_intercept.setText(
            _("Intercept is on") if is_intercept_on else _("Intercept is off")
        )

        self.btn_toggle_intercept.toggled.connect(self._toggle_intercept)
        control_bar.addWidget(self.btn_toggle_intercept)

        self.btn_toggle_intercept_res = QPushButton(_("Intercept Responses is off"))
        self.btn_toggle_intercept_res.setCheckable(True)
        self.btn_toggle_intercept_res.setFixedSize(180, 35)
        self.btn_toggle_intercept_res.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; font-weight: bold;}
            QPushButton:checked { background-color: #3fb950; color: white; border-color: #2ea043; }
        """)

        is_res_intercept_on = (
            self.db.get_setting("intercept_responses_enabled", "False") == "True"
        )
        self.btn_toggle_intercept_res.setChecked(is_res_intercept_on)
        self.btn_toggle_intercept_res.setText(
            _("Intercept Responses is on")
            if is_res_intercept_on
            else _("Intercept Responses is off")
        )

        self.btn_toggle_intercept_res.toggled.connect(self._toggle_intercept_res)
        control_bar.addWidget(self.btn_toggle_intercept_res)

        self.btn_forward = QPushButton(_("Forward"))
        self.btn_forward.setEnabled(False)
        self.btn_forward.setFixedSize(120, 35)
        self.btn_forward.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; }
            QPushButton:hover:!disabled { background-color: #30363d; }
            QPushButton:disabled { color: #484f58; }
        """)
        self.btn_forward.clicked.connect(self._forward_request)
        control_bar.addWidget(self.btn_forward)

        self.btn_drop = QPushButton(_("Drop"))
        self.btn_drop.setEnabled(False)
        self.btn_drop.setFixedSize(120, 35)
        self.btn_drop.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; }
            QPushButton:hover:!disabled { background-color: #da3633; color: white; }
            QPushButton:disabled { color: #484f58; }
        """)
        self.btn_drop.clicked.connect(self._drop_request)
        control_bar.addWidget(self.btn_drop)

        control_bar.addStretch()
        layout.addLayout(control_bar)

        # Splitter for table and text area
        splitter = QSplitter(Qt.Orientation.Vertical)

        # Pending intercepts table
        self.intercept_table = QTableWidget(0, 5)
        self.intercept_table.setHorizontalHeaderLabels(
            [_("ID"), _("Type"), _("Method"), _("Host"), _("Path")]
        )
        self.intercept_table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch
        )
        self.intercept_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.intercept_table.setSelectionMode(
            QTableWidget.SelectionMode.ExtendedSelection
        )
        self.intercept_table.currentCellChanged.connect(self._on_intercept_row_selected)
        self.intercept_table.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.intercept_table.customContextMenuRequested.connect(
            self._intercept_context_menu
        )

        self.intercept_table.setColumnWidth(0, 50)
        self.intercept_table.setColumnWidth(1, 80)
        self.intercept_table.setColumnWidth(2, 80)
        self.intercept_table.setColumnWidth(3, 150)

        splitter.addWidget(self.intercept_table)

        # Text area container
        text_container = QWidget()
        text_layout = QVBoxLayout(text_container)
        text_layout.setContentsMargins(0, 10, 0, 0)

        self.intercept_info = QLabel(_("No pending request."))
        self.intercept_info.setStyleSheet("color: #8b949e; padding: 5px;")
        text_layout.addWidget(self.intercept_info)

        self.intercept_tabs = QTabWidget()
        self.intercept_tabs.setStyleSheet("""
            QTabWidget::pane { border: 1px solid #30363d; background: #0d1117; }
            QTabBar::tab { background: #21262d; color: #c9d1d9; padding: 5px 15px; border: 1px solid #30363d; border-bottom: none; }
            QTabBar::tab:selected { background: #0d1117; color: #58a6ff; font-weight: bold; }
        """)

        text_style = """
            QTextEdit {
                font-family: 'Cascadia Code', 'Consolas', monospace;
                font-size: 13px; background: #0d1117; color: #e6edf3;
                border: none; padding: 5px;
            }
        """

        self.intercept_req_text = SmartTextEdit()
        self.intercept_req_text.setStyleSheet(text_style)
        self.intercept_req_text.set_highlighter_mode("http")
        self.intercept_tabs.addTab(self.intercept_req_text, _("Request"))

        self.intercept_res_text = SmartTextEdit()
        self.intercept_res_text.setStyleSheet(text_style)
        self.intercept_res_text.set_highlighter_mode("http")
        self.intercept_tabs.addTab(self.intercept_res_text, _("Response"))

        text_layout.addWidget(self.intercept_tabs)

        splitter.addWidget(text_container)
        splitter.setSizes([150, 400])
        layout.addWidget(splitter)

    def _build_history_ui(self):
        layout = QVBoxLayout(self.history_tab)
        layout.setContentsMargins(6, 6, 6, 6)

        # Top Bar
        top_bar = QHBoxLayout()
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText(_("Filter by host, path, or method..."))
        self.filter_input.textChanged.connect(self._apply_filter)
        self.filter_input.setFixedWidth(350)
        top_bar.addWidget(self.filter_input)
        top_bar.addStretch()

        clear_btn = QPushButton(_("Clear History"))
        clear_btn.setObjectName("dangerBtn")
        clear_btn.clicked.connect(self._clear_history)
        top_bar.addWidget(clear_btn)

        export_har_btn = QPushButton(_("Export HAR"))
        export_har_btn.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; padding: 4px 10px; }
            QPushButton:hover { background-color: #30363d; }
        """)
        export_har_btn.clicked.connect(self._export_har)
        top_bar.addWidget(export_har_btn)

        self.count_label = QLabel(_("0 requests"))
        top_bar.addWidget(self.count_label)
        layout.addLayout(top_bar)

        # Main Splitter
        splitter = QSplitter(Qt.Orientation.Vertical)

        # Request table
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            [
                "#",
                _("Method"),
                _("Host"),
                _("Path"),
                _("Status"),
                _("Length"),
                _("Time"),
            ]
        )
        self.table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.currentCellChanged.connect(self._on_row_selected)

        self.table.setColumnWidth(0, 50)
        self.table.setColumnWidth(1, 70)
        self.table.setColumnWidth(2, 200)
        self.table.setColumnWidth(4, 70)
        self.table.setColumnWidth(5, 80)
        self.table.setColumnWidth(6, 80)
        splitter.addWidget(self.table)

        # Details area
        details = QSplitter(Qt.Orientation.Horizontal)

        req_widget = QWidget()
        req_layout = QVBoxLayout(req_widget)
        req_layout.setContentsMargins(0, 0, 0, 0)
        req_label = QLabel(_("Request"))
        req_label.setObjectName("sectionTitle")
        req_layout.addWidget(req_label)
        self.req_text = SmartTextEdit()
        self.req_text.setReadOnly(True)
        self.req_text.setStyleSheet(
            "QTextEdit { font-family: 'Cascadia Code', monospace; background: #0d1117; color: #c9d1d9; border: none; }"
        )
        req_layout.addWidget(self.req_text)

        res_widget = QWidget()
        res_layout = QVBoxLayout(res_widget)
        res_layout.setContentsMargins(0, 0, 0, 0)
        res_label = QLabel(_("Response"))
        res_label.setObjectName("sectionTitle")
        res_layout.addWidget(res_label)
        self.res_text = SmartTextEdit()
        self.res_text.setReadOnly(True)
        self.res_text.setStyleSheet(
            "QTextEdit { font-family: 'Cascadia Code', monospace; background: #0d1117; color: #c9d1d9; border: none; }"
        )
        res_layout.addWidget(self.res_text)

        details.addWidget(req_widget)
        details.addWidget(res_widget)
        splitter.addWidget(details)

        splitter.setSizes([350, 300])
        layout.addWidget(splitter)

    def _build_options_ui(self):
        layout = QVBoxLayout(self.options_tab)
        layout.setContentsMargins(10, 10, 10, 10)

        # Title
        title = QLabel(_("Auto-Forward Whitelist (Intercept Bypass)"))
        title.setObjectName("sectionTitle")
        layout.addWidget(title)

        info = QLabel(
            _(
                "Requests to the following hosts will be automatically forwarded without being intercepted."
            )
        )
        info.setStyleSheet("color: #8b949e; margin-bottom: 10px;")
        layout.addWidget(info)

        # Layout for list and buttons
        list_layout = QHBoxLayout()

        self.whitelist_list = QListWidget()
        self.whitelist_list.setStyleSheet("""
            QListWidget {
                background: #0d1117; color: #e6edf3; border: 1px solid #30363d;
                border-radius: 4px; padding: 5px; font-size: 13px;
            }
        """)
        list_layout.addWidget(self.whitelist_list)

        # Buttons
        btn_layout = QVBoxLayout()

        self.btn_whitelist_add = QPushButton(_("Add Host"))
        self.btn_whitelist_add.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; padding: 6px;}
            QPushButton:hover { background-color: #30363d; }
        """)
        self.btn_whitelist_add.clicked.connect(self._prompt_add_whitelist)
        btn_layout.addWidget(self.btn_whitelist_add)

        self.btn_whitelist_remove = QPushButton(_("Remove Selected"))
        self.btn_whitelist_remove.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; padding: 6px;}
            QPushButton:hover { background-color: #da3633; color: white;}
        """)
        self.btn_whitelist_remove.clicked.connect(self._remove_selected_whitelist)
        btn_layout.addWidget(self.btn_whitelist_remove)

        self.btn_whitelist_clear = QPushButton(_("Clear All"))
        self.btn_whitelist_clear.setStyleSheet("""
            QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; padding: 6px;}
            QPushButton:hover { background-color: #da3633; color: white;}
        """)
        self.btn_whitelist_clear.clicked.connect(self._clear_whitelist)
        btn_layout.addWidget(self.btn_whitelist_clear)

        btn_layout.addStretch()
        list_layout.addLayout(btn_layout)

        layout.addLayout(list_layout)

    # ═══════════════ Intercept Logic ═══════════════

    def _toggle_intercept(self, checked):
        if checked:
            self.btn_toggle_intercept.setText(_("Intercept is on"))
        else:
            self.btn_toggle_intercept.setText(_("Intercept is off"))
        if self.proxy_engine:
            self.proxy_engine.set_intercept(checked)

    def _toggle_intercept_res(self, checked):
        if checked:
            self.btn_toggle_intercept_res.setText(_("Intercept Responses is on"))
        else:
            self.btn_toggle_intercept_res.setText(_("Intercept Responses is off"))
        if self.proxy_engine:
            self.proxy_engine.set_intercept_responses(checked)

    def on_intercepted_request(self, flow_data):
        self.pending_intercepts_cache[str(flow_data["id"])] = flow_data
        row = 0
        self.intercept_table.insertRow(row)
        self.intercept_table.setItem(row, 0, QTableWidgetItem(str(flow_data["id"])))
        self.intercept_table.setItem(row, 1, QTableWidgetItem("Request"))
        self.intercept_table.setItem(row, 2, QTableWidgetItem(flow_data["method"]))
        self.intercept_table.setItem(row, 3, QTableWidgetItem(flow_data["host"]))
        self.intercept_table.setItem(row, 4, QTableWidgetItem(flow_data["path"]))

        if self.intercept_table.rowCount() == 1:
            self.intercept_table.selectRow(0)

    def on_intercepted_response(self, flow_data):
        self.pending_response_intercepts_cache[str(flow_data["id"])] = flow_data
        row = 0
        self.intercept_table.insertRow(row)
        self.intercept_table.setItem(row, 0, QTableWidgetItem(str(flow_data["id"])))
        self.intercept_table.setItem(row, 1, QTableWidgetItem("Response"))
        self.intercept_table.setItem(row, 2, QTableWidgetItem(flow_data["method"]))
        self.intercept_table.setItem(row, 3, QTableWidgetItem(flow_data["host"]))
        self.intercept_table.setItem(row, 4, QTableWidgetItem(flow_data["path"]))

        if self.intercept_table.rowCount() == 1:
            self.intercept_table.selectRow(0)

    def _on_intercept_row_selected(
        self, current_row, current_col, previous_row, previous_col
    ):
        if current_row < 0:
            return
        flow_id = int(self.intercept_table.item(current_row, 0).text())
        flow_type = self.intercept_table.item(current_row, 1).text()

        if flow_type == "Request":
            flow_data = self.pending_intercepts_cache.get(str(flow_id))
            if flow_data:
                self.current_intercept_id = flow_id
                self.current_intercept_type = "Request"
                self.intercept_info.setText(
                    _("Intercepted Request: {method} {scheme}://{host}{path}").format(
                        method=flow_data["method"],
                        scheme=flow_data["scheme"],
                        host=flow_data["host"],
                        path=flow_data["path"],
                    )
                )

                self.intercept_req_text.setPlainText(build_intercept_request(flow_data))
                self.intercept_req_text.setReadOnly(False)

                self.intercept_res_text.clear()
                self.intercept_res_text.setReadOnly(True)
                self.intercept_tabs.setCurrentIndex(0)
                self.intercept_tabs.setTabEnabled(1, False)

                self.btn_forward.setEnabled(True)
                self.btn_drop.setEnabled(True)

        elif flow_type == "Response":
            flow_data = self.pending_response_intercepts_cache.get(str(flow_id))
            if flow_data:
                self.current_intercept_id = flow_id
                self.current_intercept_type = "Response"
                self.intercept_info.setText(
                    _(
                        "Intercepted Response from: {method} {scheme}://{host}{path}"
                    ).format(
                        method=flow_data["method"],
                        scheme=flow_data["scheme"],
                        host=flow_data["host"],
                        path=flow_data["path"],
                    )
                )

                self.intercept_req_text.setPlainText(
                    build_raw_request(flow_data, use_absolute_url=False)
                )
                self.intercept_req_text.setReadOnly(True)

                self.intercept_res_text.setPlainText(
                    build_intercept_response(flow_data)
                )
                self.intercept_res_text.setReadOnly(False)

                self.intercept_tabs.setTabEnabled(1, True)
                self.intercept_tabs.setCurrentIndex(1)

                self.btn_forward.setEnabled(True)
                self.btn_drop.setEnabled(True)

    def _remove_current_intercept(self, rows_to_remove=None):
        if rows_to_remove is None:
            row = self.intercept_table.currentRow()
            rows_to_remove = [row] if row >= 0 else []

        # Remove from bottom to top to preserve indices
        for row in sorted(rows_to_remove, reverse=True):
            if row >= 0:
                flow_id = self.intercept_table.item(row, 0).text()
                flow_type = self.intercept_table.item(row, 1).text()
                self.intercept_table.removeRow(row)
                if flow_type == "Request":
                    self.pending_intercepts_cache.pop(flow_id, None)
                else:
                    self.pending_response_intercepts_cache.pop(flow_id, None)

        if self.intercept_table.rowCount() > 0:
            # Re-select the first available if not selected
            if len(self.intercept_table.selectedItems()) == 0:
                self.intercept_table.selectRow(0)
        else:
            self.current_intercept_id = None
            self.current_intercept_type = None
            self.intercept_req_text.clear()
            self.intercept_res_text.clear()
            self.intercept_info.setText(_("No pending request."))
            self.btn_forward.setEnabled(False)
            self.btn_drop.setEnabled(False)

    def _forward_request(self):
        if not self.proxy_engine:
            return

        selected_rows = set(item.row() for item in self.intercept_table.selectedItems())
        if not selected_rows:
            return

        current_row = self.intercept_table.currentRow()

        for row in selected_rows:
            flow_id = int(self.intercept_table.item(row, 0).text())
            flow_type = self.intercept_table.item(row, 1).text()

            if row == current_row:
                if flow_type == "Request":
                    modified_raw = self.intercept_req_text.toPlainText()
                    self.proxy_engine.forward_intercept(flow_id, modified_raw)
                else:
                    modified_raw = self.intercept_res_text.toPlainText()
                    self.proxy_engine.forward_response_intercept(flow_id, modified_raw)
            else:
                if flow_type == "Request":
                    self.proxy_engine.forward_intercept(flow_id, None)
                else:
                    self.proxy_engine.forward_response_intercept(flow_id, None)

        self._remove_current_intercept(list(selected_rows))

    def _drop_request(self):
        if not self.proxy_engine:
            return

        selected_rows = set(item.row() for item in self.intercept_table.selectedItems())
        if not selected_rows:
            return

        for row in selected_rows:
            flow_id = int(self.intercept_table.item(row, 0).text())
            flow_type = self.intercept_table.item(row, 1).text()
            if flow_type == "Request":
                self.proxy_engine.drop_intercept(flow_id)
            else:
                self.proxy_engine.drop_response_intercept(flow_id)

        self._remove_current_intercept(list(selected_rows))

    @staticmethod
    def _normalize_intercept_type(flow_type):
        normalized = (flow_type or "").strip().lower()
        if normalized in {"request", "req"}:
            return "request"
        if normalized in {"response", "res"}:
            return "response"
        return ""

    def _find_intercept_row(self, flow_id, flow_type):
        target_id = str(flow_id)
        target_type = "Request" if flow_type == "request" else "Response"
        for row in range(self.intercept_table.rowCount()):
            id_item = self.intercept_table.item(row, 0)
            type_item = self.intercept_table.item(row, 1)
            if not id_item or not type_item:
                continue
            if id_item.text() == target_id and type_item.text() == target_type:
                return row
        return None

    def get_pending_intercepts_snapshot(self, limit=None):
        items = []
        for row in range(self.intercept_table.rowCount()):
            id_item = self.intercept_table.item(row, 0)
            type_item = self.intercept_table.item(row, 1)
            method_item = self.intercept_table.item(row, 2)
            host_item = self.intercept_table.item(row, 3)
            path_item = self.intercept_table.item(row, 4)
            if not all([id_item, type_item, method_item, host_item, path_item]):
                continue

            details = (
                self.get_pending_intercept_details(id_item.text(), type_item.text())
                or {}
            )
            items.append(
                {
                    "id": int(id_item.text()),
                    "type": type_item.text().lower(),
                    "method": method_item.text(),
                    "host": host_item.text(),
                    "path": path_item.text(),
                    "url": details.get("url", ""),
                }
            )

        return items[:limit] if limit else items

    def get_pending_intercept_details(self, flow_id, flow_type=None):
        normalized_type = self._normalize_intercept_type(flow_type)
        caches = []
        if normalized_type == "request":
            caches = [("request", self.pending_intercepts_cache)]
        elif normalized_type == "response":
            caches = [("response", self.pending_response_intercepts_cache)]
        else:
            caches = [
                ("request", self.pending_intercepts_cache),
                ("response", self.pending_response_intercepts_cache),
            ]

        flow_key = str(flow_id)
        for cache_type, cache in caches:
            data = cache.get(flow_key)
            if not data:
                continue

            details = {
                "id": int(data.get("id", flow_id)),
                "type": cache_type,
                "method": data.get("method", ""),
                "scheme": data.get("scheme", "https"),
                "host": data.get("host", ""),
                "path": data.get("path", "/"),
                "url": build_absolute_url(data),
                "request_raw": build_intercept_request(data)
                if cache_type == "request"
                else build_raw_request(
                    data,
                    use_absolute_url=False,
                    headers_key="request_headers",
                    body_key="request_body",
                ),
                "response_raw": build_intercept_response(data)
                if cache_type == "response"
                else "",
                "request_headers": data.get("headers", data.get("request_headers", "")),
                "request_body": data.get("body", data.get("request_body", "")),
                "response_headers": data.get("response_headers", ""),
                "response_body": data.get("response_body", ""),
                "status_code": data.get("status_code", 0),
            }
            return details

        return None

    def forward_pending_intercept_by_id(self, flow_id, flow_type, edited_text=""):
        normalized_type = self._normalize_intercept_type(flow_type)
        if not self.proxy_engine or normalized_type not in {"request", "response"}:
            return False

        row = self._find_intercept_row(flow_id, normalized_type)
        if row is None:
            return False

        raw_text = edited_text or None
        if normalized_type == "request":
            self.proxy_engine.forward_intercept(int(flow_id), raw_text)
        else:
            self.proxy_engine.forward_response_intercept(int(flow_id), raw_text)

        self._remove_current_intercept([row])
        return True

    def drop_pending_intercept_by_id(self, flow_id, flow_type):
        normalized_type = self._normalize_intercept_type(flow_type)
        if not self.proxy_engine or normalized_type not in {"request", "response"}:
            return False

        row = self._find_intercept_row(flow_id, normalized_type)
        if row is None:
            return False

        if normalized_type == "request":
            self.proxy_engine.drop_intercept(int(flow_id))
        else:
            self.proxy_engine.drop_response_intercept(int(flow_id))

        self._remove_current_intercept([row])
        return True

    def _intercept_context_menu(self, pos):
        menu = QMenu(self)
        row = self.intercept_table.rowAt(pos.y())
        if row < 0:
            return

        flow_id = self.intercept_table.item(row, 0).text()
        flow_type = self.intercept_table.item(row, 1).text()
        if flow_type == "Request":
            flow_data = self.pending_intercepts_cache.get(flow_id, {})
        else:
            flow_data = self.pending_response_intercepts_cache.get(flow_id, {})

        host = flow_data.get("host", "")
        path = flow_data.get("path", "")

        if host:
            send_repeater = QAction(_("Send to Repeater"), self)
            send_repeater.triggered.connect(
                lambda: self._send_to_tool_intercept("repeater", row)
            )
            menu.addAction(send_repeater)

            send_intruder = QAction(_("Send to Intruder"), self)
            send_intruder.triggered.connect(
                lambda: self._send_to_tool_intercept("intruder", row)
            )
            menu.addAction(send_intruder)

            send_decoder = QAction(_("Send to Decoder"), self)
            send_decoder.triggered.connect(
                lambda: self._send_to_tool_intercept("decoder", row)
            )
            menu.addAction(send_decoder)

            send_scanner = QAction(_("Send to Scanner"), self)
            send_scanner.triggered.connect(
                lambda: self._send_to_tool_intercept("scanner", row)
            )
            menu.addAction(send_scanner)

            menu.addSeparator()

            copy_url = QAction(_("Copy URL"), self)
            copy_url.triggered.connect(lambda: self._copy_data_intercept("url", row))
            menu.addAction(copy_url)

            copy_req = QAction(_("Copy Request"), self)
            copy_req.triggered.connect(
                lambda: self._copy_data_intercept("request", row)
            )
            menu.addAction(copy_req)

            if flow_type == "Response":
                save_res = QAction(_("Save Response to File"), self)
                save_res.triggered.connect(lambda: self._save_response_intercept(row))
                menu.addAction(save_res)

            menu.addSeparator()

            wl_menu = menu.addMenu(_("Add to Auto-Forward Whitelist"))

            selected_rows = set(
                item.row() for item in self.intercept_table.selectedItems()
            )
            is_multi = len(selected_rows) > 1

            # Domain rule
            act_domain = QAction(
                f"Domain: {host}" + (" (and selected)" if is_multi else ""), self
            )
            act_domain.triggered.connect(
                lambda: self._add_whitelist_rule_multi("Domain", selected_rows)
            )
            wl_menu.addAction(act_domain)

            # Subdomain rule
            parts = host.split(".")
            if len(parts) > 1:
                base_domain = ".".join(parts[-2:]) if len(parts) > 2 else host
                act_sub = QAction(
                    f"Subdomains: *.{base_domain}"
                    + (" (and selected)" if is_multi else ""),
                    self,
                )
                act_sub.triggered.connect(
                    lambda: self._add_whitelist_rule_multi("Subdomain", selected_rows)
                )
                wl_menu.addAction(act_sub)

            # Path rule
            full_path = f"{host}{path}"
            act_path = QAction(
                f"Exact Path: {full_path}" + (" (and selected)" if is_multi else ""),
                self,
            )
            act_path.triggered.connect(
                lambda: self._add_whitelist_rule_multi("Path", selected_rows)
            )
            wl_menu.addAction(act_path)

            # Extension rule
            clean_path = path.split("?")[0]
            if "." in clean_path:
                ext = clean_path.split(".")[-1]
                if len(ext) < 8:
                    act_ext = QAction(
                        f"Extension: .{ext}" + (" (and selected)" if is_multi else ""),
                        self,
                    )
                    act_ext.triggered.connect(
                        lambda: self._add_whitelist_rule_multi(
                            "Extension", selected_rows
                        )
                    )
                    wl_menu.addAction(act_ext)

        menu.exec(self.intercept_table.viewport().mapToGlobal(pos))

    def _send_to_tool_intercept(self, tool, row):
        flow_id = self.intercept_table.item(row, 0).text()
        flow_type = self.intercept_table.item(row, 1).text()
        if flow_type == "Request":
            data = self.pending_intercepts_cache.get(flow_id, {})
        else:
            data = self.pending_response_intercepts_cache.get(flow_id, {})

        raw = build_raw_request(
            data,
            use_absolute_url=True,
            headers_key="headers" if flow_type == "Request" else "request_headers",
            body_key="body" if flow_type == "Request" else "request_body",
        )

        if tool == "repeater":
            self.send_to_repeater.emit(raw)
        elif tool == "intruder":
            self.send_to_intruder.emit(raw)
        elif tool == "decoder":
            self.send_to_decoder.emit(raw)
        elif tool == "scanner":
            self.send_to_scanner.emit(data)

    def _copy_data_intercept(self, data_type, row):
        from PyQt6.QtWidgets import QApplication

        flow_id = self.intercept_table.item(row, 0).text()
        flow_type = self.intercept_table.item(row, 1).text()
        if flow_type == "Request":
            data = self.pending_intercepts_cache.get(flow_id, {})
        else:
            data = self.pending_response_intercepts_cache.get(flow_id, {})

        if data_type == "url":
            QApplication.clipboard().setText(build_absolute_url(data))
        elif data_type == "request":
            QApplication.clipboard().setText(
                build_raw_request(
                    data,
                    use_absolute_url=True,
                    headers_key="headers"
                    if flow_type == "Request"
                    else "request_headers",
                    body_key="body" if flow_type == "Request" else "request_body",
                )
            )

    def _save_response_intercept(self, row):
        from PyQt6.QtWidgets import QFileDialog, QMessageBox

        flow_id = self.intercept_table.item(row, 0).text()
        data = self.pending_response_intercepts_cache.get(flow_id, {})
        body = data.get("response_body", "")
        if not body:
            QMessageBox.information(self, _("Info"), _("No response body to save."))
            return

        file_path, _ext = QFileDialog.getSaveFileName(
            self, _("Save Response"), "", _("All Files (*)")
        )
        if file_path:
            try:
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(body)
                QMessageBox.information(
                    self, _("Success"), _("Response saved successfully.")
                )
            except Exception as e:
                QMessageBox.critical(
                    self,
                    _("Error"),
                    _("Failed to save response: {err}").format(err=str(e)),
                )

    def _add_whitelist_rule_multi(self, rule_type, rows):
        if not self.proxy_engine:
            return

        for row in rows:
            flow_id = self.intercept_table.item(row, 0).text()
            flow_type = self.intercept_table.item(row, 1).text()
            if flow_type == "Request":
                flow_data = self.pending_intercepts_cache.get(flow_id, {})
            else:
                flow_data = self.pending_response_intercepts_cache.get(flow_id, {})
            host = flow_data.get("host", "")
            path = flow_data.get("path", "")

            if rule_type == "Domain":
                self.proxy_engine.add_whitelist_rule("Domain", host)
            elif rule_type == "Subdomain":
                parts = host.split(".")
                if len(parts) > 1:
                    base_domain = ".".join(parts[-2:]) if len(parts) > 2 else host
                    self.proxy_engine.add_whitelist_rule("Subdomain", base_domain)
                else:
                    self.proxy_engine.add_whitelist_rule("Domain", host)
            elif rule_type == "Path":
                self.proxy_engine.add_whitelist_rule("Path", f"{host}{path}")
            elif rule_type == "Extension":
                clean_path = path.split("?")[0]
                if "." in clean_path:
                    ext = clean_path.split(".")[-1]
                    self.proxy_engine.add_whitelist_rule("Extension", f".{ext}")

        logger.info("Added multi-whitelist rules for %s items.", len(rows))

    def _add_whitelist_rule(self, rule_type, rule_val):
        if not self.proxy_engine or not rule_val:
            return
        self.proxy_engine.add_whitelist_rule(rule_type, rule_val)
        self._refresh_whitelist()

    # ═══════════════ Options / Whitelist Logic ═══════════════

    def _on_tab_changed(self, index):
        if self.sub_tabs.widget(index) is self.options_tab:
            self._refresh_whitelist()

    def _refresh_whitelist(self):
        self.whitelist_list.clear()
        if self.proxy_engine:
            rules = self.proxy_engine.get_whitelist()
            for r_type, r_val in sorted(rules):
                self.whitelist_list.addItem(f"[{r_type}] {r_val}")

    def _prompt_add_whitelist(self):
        from PyQt6.QtWidgets import QDialog, QDialogButtonBox, QFormLayout

        dialog = QDialog(self)
        dialog.setWindowTitle(_("Add Whitelist Rule"))
        layout = QFormLayout(dialog)

        type_cb = QComboBox()
        type_cb.addItems([_("Domain"), _("Subdomain"), _("Path"), _("Extension")])
        layout.addRow(_("Rule Type:"), type_cb)

        val_input = QLineEdit()
        layout.addRow(_("Value:"), val_input)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(dialog.accept)
        btns.rejected.connect(dialog.reject)
        layout.addRow(btns)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            # Need to map translated back to English rule types for the proxy engine logic
            r_type_trans = type_cb.currentText()
            r_type = "Domain"
            if r_type_trans == _("Subdomain"):
                r_type = "Subdomain"
            elif r_type_trans == _("Path"):
                r_type = "Path"
            elif r_type_trans == _("Extension"):
                r_type = "Extension"

            r_val = val_input.text().strip()
            if r_val and self.proxy_engine:
                self.proxy_engine.add_whitelist_rule(r_type, r_val)
                self._refresh_whitelist()

    def _remove_selected_whitelist(self):
        for item in self.whitelist_list.selectedItems():
            text = item.text()
            if text.startswith("["):
                r_type = text[1 : text.find("]")]
                r_val = text[text.find("]") + 2 :]
                if self.proxy_engine:
                    self.proxy_engine.remove_whitelist_rule(r_type, r_val)
        self._refresh_whitelist()

    def _clear_whitelist(self):
        if self.proxy_engine:
            self.proxy_engine.clear_whitelist()
        self._refresh_whitelist()

    # ═══════════════ History Logic ═══════════════

    def _load_history(self):
        entries = self.db.get_all_proxy_history()
        for entry in entries:
            self._add_table_row(dict(entry), prepend=False)
        count = len(entries)
        self.count_label.setText(_("{count} requests").format(count=count))
        self.entry_count_changed.emit(count)

    def add_entry(self, entry_data):
        self._add_table_row(entry_data, prepend=True)
        count = self.table.rowCount()
        self.count_label.setText(_("{count} requests").format(count=count))
        self.entry_count_changed.emit(count)

    def _add_table_row(self, data, prepend=False):
        row = 0 if prepend else self.table.rowCount()
        self.table.insertRow(row)
        entry_id = str(data.get("id", row + 1))
        self.entries_cache[entry_id] = data

        self.table.setItem(row, 0, QTableWidgetItem(entry_id))
        self.table.setItem(row, 1, QTableWidgetItem(data.get("method", "")))
        self.table.setItem(row, 2, QTableWidgetItem(data.get("host", "")))
        self.table.setItem(row, 3, QTableWidgetItem(data.get("path", "")))

        status = str(data.get("status_code", ""))
        status_item = QTableWidgetItem(status)
        if status.startswith("2"):
            status_item.setForeground(QColor("#3fb950"))
        elif status.startswith("3"):
            status_item.setForeground(QColor("#d29922"))
        elif status.startswith("4"):
            status_item.setForeground(QColor("#f85149"))
        elif status.startswith("5"):
            status_item.setForeground(QColor("#da3633"))
        self.table.setItem(row, 4, status_item)

        self.table.setItem(row, 5, QTableWidgetItem(str(data.get("content_length", 0))))
        self.table.setItem(row, 6, QTableWidgetItem(data.get("timestamp", "")))

    def _on_row_selected(self, row, col, prev_row, prev_col):
        if row < 0:
            return
        entry_id = self.table.item(row, 0).text()
        data = self.entries_cache.get(entry_id, {})

        self.req_text.setPlainText(build_raw_request(data))
        self.res_text.setPlainText(build_response_text(data))

    def _context_menu(self, pos):
        menu = QMenu(self)
        row = self.table.rowAt(pos.y())
        if row < 0:
            return

        send_repeater = QAction(_("Send to Repeater"), self)
        send_repeater.triggered.connect(lambda: self._send_to_tool("repeater", row))
        menu.addAction(send_repeater)

        send_intruder = QAction(_("Send to Intruder"), self)
        send_intruder.triggered.connect(lambda: self._send_to_tool("intruder", row))
        menu.addAction(send_intruder)

        send_decoder = QAction(_("Send to Decoder"), self)
        send_decoder.triggered.connect(lambda: self._send_to_tool("decoder", row))
        menu.addAction(send_decoder)

        send_scanner = QAction(_("Send to Scanner"), self)
        send_scanner.triggered.connect(lambda: self._send_to_tool("scanner", row))
        menu.addAction(send_scanner)

        send_active = QAction(_("Send to Active Scanner"), self)
        send_active.triggered.connect(lambda: self._send_to_tool("active_scanner", row))
        menu.addAction(send_active)

        menu.addSeparator()

        copy_url = QAction(_("Copy URL"), self)
        copy_url.triggered.connect(lambda: self._copy_data("url", row))
        menu.addAction(copy_url)

        copy_req = QAction(_("Copy Request"), self)
        copy_req.triggered.connect(lambda: self._copy_data("request", row))
        menu.addAction(copy_req)

        copy_curl = QAction(_("Copy as cURL"), self)
        copy_curl.triggered.connect(lambda: self._copy_data("curl", row))
        menu.addAction(copy_curl)

        save_res = QAction(_("Save Response to File"), self)
        save_res.triggered.connect(lambda: self._save_response(row))
        menu.addAction(save_res)

        menu.addSeparator()

        # Whitelist context menu for history
        entry_id = self.table.item(row, 0).text()
        data = self.entries_cache.get(entry_id, {})
        host = data.get("host", "")
        path = data.get("path", "")

        if host:
            wl_menu = menu.addMenu(_("Add to Auto-Forward Whitelist"))

            act_domain = QAction(f"{_('Domain')}: {host}", self)
            act_domain.triggered.connect(
                lambda: self._add_whitelist_rule("Domain", host)
            )
            wl_menu.addAction(act_domain)

            parts = host.split(".")
            if len(parts) > 1:
                base_domain = ".".join(parts[-2:]) if len(parts) > 2 else host
                act_sub = QAction(f"Subdomains: *.{base_domain}", self)
                act_sub.triggered.connect(
                    lambda: self._add_whitelist_rule("Subdomain", base_domain)
                )
                wl_menu.addAction(act_sub)

            full_path = f"{host}{path}"
            act_path = QAction(f"Exact Path: {full_path}", self)
            act_path.triggered.connect(
                lambda: self._add_whitelist_rule("Path", full_path)
            )
            wl_menu.addAction(act_path)

            clean_path = path.split("?")[0]
            if "." in clean_path:
                ext = clean_path.split(".")[-1]
                if len(ext) < 8:
                    act_ext = QAction(f"Extension: .{ext}", self)
                    act_ext.triggered.connect(
                        lambda: self._add_whitelist_rule("Extension", f".{ext}")
                    )
                    wl_menu.addAction(act_ext)

        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _send_to_tool(self, tool, row):
        entry_id = self.table.item(row, 0).text()
        data = self.entries_cache.get(entry_id, {})
        raw = build_raw_request(data, use_absolute_url=True)
        if tool == "repeater":
            self.send_to_repeater.emit(raw)
        elif tool == "intruder":
            self.send_to_intruder.emit(raw)
        elif tool == "decoder":
            self.send_to_decoder.emit(raw)
        elif tool == "scanner":
            self.send_to_scanner.emit(data)
        elif tool == "active_scanner":
            self.send_to_active_scanner.emit(raw)

    def _copy_data(self, data_type, row):
        from PyQt6.QtWidgets import QApplication

        entry_id = self.table.item(row, 0).text()
        data = self.entries_cache.get(entry_id, {})
        if data_type == "url":
            QApplication.clipboard().setText(build_absolute_url(data))
        elif data_type == "request":
            QApplication.clipboard().setText(
                build_raw_request(data, use_absolute_url=True)
            )
        elif data_type == "curl":
            QApplication.clipboard().setText(build_curl_command(data))

    def _save_response(self, row):
        from PyQt6.QtWidgets import QFileDialog, QMessageBox

        entry_id = self.table.item(row, 0).text()
        data = self.entries_cache.get(entry_id, {})
        body = data.get("response_body", "")
        if not body:
            QMessageBox.information(self, _("Info"), _("No response body to save."))
            return

        file_path, _ext = QFileDialog.getSaveFileName(
            self, _("Save Response"), "", _("All Files (*)")
        )
        if file_path:
            try:
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(body)
                QMessageBox.information(
                    self, _("Success"), _("Response saved successfully.")
                )
            except Exception as e:
                QMessageBox.critical(
                    self,
                    _("Error"),
                    _("Failed to save response: {err}").format(err=str(e)),
                )

    def _add_to_whitelist(self, row):
        entry_id = self.table.item(row, 0).text()
        data = self.entries_cache.get(entry_id, {})
        host = data.get("host", "")
        if host and self.proxy_engine:
            self.proxy_engine.add_whitelist_rule("Domain", host)
            self._refresh_whitelist()
            # visual feedback could be added here
            logger.info("Added %s to whitelist", host)

    def _apply_filter(self, text):
        text = text.lower()
        for row in range(self.table.rowCount()):
            match = False
            for col in range(self.table.columnCount()):
                item = self.table.item(row, col)
                if item and text in item.text().lower():
                    match = True
                    break
            self.table.setRowHidden(row, not match)

    def _clear_history(self):
        self.db.clear_proxy_history()
        self.table.setRowCount(0)
        self.entries_cache.clear()
        self.req_text.clear()
        self.res_text.clear()
        self.count_label.setText(_("0 requests"))
        self.entry_count_changed.emit(0)

    def _export_har(self):
        from PyQt6.QtWidgets import QFileDialog, QMessageBox
        from ui.proxy_utils import build_har_export
        import json

        visible_entries = []
        for row in range(self.table.rowCount()):
            if not self.table.isRowHidden(row):
                entry_id = self.table.item(row, 0).text()
                data = self.entries_cache.get(entry_id)
                if data:
                    visible_entries.append(data)

        if not visible_entries:
            QMessageBox.information(self, _("Export HAR"), _("No requests to export."))
            return

        file_path, _ext = QFileDialog.getSaveFileName(
            self,
            _("Export HAR"),
            "proxy_history.har",
            "HAR Files (*.har);;All Files (*)",
        )
        if file_path:
            try:
                har_data = build_har_export(visible_entries)
                with open(file_path, "w", encoding="utf-8") as f:
                    json.dump(har_data, f, indent=2)
                QMessageBox.information(
                    self,
                    _("Success"),
                    _("Successfully exported {count} requests to HAR.").format(
                        count=len(visible_entries)
                    ),
                )
            except Exception as e:
                QMessageBox.critical(
                    self,
                    _("Error"),
                    _("Failed to export HAR: {err}").format(err=str(e)),
                )
