"""
CloudixsAI Proxy - Target / Sitemap Tab UI
Manages target scope and displays discovered sitemap.
"""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QTextCursor
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.crawler_engine import CrawlerWorker
from core.i18n import _
from core.logging_utils import get_logger
from core.recon_engine import ReconEngine
from ui.target_utils import (
    build_entry_summary_html,
    build_host_summary_html,
    build_item_url,
    build_recon_section_html,
    build_request_html,
    build_response_html,
    child_matches_filter,
)

logger = get_logger("target_tab")


class TargetTab(QWidget):
    """Target tab - scope management and sitemap."""

    def __init__(self, db_manager, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.sitemap = {}  # host -> {path -> entry_data}
        self.recon_engine = ReconEngine(self.db)
        self.recon_engine.signals.info_updated.connect(self._on_recon_info)
        self.recon_engine.signals.error.connect(self._on_recon_error)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        title = QLabel(_("Target Scope & Sitemap"))
        title.setObjectName("sectionTitle")
        layout.addWidget(title)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # ── Left: Scope & Sitemap Tree ──
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)

        # Scope management
        scope_group = QGroupBox(_("Scope"))
        scope_layout = QVBoxLayout(scope_group)

        add_row = QHBoxLayout()
        self.scope_input = QLineEdit()
        self.scope_input.setPlaceholderText(_("Enter target host (e.g., example.com)"))
        add_row.addWidget(self.scope_input)

        add_btn = QPushButton(_("Add to Scope"))
        add_btn.setObjectName("successBtn")
        add_btn.clicked.connect(self._add_scope)
        add_row.addWidget(add_btn)
        scope_layout.addLayout(add_row)

        self.scope_table = QTableWidget(0, 4)
        self.scope_table.setHorizontalHeaderLabels([_("Host"), _("Protocol"), "", ""])
        self.scope_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.scope_table.setColumnWidth(1, 80)
        self.scope_table.setColumnWidth(2, 80)
        self.scope_table.setColumnWidth(3, 80)
        self.scope_table.verticalHeader().setVisible(False)
        self.scope_table.setMaximumHeight(200)
        scope_layout.addWidget(self.scope_table)
        left_layout.addWidget(scope_group)

        # Sitemap tree
        tree_group = QGroupBox(_("Sitemap"))
        tree_layout = QVBoxLayout(tree_group)

        # Filters row
        filter_row = QHBoxLayout()
        self.sitemap_search = QLineEdit()
        self.sitemap_search.setPlaceholderText(_("Search paths/URLs..."))
        self.sitemap_search.textChanged.connect(self._filter_sitemap)
        filter_row.addWidget(self.sitemap_search)

        self.in_scope_check = QCheckBox(_("In-scope only"))
        self.in_scope_check.stateChanged.connect(self._filter_sitemap)
        filter_row.addWidget(self.in_scope_check)
        tree_layout.addLayout(filter_row)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([_("URL"), _("Status"), _("Type")])
        self.tree.setColumnWidth(0, 300)
        self.tree.setColumnWidth(1, 60)
        self.tree.currentItemChanged.connect(self._on_tree_select)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._tree_context_menu)
        tree_layout.addWidget(self.tree)
        left_layout.addWidget(tree_group)

        splitter.addWidget(left)

        # ── Right: Details Tabs ──
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)

        self.tabs = QTabWidget()

        self.recon_text = QTextEdit()
        self.recon_text.setReadOnly(True)
        self.recon_text.setStyleSheet(
            "font-family: Consolas, monospace; font-size: 13px;"
        )
        self.tabs.addTab(self.recon_text, _("Summary & Recon"))

        self.req_text = QTextEdit()
        self.req_text.setReadOnly(True)
        self.req_text.setStyleSheet(
            "font-family: Consolas, monospace; font-size: 13px;"
        )
        self.tabs.addTab(self.req_text, _("Request"))

        self.res_text = QTextEdit()
        self.res_text.setReadOnly(True)
        self.res_text.setStyleSheet(
            "font-family: Consolas, monospace; font-size: 13px;"
        )
        self.tabs.addTab(self.res_text, _("Response"))

        self.crawl_text = QTextEdit()
        self.crawl_text.setReadOnly(True)
        self.crawl_text.setStyleSheet(
            "font-family: Consolas, monospace; font-size: 13px; background: #0d1117; color: #8b949e; border: none; padding: 6px;"
        )
        self.tabs.addTab(self.crawl_text, _("Crawler Log"))

        right_layout.addWidget(self.tabs)
        splitter.addWidget(right)

        splitter.setSizes([500, 400])
        layout.addWidget(splitter)

        self._load_scope()
        self._load_sitemap_from_db()

    def _prepend_html(self, widget, html):
        cursor = widget.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)
        cursor.insertHtml(html)
        widget.setTextCursor(cursor)
        widget.verticalScrollBar().setValue(widget.verticalScrollBar().minimum())

    def _load_sitemap_from_db(self):
        """Load discovered sitemap from proxy history database."""
        try:
            entries = self.db.get_all_proxy_history()
            # Process in reverse order (oldest first) so newer requests overwrite the status
            for entry in reversed(entries):
                entry_data = dict(entry)
                self.add_to_sitemap(entry_data)
        except Exception as e:
            logger.warning("Error loading sitemap: %s", e)

    def add_to_sitemap(self, entry_data):
        """Add a proxy entry to the sitemap tree."""
        host = entry_data.get("host", "unknown")
        path = entry_data.get("path", "/")
        status = str(entry_data.get("status_code", ""))
        mime = entry_data.get("mime_type", "")

        if host not in self.sitemap:
            self.sitemap[host] = {}
            host_item = QTreeWidgetItem(self.tree, [host, "", ""])
            host_item.setForeground(0, QColor("#ff7b00"))
            host_item.setData(
                0, Qt.ItemDataRole.UserRole, {"type": "host", "host": host}
            )

        self.sitemap[host][path] = entry_data

        # Find or create host node
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            if item.text(0) == host:
                path_item = QTreeWidgetItem(item, [path, status, mime[:30]])
                sc = entry_data.get("status_code", 0)
                if 200 <= sc < 300:
                    path_item.setForeground(1, QColor("#3fb950"))
                elif 300 <= sc < 400:
                    path_item.setForeground(1, QColor("#d29922"))
                elif sc >= 400:
                    path_item.setForeground(1, QColor("#f85149"))
                path_item.setData(0, Qt.ItemDataRole.UserRole, entry_data)
                self._filter_item(path_item, host)  # Apply current filters
                break
        else:
            # Re-apply filter if new host added
            self._filter_sitemap()

    def _filter_sitemap(self):
        search_text = self.sitemap_search.text().lower()
        in_scope = self.in_scope_check.isChecked()

        scope_hosts = [
            self.scope_table.item(i, 0).text()
            for i in range(self.scope_table.rowCount())
        ]

        for i in range(self.tree.topLevelItemCount()):
            host_item = self.tree.topLevelItem(i)
            host = host_item.text(0)

            # Host scope check
            host_visible = True
            if in_scope and host not in scope_hosts:
                host_visible = False

            host_item.setHidden(not host_visible)
            if not host_visible:
                continue

            # Child checks
            any_child_visible = False
            for j in range(host_item.childCount()):
                child = host_item.child(j)
                child_visible = True

                if search_text and not child_matches_filter(
                    host, child.text(0), child.text(1), search_text
                ):
                    child_visible = False

                child.setHidden(not child_visible)
                if child_visible:
                    any_child_visible = True

            if search_text and not any_child_visible:
                host_item.setHidden(True)

    def _filter_item(self, item, host):
        search_text = self.sitemap_search.text().lower()
        in_scope = self.in_scope_check.isChecked()
        scope_hosts = [
            self.scope_table.item(i, 0).text()
            for i in range(self.scope_table.rowCount())
        ]

        visible = True
        if (
            in_scope
            and host not in scope_hosts
            or search_text
            and not child_matches_filter(host, item.text(0), item.text(1), search_text)
        ):
            visible = False
        item.setHidden(not visible)

    def _on_tree_select(self, current, previous):
        if not current:
            return
        data = current.data(0, Qt.ItemDataRole.UserRole)
        if not data:
            return

        self.recon_text.clear()
        self.req_text.clear()
        self.res_text.clear()

        if data.get("type") == "host":
            paths = self.sitemap.get(data["host"], {})
            self.recon_text.setHtml(build_host_summary_html(data["host"], paths.keys()))

            # Auto trigger recon if empty? Let user trigger it.
            existing = self.recon_engine.get_saved_recon(data["host"])
            if existing:
                self._display_recon(existing)
        else:
            self.recon_text.setHtml(build_entry_summary_html(data))
            self.req_text.setHtml(build_request_html(data))
            self.res_text.setHtml(build_response_html(data))

    def _tree_context_menu(self, pos):
        item = self.tree.itemAt(pos)
        if not item:
            return
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not data:
            return

        menu = QMenu(self)
        if data.get("type") == "host":
            host = data["host"]
            recon_act = menu.addAction(_("Run Domain Recon"))
            recon_act.triggered.connect(lambda: self._start_recon(host))
            crawl_act = menu.addAction(_("Spider/Crawl Domain"))
            crawl_act.triggered.connect(lambda: self._start_crawl(host))
            copy_host = menu.addAction(_("Copy Host"))
            copy_host.triggered.connect(lambda: QApplication.clipboard().setText(host))
            add_scope = menu.addAction(_("Add to Scope"))
            add_scope.triggered.connect(lambda: self._add_scope_explicit(host))
            menu.addSeparator()
            del_act = menu.addAction(_("Delete Branch"))
            del_act.triggered.connect(lambda: self._delete_sitemap_item(item))
        else:
            url = build_item_url(
                data.get("host", ""), data.get("path", "/"), data.get("scheme", "http")
            )
            copy_url = menu.addAction(_("Copy URL"))
            copy_url.triggered.connect(lambda: QApplication.clipboard().setText(url))
            menu.addSeparator()
            del_act = menu.addAction(_("Delete Item"))
            del_act.triggered.connect(lambda: self._delete_sitemap_item(item))

        menu.addSeparator()
        clear_act = menu.addAction(_("Clear Sitemap"))
        clear_act.triggered.connect(self._clear_sitemap)

        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _delete_sitemap_item(self, item):
        parent = item.parent()
        if parent:
            parent.removeChild(item)
            if parent.childCount() == 0:
                self.tree.takeTopLevelItem(self.tree.indexOfTopLevelItem(parent))
        else:
            self.tree.takeTopLevelItem(self.tree.indexOfTopLevelItem(item))

    def _clear_sitemap(self):
        self.tree.clear()
        self.sitemap.clear()
        self.recon_text.clear()
        self.req_text.clear()
        self.res_text.clear()

    def _add_scope_explicit(self, host):
        self.add_scope_host(host)

    def add_scope_host(self, host):
        host = (host or "").strip()
        if not host:
            return

        # Check if already in UI to prevent duplicates
        for i in range(self.scope_table.rowCount()):
            if self.scope_table.item(i, 0).text() == host:
                self.scope_input.clear()
                return

        entry_id = self.db.add_scope_entry(host)
        self._add_scope_row(host, "Any", entry_id)
        self.scope_input.clear()

    def _add_scope(self):
        self.add_scope_host(self.scope_input.text())

    def _add_scope_row(self, host, protocol, entry_id=None):
        row = self.scope_table.rowCount()
        self.scope_table.insertRow(row)

        item_host = QTableWidgetItem(host)
        if entry_id is not None:
            item_host.setData(Qt.ItemDataRole.UserRole, entry_id)
        self.scope_table.setItem(row, 0, item_host)

        self.scope_table.setItem(row, 1, QTableWidgetItem(protocol))
        remove_btn = QPushButton(_("Remove"))
        remove_btn.setObjectName("dangerBtn")
        remove_btn.clicked.connect(lambda _, b=remove_btn: self._remove_scope(b))
        self.scope_table.setCellWidget(row, 2, remove_btn)

        recon_btn = QPushButton(_("Recon"))
        recon_btn.setObjectName("successBtn")
        recon_btn.clicked.connect(lambda _, h=host: self._start_recon(h))
        self.scope_table.setCellWidget(row, 3, recon_btn)

    def _start_recon(self, host):
        self._prepend_html(
            self.recon_text, f"<hr><b>Starting recon for {host}...</b><br>"
        )
        self.tabs.setCurrentIndex(0)
        self.recon_engine.run_recon(host)

    def _start_crawl(self, host):
        self._prepend_html(
            self.crawl_text,
            f"<hr><b style='color:#ff7b00'>Starting crawler for {host}...</b><br>",
        )
        self.tabs.setCurrentWidget(self.crawl_text)

        self.crawler_worker = CrawlerWorker(host)
        self.crawler_worker.signals.log.connect(self._on_crawl_log)
        self.crawler_worker.signals.discovered.connect(self._on_crawl_discovered)
        self.crawler_worker.signals.finished.connect(self._on_crawl_finished)
        self.crawler_worker.start()

    def _on_crawl_log(self, msg):
        escaped_msg = msg.replace("<", "&lt;").replace(">", "&gt;")
        self._prepend_html(self.crawl_text, f"<div>{escaped_msg}</div>")

    def _on_crawl_discovered(self, entry_data):
        self.add_to_sitemap(entry_data)

    def _on_crawl_finished(self, count):
        self._prepend_html(
            self.crawl_text,
            f"<hr><b style='color:#3fb950'>Crawler finished. Discovered {count} paths.</b><br>",
        )

    def _display_recon(self, existing):
        html = "<hr><h3>Domain Recon Info</h3>"
        for info_type, content in existing:
            html += build_recon_section_html(info_type, content)
        self.recon_text.append(html)

    def _on_recon_info(self, host, info_type, content):
        self._prepend_html(
            self.recon_text, build_recon_section_html(info_type, content)
        )

    def _on_recon_error(self, host, error_msg):
        self._prepend_html(
            self.recon_text, f"<br><b style='color:#f85149'>[ERROR]</b> {error_msg}<br>"
        )

    def _remove_scope(self, btn):
        for i in range(self.scope_table.rowCount()):
            if self.scope_table.cellWidget(i, 2) == btn:
                item = self.scope_table.item(i, 0)
                if item:
                    entry_id = item.data(Qt.ItemDataRole.UserRole)
                    if entry_id is not None:
                        self.db.remove_scope_entry(entry_id)
                self.scope_table.removeRow(i)
                break

    def _load_scope(self):
        self.scope_table.setRowCount(0)
        entries = self.db.get_scope()
        seen = set()
        for entry in entries:
            host = entry["host"]
            if host in seen:
                # Remove duplicate from DB from previous runs
                self.db.remove_scope_entry(entry["id"])
                continue
            seen.add(host)
            self._add_scope_row(host, entry["protocol"], entry["id"])
