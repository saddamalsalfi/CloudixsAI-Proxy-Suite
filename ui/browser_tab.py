"""
CloudixsAI Proxy Suite - Embedded Browser Tab
Full Chromium-based browser integrated within the security suite.
Routes all traffic through the built-in proxy for interception.
"""

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtNetwork import QNetworkProxy
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.i18n import _
from ui.browser_components import (
    WEBENGINE_AVAILABLE,
    BrowserTabWidget,
    QWebEngineProfile,
)
from ui.browser_utils import format_cookies_text, normalize_browser_url, truncate_title


class BrowserWindow(QWidget):
    """Standalone browser window with multi-tab browser, navigation, and dev tools."""

    request_captured = pyqtSignal(dict)

    def __init__(self, proxy_engine=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle(_("CloudixsAI Proxy Browser"))
        self.resize(1200, 800)
        self.proxy_engine = proxy_engine
        self.profile = None
        self._setup_profile()
        self._init_ui()

    def _setup_profile(self):
        if not WEBENGINE_AVAILABLE:
            return

        # Set proxy to route through mitmproxy
        if self.proxy_engine:
            proxy = QNetworkProxy()
            proxy.setType(QNetworkProxy.ProxyType.HttpProxy)
            proxy.setHostName("127.0.0.1")
            proxy.setPort(self.proxy_engine.port)
            QNetworkProxy.setApplicationProxy(proxy)

        self.profile = QWebEngineProfile("CloudixsAIProxy", self)
        self.profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.NoCache)
        self.profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.AllowPersistentCookies
        )
        # Track cookies
        self._cookies = []
        cookie_store = self.profile.cookieStore()
        cookie_store.cookieAdded.connect(self._on_cookie_added)

    def _on_cookie_added(self, cookie):
        """Track cookies as they're set."""
        name = cookie.name().data().decode("utf-8", errors="replace")
        value = cookie.value().data().decode("utf-8", errors="replace")
        domain = cookie.domain()
        path = cookie.path()
        secure = cookie.isSecure()
        httponly = cookie.isHttpOnly()
        self._cookies.append(
            {
                "name": name,
                "value": value,
                "domain": domain,
                "path": path,
                "secure": secure,
                "httponly": httponly,
            }
        )
        # Keep only last 200 cookies
        if len(self._cookies) > 200:
            self._cookies = self._cookies[-200:]

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # ═══════════════ Navigation Bar ═══════════════
        nav_bar = QFrame()
        nav_bar.setStyleSheet("""
            QFrame {
                background-color: #161b22;
                border-bottom: 1px solid #21262d;
                padding: 4px;
            }
        """)
        nav_layout = QHBoxLayout(nav_bar)
        nav_layout.setContentsMargins(8, 4, 8, 4)
        nav_layout.setSpacing(4)

        btn_style = """
            QPushButton {
                background: #21262d; color: #c9d1d9; border: 1px solid #30363d;
                border-radius: 4px; padding: 6px 10px; font-size: 14px;
                min-width: 32px; max-width: 32px; min-height: 28px;
            }
            QPushButton:hover { background: #30363d; border-color: #8b949e; }
            QPushButton:pressed { background: #0d1117; }
        """

        self.back_btn = QPushButton("◀")
        self.back_btn.setStyleSheet(btn_style)
        self.back_btn.setToolTip(_("Back"))
        self.back_btn.clicked.connect(self._go_back)
        nav_layout.addWidget(self.back_btn)

        self.forward_btn = QPushButton("▶")
        self.forward_btn.setStyleSheet(btn_style)
        self.forward_btn.setToolTip(_("Forward"))
        self.forward_btn.clicked.connect(self._go_forward)
        nav_layout.addWidget(self.forward_btn)

        self.reload_btn = QPushButton("↻")
        self.reload_btn.setStyleSheet(btn_style)
        self.reload_btn.setToolTip(_("Reload"))
        self.reload_btn.clicked.connect(self._reload)
        nav_layout.addWidget(self.reload_btn)

        self.home_btn = QPushButton("⌂")
        self.home_btn.setStyleSheet(btn_style)
        self.home_btn.setToolTip(_("Home"))
        self.home_btn.clicked.connect(self._go_home)
        nav_layout.addWidget(self.home_btn)

        # URL Bar
        self.url_bar = QLineEdit()
        self.url_bar.setPlaceholderText(_("Enter URL and press Enter..."))
        self.url_bar.setStyleSheet("""
            QLineEdit {
                background-color: #0d1117; color: #e6edf3;
                border: 2px solid #30363d; border-radius: 6px;
                padding: 8px 14px; font-size: 13px;
                font-family: 'Segoe UI', sans-serif;
                selection-background-color: #1f3a5f;
            }
            QLineEdit:focus { border-color: #ff7b00; }
        """)
        self.url_bar.returnPressed.connect(self._navigate_to_url)
        nav_layout.addWidget(self.url_bar)

        self.go_btn = QPushButton(_("Go"))
        self.go_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #ff7b00, stop:1 #ff9500);
                color: #0d1117; border: none; border-radius: 6px;
                padding: 8px 18px; font-weight: bold; font-size: 13px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #ff9500, stop:1 #ffb000);
            }
        """)
        self.go_btn.clicked.connect(self._navigate_to_url)
        nav_layout.addWidget(self.go_btn)

        self.new_tab_btn = QPushButton("+")
        self.new_tab_btn.setStyleSheet(btn_style)
        self.new_tab_btn.setToolTip(_("New Tab"))
        self.new_tab_btn.clicked.connect(lambda: self._add_browser_tab())
        nav_layout.addWidget(self.new_tab_btn)

        layout.addWidget(nav_bar)

        # ═══════════════ Main Content ═══════════════
        self.main_splitter = QSplitter(Qt.Orientation.Vertical)

        self.browser_tabs = QTabWidget()
        self.browser_tabs.setTabsClosable(True)
        self.browser_tabs.tabCloseRequested.connect(self._close_tab)
        self.browser_tabs.currentChanged.connect(self._on_tab_changed)
        self.browser_tabs.setStyleSheet("""
            QTabWidget::pane { border: none; background: #0d1117; }
            QTabBar::tab {
                background: #161b22; color: #8b949e; padding: 6px 16px;
                border: 1px solid #21262d; border-bottom: none;
                margin-right: 1px; max-width: 200px;
                border-top-left-radius: 4px; border-top-right-radius: 4px;
            }
            QTabBar::tab:selected { background: #0d1117; color: #e6edf3; border-bottom: 2px solid #ff7b00; }
            QTabBar::tab:hover:!selected { background: #1c2333; }
        """)
        self.main_splitter.addWidget(self.browser_tabs)

        # ═══════════════ DevTools Panel ═══════════════
        devtools_widget = QWidget()
        devtools_layout = QVBoxLayout(devtools_widget)
        devtools_layout.setContentsMargins(0, 0, 0, 0)

        self.devtools_tabs = QTabWidget()
        self.devtools_tabs.setMaximumHeight(250)
        self.devtools_tabs.setStyleSheet("""
            QTabWidget::pane { border: 1px solid #21262d; background: #0d1117; }
            QTabBar::tab {
                background: #161b22; color: #8b949e; padding: 4px 12px;
                border: 1px solid #21262d; font-size: 11px;
            }
            QTabBar::tab:selected { color: #ff7b00; background: #0d1117; }
        """)

        dev_text_style = """
            QTextEdit {
                font-family: 'Cascadia Code', 'Consolas', monospace;
                font-size: 12px; background: #0d1117; color: #e6edf3;
                border: none;
            }
        """

        # Console tab
        self.console_text = QTextEdit()
        self.console_text.setReadOnly(True)
        self.console_text.setPlaceholderText(_("JavaScript Console output..."))
        self.console_text.setStyleSheet(dev_text_style)
        self.devtools_tabs.addTab(self.console_text, _("Console"))

        # JS Execute tab
        js_widget = QWidget()
        js_layout = QVBoxLayout(js_widget)
        js_layout.setContentsMargins(4, 4, 4, 4)

        self.js_input = QTextEdit()
        self.js_input.setPlaceholderText(_("Enter JavaScript to execute..."))
        self.js_input.setMaximumHeight(80)
        self.js_input.setStyleSheet(dev_text_style.replace("#0d1117", "#161b22"))
        js_layout.addWidget(self.js_input)

        js_btn_row = QHBoxLayout()
        exec_btn = QPushButton(_("Execute JS"))
        exec_btn.setObjectName("sendBtn")
        exec_btn.clicked.connect(self._execute_js)
        js_btn_row.addWidget(exec_btn)
        clear_js_btn = QPushButton(_("Clear"))
        clear_js_btn.clicked.connect(lambda: self.js_output.clear())
        js_btn_row.addWidget(clear_js_btn)
        js_btn_row.addStretch()
        js_layout.addLayout(js_btn_row)

        self.js_output = QTextEdit()
        self.js_output.setReadOnly(True)
        self.js_output.setStyleSheet(dev_text_style.replace("#e6edf3", "#3fb950"))
        js_layout.addWidget(self.js_output)
        self.devtools_tabs.addTab(js_widget, _("JS Execute"))

        # Page Source tab
        self.source_text = QTextEdit()
        self.source_text.setReadOnly(True)
        self.source_text.setStyleSheet(dev_text_style)
        self.devtools_tabs.addTab(self.source_text, _("Page Source"))

        # Cookies tab
        self.cookies_text = QTextEdit()
        self.cookies_text.setReadOnly(True)
        self.cookies_text.setStyleSheet(dev_text_style.replace("#e6edf3", "#d29922"))
        self.devtools_tabs.addTab(self.cookies_text, _("Cookies"))

        devtools_layout.addWidget(self.devtools_tabs)
        self.main_splitter.addWidget(devtools_widget)
        self.main_splitter.setSizes([600, 200])
        layout.addWidget(self.main_splitter)

        # ═══════════════ Status Bar ═══════════════
        status_bar = QFrame()
        status_bar.setStyleSheet("""
            QFrame {
                background-color: #161b22; border-top: 1px solid #21262d;
                padding: 2px 8px;
            }
        """)
        status_layout = QHBoxLayout(status_bar)
        status_layout.setContentsMargins(8, 2, 8, 2)

        engine_status = (
            _("Chromium Engine: Active")
            if WEBENGINE_AVAILABLE
            else _("Engine: Unavailable")
        )
        engine_color = "#3fb950" if WEBENGINE_AVAILABLE else "#f85149"
        self.proxy_status = QLabel(f"● {engine_status}")
        self.proxy_status.setStyleSheet(
            f"color: {engine_color}; font-size: 11px; font-weight: bold;"
        )
        status_layout.addWidget(self.proxy_status)
        status_layout.addStretch()
        self.page_info = QLabel("")
        self.page_info.setStyleSheet("color: #8b949e; font-size: 11px;")
        status_layout.addWidget(self.page_info)
        layout.addWidget(status_bar)

        # Create first tab
        self._add_browser_tab("https://httpbin.org/")

        # Timer for console updates
        self.console_timer = QTimer()
        self.console_timer.timeout.connect(self._update_console)
        self.console_timer.start(2000)

    def _add_browser_tab(self, url=None):
        tab = BrowserTabWidget(self.profile, self)
        tab.url_changed.connect(self._on_url_changed)
        tab.title_changed.connect(self._on_title_changed)
        index = self.browser_tabs.addTab(tab, _("New Tab"))
        self.browser_tabs.setCurrentIndex(index)
        if url:
            tab.navigate(url)
            self.url_bar.setText(url)

    def _close_tab(self, index):
        if self.browser_tabs.count() > 1:
            widget = self.browser_tabs.widget(index)
            self.browser_tabs.removeTab(index)
            widget.deleteLater()
        elif self.browser_tabs.count() == 1:
            current = self.browser_tabs.widget(0)
            if current and current.web_view:
                current.navigate("about:blank")
                self.url_bar.clear()

    def _on_tab_changed(self, index):
        tab = self.browser_tabs.widget(index)
        if tab and isinstance(tab, BrowserTabWidget):
            url = tab.get_url()
            if url:
                self.url_bar.setText(url)

    def _navigate_to_url(self):
        url = self.url_bar.text().strip()
        if not url:
            return
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.navigate(url)

    def _on_url_changed(self, url):
        sender_tab = self.sender()
        current_tab = self.browser_tabs.currentWidget()
        if sender_tab == current_tab:
            self.url_bar.setText(url)
        self.page_info.setText(url[:100])

    def _on_title_changed(self, title, tab_widget):
        index = self.browser_tabs.indexOf(tab_widget)
        if index >= 0:
            self.browser_tabs.setTabText(index, truncate_title(title))

    def _go_back(self):
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.back()

    def _go_forward(self):
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.forward()

    def _reload(self):
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.reload()

    def _go_home(self):
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.navigate("https://httpbin.org")
            self.url_bar.setText("https://httpbin.org")

    def _execute_js(self):
        script = self.js_input.toPlainText().strip()
        if not script:
            return
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.execute_js(script, self._on_js_result)

    def _on_js_result(self, result):
        self.js_output.append(f">>> {result}")

    def _update_console(self):
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            messages = tab.get_console_messages()
            if messages:
                self.console_text.setPlainText("\n".join(messages))

    def view_page_source(self):
        tab = self.browser_tabs.currentWidget()
        if tab and isinstance(tab, BrowserTabWidget):
            tab.get_page_source(self._on_source_received)

    def _on_source_received(self, html_source):
        self.source_text.setPlainText(html_source)
        self.devtools_tabs.setCurrentIndex(2)

    def view_cookies(self):
        self.cookies_text.setPlainText(
            format_cookies_text(self._cookies if WEBENGINE_AVAILABLE else [])
        )
        self.devtools_tabs.setCurrentIndex(3)

    def navigate_to(self, url):
        self.url_bar.setText(normalize_browser_url(url))
        self._navigate_to_url()
