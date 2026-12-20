"""
CloudixsAI Proxy Suite - Main Window
Professional security testing tool inspired by Burp Suite.
"""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QAction, QActionGroup
from PyQt6.QtWidgets import (
    QApplication,
    QLabel,
    QMainWindow,
    QMessageBox,
    QTabWidget,
    QWidget,
)

from core.__about__ import __version__
from core.cert_utils import (
    generate_ca_certificate,
    get_certificate_status,
    install_certificate,
    is_ca_certificate_ready,
)
from core.database import DatabaseManager
from core.i18n import _, translator
from core.proxy_engine import ProxyEngine
from ui.ai_tab import AITab
from ui.browser_tab import BrowserWindow
from ui.decoder_tab import DecoderTab
from ui.intruder_tab import IntruderTab
from ui.proxy_tab import ProxyTab
from ui.repeater_tab import RepeaterTab
from ui.scanner_tab import ScannerTab
from ui.session_tab import SessionTab
from ui.styles import MAIN_STYLESHEET
from ui.target_tab import TargetTab


class MainWindow(QMainWindow):
    """Main application window."""

    APP_NAME = "CloudixsAI Proxy Suite"
    APP_VERSION = __version__  # Sourced from core.__about__

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{self.APP_NAME} v{self.APP_VERSION}")
        self.setMinimumSize(1200, 750)
        self.resize(1400, 850)
        self.setStyleSheet(MAIN_STYLESHEET)

        # Initialize core
        self.db = DatabaseManager()
        translator.set_db(self.db)

        from core.session_engine import SessionEngine

        SessionEngine.get_instance().initialize(self.db)

        self.proxy_engine = ProxyEngine(self.db)

        # Build UI
        self._build_menu()
        self._build_tabs()
        self._build_statusbar()
        self._connect_signals()

        translator.language_changed.connect(self._on_language_changed)
        self._update_layout_direction()

    def _update_layout_direction(self):
        if translator.current_lang == "ar":
            self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        else:
            self.setLayoutDirection(Qt.LayoutDirection.LeftToRight)

    def _on_language_changed(self, lang):
        self._update_layout_direction()
        QMessageBox.information(
            self,
            _("Language"),
            _("Please restart the application to apply language changes fully."),
        )

    def _build_menu(self):
        menu_bar = self.menuBar()

        # Project menu
        project_menu = menu_bar.addMenu(_("Project"))

        new_proj = QAction(_("New Project"), self)
        new_proj.triggered.connect(
            lambda: self.statusBar().showMessage(_("New project created"), 3000)
        )
        project_menu.addAction(new_proj)

        project_menu.addSeparator()
        exit_act = QAction(_("Exit"), self)
        exit_act.triggered.connect(self.close)
        project_menu.addAction(exit_act)

        # Proxy menu
        proxy_menu = menu_bar.addMenu(_("Proxy"))

        self.start_proxy_act = QAction(_("Start Proxy"), self)
        self.start_proxy_act.triggered.connect(self._start_proxy)
        proxy_menu.addAction(self.start_proxy_act)

        self.stop_proxy_act = QAction(_("Stop Proxy"), self)
        self.stop_proxy_act.setEnabled(False)
        self.stop_proxy_act.triggered.connect(self._stop_proxy)
        proxy_menu.addAction(self.stop_proxy_act)

        proxy_menu.addSeparator()

        # SSL Certificate management
        install_cert_act = QAction(_("🔒 Install mitmproxy SSL Certificate"), self)
        install_cert_act.triggered.connect(self._install_proxy_certificate)
        proxy_menu.addAction(install_cert_act)

        check_cert_act = QAction(_("🔍 Check Certificate Status"), self)
        check_cert_act.triggered.connect(self._check_certificate_status)
        proxy_menu.addAction(check_cert_act)

        proxy_menu.addSeparator()

        # Browser menu
        browser_menu = menu_bar.addMenu(_("Browser"))

        open_browser = QAction(_("Open Browser Window"), self)
        open_browser.triggered.connect(self._open_browser_window)
        browser_menu.addAction(open_browser)

        view_source = QAction(_("View Page Source"), self)
        view_source.triggered.connect(self._view_page_source)
        browser_menu.addAction(view_source)

        view_cookies = QAction(_("View Cookies"), self)
        view_cookies.triggered.connect(self._view_cookies)
        browser_menu.addAction(view_cookies)

        # Language menu
        lang_menu = menu_bar.addMenu(_("Language"))
        lang_group = QActionGroup(self)

        en_act = QAction(_("English"), self, checkable=True)
        en_act.setChecked(translator.current_lang == "en")
        en_act.triggered.connect(lambda: translator.load_language("en"))
        lang_group.addAction(en_act)
        lang_menu.addAction(en_act)

        ar_act = QAction(_("Arabic"), self, checkable=True)
        ar_act.setChecked(translator.current_lang == "ar")
        ar_act.triggered.connect(lambda: translator.load_language("ar"))
        lang_group.addAction(ar_act)
        lang_menu.addAction(ar_act)

        # Help menu
        help_menu = menu_bar.addMenu(_("Help"))
        about = QAction(_("About"), self)
        about.triggered.connect(self._show_about)
        help_menu.addAction(about)

    def _build_tabs(self):
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)

        # Dashboard tab
        self.dashboard = self._build_dashboard()
        self.tabs.addTab(self.dashboard, f"  {_('Dashboard')}  ")

        # Standalone Browser (not in tabs)
        self.browser_window = BrowserWindow(self.proxy_engine)

        # Target tab
        self.target_tab = TargetTab(self.db)
        self.tabs.addTab(self.target_tab, f"  {_('Target')}  ")

        # Proxy History tab
        self.proxy_tab = ProxyTab(self.db, self.proxy_engine)
        self.tabs.addTab(self.proxy_tab, f"  {_('Proxy')}  ")

        # Repeater tab
        self.repeater_tab = RepeaterTab()
        self.tabs.addTab(self.repeater_tab, f"  {_('Repeater')}  ")

        # Intruder tab
        self.intruder_tab = IntruderTab()
        self.tabs.addTab(self.intruder_tab, f"  {_('Intruder')}  ")

        # Scanner tab
        self.scanner_tab = ScannerTab(self.db)
        self.tabs.addTab(self.scanner_tab, f"  {_('Scanner')}  ")

        # Decoder tab
        self.decoder_tab = DecoderTab()
        self.tabs.addTab(self.decoder_tab, f"  {_('Decoder')}  ")

        # Session Rules tab
        self.session_tab = SessionTab()
        self.tabs.addTab(self.session_tab, f"  {_('Sessions')}  ")

        # AI Assistant tab
        self.ai_tab = AITab(self.db)
        self.tabs.addTab(self.ai_tab, f"  {_('AI Assistant')}  ")

        self.setCentralWidget(self.tabs)

    def _build_dashboard(self):
        """Build the main dashboard tab."""
        widget = QWidget()
        from PyQt6.QtWidgets import QGridLayout, QGroupBox, QVBoxLayout

        layout = QVBoxLayout(widget)
        layout.setContentsMargins(30, 20, 30, 20)

        # Header
        header = QLabel(f"{self.APP_NAME}")
        header.setStyleSheet("""
            font-size: 28px; font-weight: bold; color: #ff7b00;
            padding: 10px 0;
        """)
        header.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(header)

        subtitle = QLabel(_("Professional Web Application Security Testing Platform"))
        subtitle.setStyleSheet("font-size: 14px; color: #8b949e; padding-bottom: 20px;")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(subtitle)

        # Stats grid
        grid = QGridLayout()
        grid.setSpacing(15)

        cards = [
            (
                _("Browser"),
                _("Embedded Chromium browser\nBuilt-in traffic capture & JS console"),
                "#e66dff",
            ),
            (
                _("Proxy"),
                _(
                    "Intercept & inspect HTTP/HTTPS traffic\nCapture all browser requests"
                ),
                "#ff7b00",
            ),
            (
                _("Repeater"),
                _("Manually modify and resend requests\nTest parameter manipulation"),
                "#3fb950",
            ),
            (
                _("Intruder"),
                _("Automated payload fuzzing\nBrute force & injection testing"),
                "#f85149",
            ),
            (
                _("Scanner"),
                _("Passive vulnerability detection\nSecurity header analysis"),
                "#d29922",
            ),
            (
                _("Decoder"),
                _("Encode/Decode multiple formats\nBase64, URL, Hex, Hashing"),
                "#58a6ff",
            ),
            (
                _("Target"),
                _("Manage target scope\nBuild application sitemap"),
                "#bc8cff",
            ),
        ]

        for i, (name, desc, color) in enumerate(cards):
            card = QGroupBox()
            card.setStyleSheet(f"""
                QGroupBox {{
                    background-color: #161b22;
                    border: 1px solid #21262d;
                    border-radius: 10px;
                    padding: 20px;
                    border-left: 3px solid {color};
                }}
                QGroupBox:hover {{
                    border-color: {color};
                    background-color: #1c2333;
                }}
            """)
            card_layout = QVBoxLayout(card)

            name_label = QLabel(name)
            name_label.setStyleSheet(
                f"font-size: 18px; font-weight: bold; color: {color}; border: none;"
            )
            card_layout.addWidget(name_label)

            desc_label = QLabel(desc)
            desc_label.setStyleSheet("font-size: 12px; color: #8b949e; border: none;")
            card_layout.addWidget(desc_label)

            grid.addWidget(card, i // 4, i % 4)

        layout.addLayout(grid)

        # Open Browser Button
        from PyQt6.QtWidgets import QPushButton

        self.btn_open_browser = QPushButton(_("🚀 Open Standalone Browser Workspace"))
        self.btn_open_browser.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff7b00, stop:1 #ff9500);
                color: #0d1117; font-weight: bold; font-size: 16px;
                padding: 15px; border-radius: 8px; margin-top: 15px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff9500, stop:1 #ffb000);
            }
        """)
        self.btn_open_browser.clicked.connect(self._open_browser_window)
        layout.addWidget(self.btn_open_browser)

        # Proxy status
        self.proxy_status_label = QLabel(_("Proxy: Stopped"))
        self.proxy_status_label.setStyleSheet("""
            font-size: 13px; color: #f85149; padding: 15px;
            background-color: #161b22; border: 1px solid #21262d;
            border-radius: 6px; margin-top: 15px;
        """)
        self.proxy_status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.proxy_status_label)

        # Version info
        ver = QLabel(
            f"v{self.APP_VERSION} | Python Security Toolkit | For authorized testing only"
        )
        ver.setStyleSheet("font-size: 11px; color: #484f58; padding-top: 10px;")
        ver.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(ver)

        layout.addStretch()
        return widget

    def _build_statusbar(self):
        status = self.statusBar()
        self.proxy_indicator = QLabel(f" {_('Proxy: OFF')} ")
        self.proxy_indicator.setStyleSheet(
            "background-color: #da3633; color: white; padding: 2px 10px; "
            "border-radius: 3px; font-weight: bold; font-size: 11px;"
        )
        status.addPermanentWidget(self.proxy_indicator)
        status.showMessage(_("Ready - Configure proxy settings and start testing"))

    def _connect_signals(self):
        # Proxy signals
        self.proxy_engine.signals.proxy_started.connect(self._on_proxy_started)
        self.proxy_engine.signals.proxy_stopped.connect(self._on_proxy_stopped)
        self.proxy_engine.signals.proxy_error.connect(self._on_proxy_error)
        self.proxy_engine.signals.new_request.connect(self._on_new_request)
        self.proxy_engine.signals.intercepted_request.connect(
            self.proxy_tab.on_intercepted_request
        )
        self.proxy_engine.signals.intercepted_response.connect(
            self.proxy_tab.on_intercepted_response
        )

        # Proxy tab badge: update tab label with request count
        self.proxy_tab.entry_count_changed.connect(self._update_proxy_tab_label)

        # Tab cross-communication
        self.proxy_tab.send_to_repeater.connect(self.repeater_tab.load_request)
        self.proxy_tab.send_to_repeater.connect(
            lambda: self.tabs.setCurrentWidget(self.repeater_tab)
        )

        self.proxy_tab.send_to_intruder.connect(self.intruder_tab.load_request)
        self.proxy_tab.send_to_intruder.connect(
            lambda: self.tabs.setCurrentWidget(self.intruder_tab)
        )

        self.proxy_tab.send_to_decoder.connect(self.decoder_tab.load_text)
        self.proxy_tab.send_to_decoder.connect(
            lambda: self.tabs.setCurrentWidget(self.decoder_tab)
        )

        self.proxy_tab.send_to_scanner.connect(self.scanner_tab.scan_entry)
        self.proxy_tab.send_to_scanner.connect(
            lambda: self.tabs.setCurrentWidget(self.scanner_tab)
        )

        self.proxy_tab.send_to_active_scanner.connect(
            self.scanner_tab.load_request_for_scan
        )
        self.proxy_tab.send_to_active_scanner.connect(
            lambda: self.tabs.setCurrentWidget(self.scanner_tab)
        )

    def _start_proxy(self):
        self.proxy_engine.start()

    def _stop_proxy(self):
        self.proxy_engine.stop()

    def _on_proxy_started(self, port):
        self.proxy_indicator.setText(f" {_('Proxy: ON')} (:{port}) ")
        self.proxy_indicator.setStyleSheet(
            "background-color: #238636; color: white; padding: 2px 10px; "
            "border-radius: 3px; font-weight: bold; font-size: 11px;"
        )
        self.proxy_status_label.setText(f"{_('Proxy')}: Running on 127.0.0.1:{port}")
        self.proxy_status_label.setStyleSheet(
            self.proxy_status_label.styleSheet().replace("#f85149", "#3fb950")
        )
        self.start_proxy_act.setEnabled(False)
        self.stop_proxy_act.setEnabled(True)
        self.statusBar().showMessage(
            _("Proxy started on port {port}").format(port=port), 5000
        )

    def _on_proxy_stopped(self):
        self.proxy_indicator.setText(f" {_('Proxy: OFF')} ")
        self.proxy_indicator.setStyleSheet(
            "background-color: #da3633; color: white; padding: 2px 10px; "
            "border-radius: 3px; font-weight: bold; font-size: 11px;"
        )
        self.proxy_status_label.setText(_("Proxy: Stopped"))
        self.start_proxy_act.setEnabled(True)
        self.stop_proxy_act.setEnabled(False)
        self.statusBar().showMessage(_("Proxy stopped"), 3000)

    def _on_proxy_error(self, msg):
        self.statusBar().showMessage(_("Proxy Error: {msg}").format(msg=msg), 10000)

    def _on_new_request(self, entry_data):
        """Handle new request captured by proxy."""
        self.proxy_tab.add_entry(entry_data)
        self.target_tab.add_to_sitemap(entry_data)
        self.scanner_tab.scan_entry(entry_data)

    def _update_proxy_tab_label(self, count):
        """Update the proxy tab label to show a request count badge."""
        if count > 0:
            self.tabs.setTabText(
                self.tabs.indexOf(self.proxy_tab), f"  {_('Proxy')}  ({count})"
            )
        else:
            self.tabs.setTabText(self.tabs.indexOf(self.proxy_tab), f"  {_('Proxy')}  ")

    def _open_browser_window(self):
        self.browser_window.show()
        self.browser_window.raise_()
        self.browser_window.activateWindow()

    def _view_page_source(self):
        """View page source of embedded browser."""
        if hasattr(self, "browser_window"):
            self.browser_window.view_page_source()
            self._open_browser_window()

    def _view_cookies(self):
        """View cookies of embedded browser."""
        if hasattr(self, "browser_window"):
            self.browser_window.view_cookies()
            self._open_browser_window()

    def _install_proxy_certificate(self):
        """Install the mitmproxy CA certificate into Windows trust store."""
        from PyQt6.QtWidgets import QProgressDialog

        progress = QProgressDialog(_("Installing SSL certificate..."), None, 0, 0, self)
        progress.setWindowTitle(_("Certificate Installation"))
        progress.show()
        QApplication.processEvents()

        try:
            # First generate cert if needed
            if not is_ca_certificate_ready():
                progress.setLabelText(_("Generating CA certificate..."))
                QApplication.processEvents()
                if not generate_ca_certificate():
                    progress.close()
                    QMessageBox.critical(
                        self,
                        _("Certificate Error"),
                        _(
                            "Failed to generate mitmproxy CA certificate.\n"
                            "Make sure mitmproxy and cryptography are installed:\n"
                            "pip install mitmproxy cryptography"
                        ),
                    )
                    return

            progress.setLabelText(_("Installing certificate to Windows trust store..."))
            QApplication.processEvents()

            success = install_certificate()
            progress.close()

            if success:
                QMessageBox.information(
                    self,
                    _("Certificate Installed"),
                    _(
                        "✅ mitmproxy SSL certificate successfully installed!\n\n"
                        "The embedded browser should now trust HTTPS connections through the proxy.\n"
                        "You may need to restart the application for changes to take effect."
                    ),
                )
            else:
                QMessageBox.warning(
                    self,
                    _("Certificate Installation"),
                    _(
                        "⚠️ Automatic installation requires administrator privileges.\n\n"
                        "Please install manually:\n"
                        "1. Close this window\n"
                        "2. Run PowerShell as Administrator\n"
                        '3. Run: certutil -addstore Root "%USERPROFILE%\\.mitmproxy\\mitmproxy-ca-cert.cer"\n\n'
                        "Or visit http://mitm.it while the proxy is running."
                    ),
                )
        except Exception as e:
            progress.close()
            QMessageBox.critical(
                self,
                _("Installation Error"),
                _("Failed to install certificate: {error}").format(error=str(e)),
            )

    def _check_certificate_status(self):
        """Check and display the mitmproxy certificate status."""
        status = get_certificate_status()

        cert_ready = status.get("ready", False)
        cert_installed = status.get("installed", False)
        cert_path = status.get("cert_path", "N/A")

        if cert_ready:
            ready_text = _("✅ Certificate exists")
            status_icon = "✅" if cert_installed else "⚠️"
            installed_text = (
                _("{icon} Installed in system trust store").format(icon=status_icon)
                if cert_installed
                else _("❌ Not installed in system trust store")
            )
        else:
            ready_text = _("❌ Certificate not found")
            installed_text = _("Run 'Install mitmproxy SSL Certificate' first")

        msg = (
            _("<h3>mitmproxy Certificate Status</h3>")
            + f"<p><b>{ready_text}</b></p>"
            + f"<p><b>{installed_text}</b></p>"
            + f"<hr><p><b>Path:</b><br><code style='font-size:11px;'>{cert_path}</code></p>"
        )

        if not cert_installed and cert_ready:
            msg += _(
                "<hr><p style='color:#d29922;'>⚠️ Certificate exists but is not trusted.<br>"
                "Use <b>Proxy → Install mitmproxy SSL Certificate</b> to install it.</p>"
            )

        QMessageBox.information(self, _("Certificate Status"), msg)

    def _show_about(self):
        QMessageBox.about(
            self,
            "About",
            f"<h2 style='color:#ff7b00;'>{self.APP_NAME}</h2>"
            f"<p>Version {self.APP_VERSION}</p>"
            "<p>Professional Web Application Security Testing Suite</p>"
            "<p>Features: Embedded Browser, Proxy, Repeater, Intruder, Scanner, Decoder</p>"
            "<p>Built with Python, PyQt6, QtWebEngine & mitmproxy</p>"
            "<hr>"
            "<p><b>WARNING:</b> This tool is for authorized security testing only.</p>",
        )

    def send_to_intruder(self, raw_request):
        """Send a raw request to the Intruder tab from Repeater."""
        if hasattr(self, "intruder_tab"):
            self.intruder_tab.load_request(raw_request)
            self.tabs.setCurrentWidget(self.intruder_tab)

    def send_to_repeater(self, raw_request):
        """Send a raw request to the Repeater tab from Intruder."""
        if hasattr(self, "repeater_tab"):
            self.repeater_tab.load_request(raw_request)
            self.tabs.setCurrentWidget(self.repeater_tab)

    def closeEvent(self, event):
        self.proxy_engine.stop()
        self.db.close()
        event.accept()
