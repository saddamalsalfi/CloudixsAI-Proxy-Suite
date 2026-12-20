"""Reusable browser components for CloudixsAI Proxy."""

from PyQt6.QtCore import Qt, QUrl, pyqtSignal
from PyQt6.QtWidgets import QLabel, QVBoxLayout, QWidget

from core.i18n import _

try:
    from PyQt6.QtWebEngineCore import (
        QWebEnginePage,
        QWebEngineProfile,
        QWebEngineSettings,
    )
    from PyQt6.QtWebEngineWidgets import QWebEngineView

    WEBENGINE_AVAILABLE = True
except ImportError:
    WEBENGINE_AVAILABLE = False

    class QWebEnginePage:
        class JavaScriptConsoleMessageLevel:
            InfoMessageLevel = 0
            WarningMessageLevel = 1
            ErrorMessageLevel = 2

    class QWebEngineView:
        pass

    class QWebEngineProfile:
        class HttpCacheType:
            NoCache = 0

        class PersistentCookiesPolicy:
            AllowPersistentCookies = 0

        @staticmethod
        def defaultProfile():
            return None

    class QWebEngineSettings:
        class WebAttribute:
            JavascriptEnabled = 0
            LocalStorageEnabled = 0
            PluginsEnabled = 0
            AllowRunningInsecureContent = 0
            JavascriptCanAccessClipboard = 0


class InterceptedPage(QWebEnginePage):
    """Custom web page that logs JS console and accepts all certs."""

    def __init__(self, profile, parent=None):
        super().__init__(profile, parent)
        self.console_messages = []
        self.certificateError.connect(self._handle_certificate_error)

    def javaScriptConsoleMessage(self, level, message, line, source):
        level_names = {
            QWebEnginePage.JavaScriptConsoleMessageLevel.InfoMessageLevel: "INFO",
            QWebEnginePage.JavaScriptConsoleMessageLevel.WarningMessageLevel: "WARNING",
            QWebEnginePage.JavaScriptConsoleMessageLevel.ErrorMessageLevel: "ERROR",
        }
        level_name = level_names.get(level, "LOG")
        entry = f"[{level_name}] {source}:{line} → {message}"
        self.console_messages.append(entry)
        if len(self.console_messages) > 500:
            self.console_messages = self.console_messages[-500:]

    def _handle_certificate_error(self, error):
        error.acceptCertificate()


class BrowserTabWidget(QWidget):
    """Single browser tab with a web view and controls."""

    url_changed = pyqtSignal(str)
    title_changed = pyqtSignal(str, object)

    def __init__(self, profile=None, parent=None):
        super().__init__(parent)
        self.profile = profile
        self.web_view = None
        self.page = None
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        if not WEBENGINE_AVAILABLE:
            error_label = QLabel(
                _(
                    "⚠️ Browser engine not available.\n\n"
                    "Install PyQt6-WebEngine:\n"
                    "pip install PyQt6-WebEngine\n\n"
                    "Then restart the application."
                )
            )
            error_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            error_label.setStyleSheet("font-size: 16px; color: #f85149; padding: 40px;")
            layout.addWidget(error_label)
            return

        profile = self.profile or QWebEngineProfile.defaultProfile()
        self.page = InterceptedPage(profile, self)

        self.web_view = QWebEngineView()
        self.web_view.setPage(self.page)

        settings = self.web_view.settings()
        settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebAttribute.LocalStorageEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebAttribute.PluginsEnabled, True)
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.AllowRunningInsecureContent, True
        )
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.JavascriptCanAccessClipboard, True
        )

        self.web_view.urlChanged.connect(self._on_url_changed)
        self.web_view.titleChanged.connect(self._on_title_changed)
        layout.addWidget(self.web_view)

    def navigate(self, url_string):
        if not self.web_view:
            return
        if not url_string.startswith(("http://", "https://", "file://")):
            url_string = "https://" + url_string
        self.web_view.setUrl(QUrl(url_string))

    def _on_url_changed(self, url):
        self.url_changed.emit(url.toString())

    def _on_title_changed(self, title):
        self.title_changed.emit(title, self)

    def back(self):
        if self.web_view:
            self.web_view.back()

    def forward(self):
        if self.web_view:
            self.web_view.forward()

    def reload(self):
        if self.web_view:
            self.web_view.reload()

    def stop(self):
        if self.web_view:
            self.web_view.stop()

    def get_url(self):
        if self.web_view:
            return self.web_view.url().toString()
        return ""

    def get_page_source(self, callback):
        if self.web_view:
            self.web_view.page().toHtml(callback)

    def get_console_messages(self):
        if self.page and hasattr(self.page, "console_messages"):
            return self.page.console_messages
        return []

    def execute_js(self, script, callback=None):
        if self.web_view:
            if callback:
                self.web_view.page().runJavaScript(script, callback)
            else:
                self.web_view.page().runJavaScript(script)
