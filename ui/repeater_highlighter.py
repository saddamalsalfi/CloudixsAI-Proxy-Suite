"""
CloudixsAI Proxy - HTTP Syntax Highlighter
Provides syntax highlighting for raw HTTP requests and responses.
"""

from PyQt6.QtCore import QRegularExpression
from PyQt6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat


class HttpHighlighter(QSyntaxHighlighter):
    """Syntax highlighter for raw HTTP request/response text."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._rules = self._build_rules()

    def _build_rules(self):
        rules = []

        # HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, CONNECT, TRACE)
        method_fmt = QTextCharFormat()
        method_fmt.setForeground(QColor("#58a6ff"))
        method_fmt.setFontWeight(QFont.Weight.Bold)
        method_fmt.setBackground(QColor("#58a6ff15"))
        method_re = QRegularExpression(
            r"\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\b"
        )
        rules.append((method_re, method_fmt))

        # HTTP version
        version_fmt = QTextCharFormat()
        version_fmt.setForeground(QColor("#39d2c0"))
        version_fmt.setFontWeight(QFont.Weight.Bold)
        version_re = QRegularExpression(r"\bHTTP/\d+\.\d+\b")
        rules.append((version_re, version_fmt))

        # Status codes
        status_fmt = QTextCharFormat()
        status_fmt.setForeground(QColor("#3fb950"))
        status_fmt.setFontWeight(QFont.Weight.Bold)
        status_re = QRegularExpression(r"\b\d{3}\b")
        rules.append((status_re, status_fmt))

        # Headers (key: value)
        header_fmt = QTextCharFormat()
        header_fmt.setForeground(QColor("#ff7b00"))
        header_fmt.setFontWeight(QFont.Weight.Bold)
        header_key_re = QRegularExpression(
            r"^([A-Za-z0-9_-]+):\s.*$", QRegularExpression.PatternOption.MultilineOption
        )
        rules.append((header_key_re, header_fmt))

        # Cookie/Set-Cookie values highlight
        cookie_fmt = QTextCharFormat()
        cookie_fmt.setForeground(QColor("#bc8cff"))
        cookie_key_re = QRegularExpression(r"\b([A-Za-z0-9_%-]+=[A-Za-z0-9_%-]+)\b")
        rules.append((cookie_key_re, cookie_fmt))

        # URL paths
        url_fmt = QTextCharFormat()
        url_fmt.setForeground(QColor("#39d2c0"))
        url_fmt.setFontWeight(QFont.Weight.Bold)
        url_re = QRegularExpression(r"\s(/[^\s]*)")
        rules.append((url_re, url_fmt))

        # Query parameters
        param_fmt = QTextCharFormat()
        param_fmt.setForeground(QColor("#d29922"))
        param_re = QRegularExpression(r"[?&]([a-zA-Z0-9_-]+)=")
        rules.append((param_re, param_fmt))

        # JSON keys
        json_fmt = QTextCharFormat()
        json_fmt.setForeground(QColor("#79c0ff"))
        json_key_re = QRegularExpression(r'"[a-zA-Z0-9_-]+"\s*:')
        rules.append((json_key_re, json_fmt))

        # JSON strings
        json_str_fmt = QTextCharFormat()
        json_str_fmt.setForeground(QColor("#a5d6ff"))
        json_str_re = QRegularExpression(r'"[^"]*"')
        rules.append((json_str_re, json_str_fmt))

        return rules

    def highlightBlock(self, text):
        for pattern, fmt in self._rules:
            it = pattern.globalMatch(text)
            while it.hasNext():
                match = it.next()
                start = match.capturedStart()
                length = match.capturedLength()
                self.setFormat(start, length, fmt)
