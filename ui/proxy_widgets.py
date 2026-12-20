"""Shared proxy widgets and decoder helpers."""

import base64
import codecs
import gzip
import html
import re
import urllib.parse
import zlib

from PyQt6.QtCore import QRegularExpression
from PyQt6.QtGui import QAction, QColor, QSyntaxHighlighter, QTextCharFormat
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QTextEdit,
    QVBoxLayout,
)

from core.i18n import _


class PayloadHighlighter(QSyntaxHighlighter):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rules = []

        b64_format = QTextCharFormat()
        b64_format.setForeground(QColor("#d2a8ff"))
        self.rules.append(
            (
                QRegularExpression(
                    r"\b(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b"
                ),
                b64_format,
            )
        )

        url_format = QTextCharFormat()
        url_format.setForeground(QColor("#79c0ff"))
        self.rules.append((QRegularExpression(r"(?:%[0-9a-fA-F]{2})+"), url_format))

        hash_format = QTextCharFormat()
        hash_format.setForeground(QColor("#ff7b72"))
        self.rules.append((QRegularExpression(r"\b[a-fA-F0-9]{32}\b"), hash_format))

        jwt_format = QTextCharFormat()
        jwt_format.setForeground(QColor("#a5d6ff"))
        self.rules.append(
            (
                QRegularExpression(
                    r"\beyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\b"
                ),
                jwt_format,
            )
        )

    def highlightBlock(self, text):
        for pattern, fmt in self.rules:
            iterator = pattern.globalMatch(text)
            while iterator.hasNext():
                match = iterator.next()
                if match.capturedLength() > 5:
                    self.setFormat(match.capturedStart(), match.capturedLength(), fmt)


class SmartDecoderDialog(QDialog):
    def __init__(self, text, parent=None):
        super().__init__(parent)
        self.setWindowTitle(_("Smart Decoder / Encoder"))
        self.setMinimumSize(800, 600)
        self.original_text = text

        layout = QVBoxLayout(self)

        enc_layout = QHBoxLayout()
        enc_layout.addWidget(QLabel(_("Encoding Method:")))
        self.combo_encoding = QComboBox()
        self.combo_encoding.addItems(
            [
                _("Auto-Detect"),
                _("Base64"),
                _("Base64 URL-Safe"),
                _("URL Encoded"),
                _("Unicode Escape (Arabic/UTF-8)"),
                _("Hex"),
                _("HTML Entity"),
                _("Base32"),
                _("ROT13"),
                _("Gzip (Base64)"),
                _("Deflate (Base64)"),
                _("Plain Text (None)"),
            ]
        )
        enc_layout.addWidget(self.combo_encoding)
        enc_layout.addStretch()
        layout.addLayout(enc_layout)

        layout.addWidget(QLabel(_("Original Encoded Text:")))
        self.original_edit = QTextEdit(text)
        self.original_edit.setReadOnly(True)
        self.original_edit.setMaximumHeight(100)
        layout.addWidget(self.original_edit)

        layout.addWidget(QLabel(_("Decoded Plain Text (Edit Here):")))
        self.plain_edit = QTextEdit()
        font = self.plain_edit.font()
        font.setPointSize(11)
        self.plain_edit.setFont(font)
        layout.addWidget(self.plain_edit)

        layout.addWidget(QLabel(_("Re-Encoded Text:")))
        self.reencoded_edit = QTextEdit()
        self.reencoded_edit.setReadOnly(True)
        self.reencoded_edit.setMaximumHeight(100)
        layout.addWidget(self.reencoded_edit)

        self.encoding_type = "Plain Text (None)"
        try:
            if r"\u" in text and len(text) > 4:
                self.encoding_type = "Unicode Escape (Arabic/UTF-8)"
            elif (
                re.match(
                    r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$",
                    text,
                )
                and len(text) > 10
                and r"\u" not in text
            ):
                self.encoding_type = "Base64"
            elif "%" in text:
                self.encoding_type = "URL Encoded"
            elif (
                re.match(r"^[a-fA-F0-9]+$", text)
                and len(text) % 2 == 0
                and len(text) > 4
            ):
                self.encoding_type = "Hex"
            elif "&" in text and ";" in text:
                self.encoding_type = "HTML Entity"
        except Exception:
            pass

        self.combo_encoding.setCurrentText(self.encoding_type)
        self.combo_encoding.currentTextChanged.connect(self._on_encoding_changed)
        self.plain_edit.textChanged.connect(self._reencode)
        self._on_encoding_changed(self.encoding_type)

        btn_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btn_box.accepted.connect(self.accept)
        btn_box.rejected.connect(self.reject)
        layout.addWidget(btn_box)

    def _on_encoding_changed(self, enc_type):
        self.encoding_type = enc_type
        text = self.original_text
        plain = text
        try:
            if enc_type == "Base64":
                plain = base64.b64decode(text).decode("utf-8", errors="replace")
            elif enc_type == "Base64 URL-Safe":
                b64_str = text.replace("-", "+").replace("_", "/")
                b64_str += "=" * (-len(b64_str) % 4)
                plain = base64.b64decode(b64_str).decode("utf-8", errors="replace")
            elif enc_type == "URL Encoded":
                plain = urllib.parse.unquote(text)
            elif enc_type == "Unicode Escape (Arabic/UTF-8)":
                plain = re.sub(
                    r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text
                )
            elif enc_type == "Hex":
                plain = bytes.fromhex(text).decode("utf-8", errors="replace")
            elif enc_type == "HTML Entity":
                plain = html.unescape(text)
            elif enc_type == "Base32":
                plain = base64.b32decode(text).decode("utf-8", errors="replace")
            elif enc_type == "ROT13":
                plain = codecs.encode(text, "rot_13")
            elif enc_type == "Gzip (Base64)":
                plain = gzip.decompress(base64.b64decode(text)).decode(
                    "utf-8", errors="replace"
                )
            elif enc_type == "Deflate (Base64)":
                plain = zlib.decompress(base64.b64decode(text)).decode(
                    "utf-8", errors="replace"
                )
        except Exception as exc:
            plain = f"[Error decoding: {exc!s}]\n\n{text}"

        self.plain_edit.blockSignals(True)
        self.plain_edit.setPlainText(plain)
        self.plain_edit.blockSignals(False)
        self._reencode()

    def _reencode(self):
        plain = self.plain_edit.toPlainText()
        encoded = plain
        try:
            if self.encoding_type == "Base64":
                encoded = base64.b64encode(plain.encode("utf-8")).decode("utf-8")
            elif self.encoding_type == "Base64 URL-Safe":
                encoded = (
                    base64.urlsafe_b64encode(plain.encode("utf-8"))
                    .decode("utf-8")
                    .rstrip("=")
                )
            elif self.encoding_type == "URL Encoded":
                encoded = urllib.parse.quote(plain)
            elif self.encoding_type == "Unicode Escape (Arabic/UTF-8)":
                encoded = "".join(
                    c if ord(c) < 128 else f"\\u{ord(c):04x}" for c in plain
                )
            elif self.encoding_type == "Hex":
                encoded = plain.encode("utf-8").hex()
            elif self.encoding_type == "HTML Entity":
                encoded = html.escape(plain)
            elif self.encoding_type == "Base32":
                encoded = base64.b32encode(plain.encode("utf-8")).decode("utf-8")
            elif self.encoding_type == "ROT13":
                encoded = codecs.encode(plain, "rot_13")
            elif self.encoding_type == "Gzip (Base64)":
                encoded = base64.b64encode(gzip.compress(plain.encode("utf-8"))).decode(
                    "utf-8"
                )
            elif self.encoding_type == "Deflate (Base64)":
                encoded = base64.b64encode(zlib.compress(plain.encode("utf-8"))).decode(
                    "utf-8"
                )
        except Exception:
            pass
        self.reencoded_edit.setPlainText(encoded)

    def get_result(self):
        return self.reencoded_edit.toPlainText()


class HTTPRequestHighlighter(QSyntaxHighlighter):
    """Syntax highlighter for raw HTTP request/response text.

    Highlights HTTP methods, versions, status codes, headers, JSON bodies,
    and comments using a GitHub Dark-compatible color scheme.
    """

    # GitHub Dark colors
    COLOR_METHOD = "#ff7b00"  # orange
    COLOR_HTTP_VER = "#58a6ff"  # blue
    HEADER_NAME = "#bc8cff"  # purple
    STATUS_2XX = "#3fb950"  # green
    STATUS_3XX = "#d29922"  # yellow
    STATUS_4XX = "#f85149"  # red
    STATUS_5XX = "#da3633"  # dark red
    JSON_STRING = "#a5d6ff"  # light blue
    JSON_KEY = "#7ee787"  # green
    JSON_NUMBER = "#79c0ff"  # blue
    JSON_BOOL = "#ff7b72"  # red
    COLOR_COMMENT = "#8b949e"  # gray

    def __init__(self, parent=None):
        super().__init__(parent)

        self.fmt_method = self._make_format(self.COLOR_METHOD)
        self.fmt_http_ver = self._make_format(self.COLOR_HTTP_VER)
        self.fmt_header = self._make_format(self.HEADER_NAME)
        self.fmt_status_2xx = self._make_format(self.STATUS_2XX)
        self.fmt_status_3xx = self._make_format(self.STATUS_3XX)
        self.fmt_status_4xx = self._make_format(self.STATUS_4XX)
        self.fmt_status_5xx = self._make_format(self.STATUS_5XX)
        self.fmt_json_string = self._make_format(self.JSON_STRING)
        self.fmt_json_key = self._make_format(self.JSON_KEY)
        self.fmt_json_number = self._make_format(self.JSON_NUMBER)
        self.fmt_json_bool = self._make_format(self.JSON_BOOL)
        self.fmt_comment = self._make_format(self.COLOR_COMMENT)

        self._in_json_body = False

    @staticmethod
    def _make_format(color_hex):
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(color_hex))
        return fmt

    def highlightBlock(self, text):
        line = text.rstrip("\n")
        stripped = line.strip()

        # Comment lines (starting with #)
        if stripped.startswith("#"):
            self.setFormat(0, len(text), self.fmt_comment)
            return

        # HTTP request line: METHOD /path HTTP/x.x
        request_match = QRegularExpression(
            r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+"
        ).match(line)
        if request_match.hasMatch():
            # Actually find the method word length
            method_m = re.match(
                r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)", line
            )
            if method_m:
                self.setFormat(0, method_m.end(), self.fmt_method)
            # HTTP version
            ver_m = re.search(r"(HTTP/\d(?:\.\d)?)", line)
            if ver_m:
                self.setFormat(
                    ver_m.start(), ver_m.end() - ver_m.start(), self.fmt_http_ver
                )
            self._in_json_body = False
            return

        # HTTP response line: HTTP/x.x STATUS_CODE ...
        resp_match = re.match(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})\b", line)
        if resp_match:
            ver_start = resp_match.start(1)
            ver_end = resp_match.end(1)
            self.setFormat(ver_start, ver_end - ver_start, self.fmt_http_ver)
            status_start = resp_match.start(2)
            status_len = resp_match.end(2) - status_start
            status_code = resp_match.group(2)
            if status_code.startswith("2"):
                fmt = self.fmt_status_2xx
            elif status_code.startswith("3"):
                fmt = self.fmt_status_3xx
            elif status_code.startswith("4"):
                fmt = self.fmt_status_4xx
            else:
                fmt = self.fmt_status_5xx
            self.setFormat(status_start, status_len, fmt)
            self._in_json_body = False
            return

        # Header line: Name: value
        header_match = re.match(r"^([A-Za-z][A-Za-z0-9-]*):", line)
        if (
            header_match
            and not stripped.startswith(" ")
            and not stripped.startswith("\t")
        ):
            self.setFormat(0, header_match.end(1), self.fmt_header)
            self._in_json_body = False
            return

        # Blank line — everything after is the body
        if stripped == "":
            self._in_json_body = False
            return

        # Body — detect JSON and highlight
        if self._looks_like_json(line):
            self._in_json_body = True
            self._highlight_json_line(line)
        elif self._in_json_body:
            self._highlight_json_line(line)

    def _looks_like_json(self, text):
        stripped = text.strip()
        return (
            stripped.startswith("{")
            or stripped.startswith("[")
            or re.match(r'^"[^"]*"\s*:', stripped) is not None
            or re.match(r"^[\[\]{},\s]*$", stripped) is not None
            and stripped
        )

    def _highlight_json_line(self, text):
        # JSON keys: "key":
        key_re = QRegularExpression(r'"([^"\\]*(?:\\.[^"\\]*)*)"\s*:')
        iterator = key_re.globalMatch(text)
        while iterator.hasNext():
            match = iterator.next()
            # Highlight the key part (including quotes)
            colon_pos = text.index(":", match.capturedStart())
            key_end = colon_pos
            # Walk back from colon to find closing quote of key
            for i in range(colon_pos - 1, match.capturedStart(), -1):
                if text[i] == '"' and (i == 0 or text[i - 1] != "\\"):
                    key_end = i + 1
                    break
            self.setFormat(
                match.capturedStart(),
                key_end - match.capturedStart(),
                self.fmt_json_key,
            )

        # JSON strings (not keys): standalone "value" not followed by :
        str_re = QRegularExpression(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
        str_iter = str_re.globalMatch(text)
        while str_iter.hasNext():
            match = str_iter.next()
            # Check if this is a key (followed by optional whitespace and colon)
            after = text[match.capturedEnd() :].lstrip()
            if after.startswith(":"):
                continue  # already highlighted as key
            self.setFormat(
                match.capturedStart(), match.capturedLength(), self.fmt_json_string
            )

        # JSON numbers
        num_re = QRegularExpression(r'(?<!")\b(-?\d+\.?\d*(?:[eE][+-]?\d+)?)\b')
        num_iter = num_re.globalMatch(text)
        while num_iter.hasNext():
            match = num_iter.next()
            # Avoid matching inside quoted strings
            before = text[: match.capturedStart()]
            quote_count = before.count('"') - before.count('\\"')
            if quote_count % 2 != 0:
                continue  # inside a string
            self.setFormat(
                match.capturedStart(), match.capturedLength(), self.fmt_json_number
            )

        # JSON booleans and null
        bool_re = QRegularExpression(r"\b(true|false|null)\b")
        bool_iter = bool_re.globalMatch(text)
        while bool_iter.hasNext():
            match = bool_iter.next()
            before = text[: match.capturedStart()]
            quote_count = before.count('"') - before.count('\\"')
            if quote_count % 2 != 0:
                continue
            self.setFormat(
                match.capturedStart(), match.capturedLength(), self.fmt_json_bool
            )


class SmartTextEdit(QTextEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.highlighter = PayloadHighlighter(self.document())
        self._highlighter_mode = "auto"

    def set_highlighter_mode(self, mode):
        """Switch the active syntax highlighter.

        Args:
            mode: "auto" for PayloadHighlighter (encoded patterns),
                  "http" for HTTPRequestHighlighter (raw HTTP).
        """
        if mode == self._highlighter_mode:
            return
        self._highlighter_mode = mode
        # Delete the old highlighter — PyQt will garbage-collect it
        if hasattr(self, "highlighter") and self.highlighter is not None:
            self.highlighter.setDocument(None)
            self.highlighter.deleteLater()

        if mode == "http":
            self.highlighter = HTTPRequestHighlighter(self.document())
        else:
            self.highlighter = PayloadHighlighter(self.document())

    def contextMenuEvent(self, event):
        menu = self.createStandardContextMenu()
        cursor = self.textCursor()
        if cursor.hasSelection():
            menu.addSeparator()
            decode_action = QAction(_("Smart Decode / Edit Selected..."), self)
            decode_action.triggered.connect(self._open_decoder)
            menu.addAction(decode_action)

        menu.addSeparator()
        decode_all_action = QAction(_("View and Edit Arabic Texts (Full Decode)"), self)
        decode_all_action.triggered.connect(self._open_decoder_all)
        menu.addAction(decode_all_action)
        menu.exec(event.globalPos())

    def mouseDoubleClickEvent(self, event):
        super().mouseDoubleClickEvent(event)
        cursor = self.textCursor()
        if cursor.hasSelection():
            self._open_decoder()

    def _open_decoder(self):
        cursor = self.textCursor()
        if not cursor.hasSelection():
            return
        selected_text = cursor.selectedText().replace("\u2029", "\n")
        dialog = SmartDecoderDialog(selected_text, self)
        if dialog.exec() == QDialog.DialogCode.Accepted and not self.isReadOnly():
            cursor.insertText(dialog.get_result())

    def _open_decoder_all(self):
        dialog = SmartDecoderDialog(self.toPlainText(), self)
        dialog.combo_encoding.setCurrentText("Unicode Escape (Arabic/UTF-8)")
        if dialog.exec() == QDialog.DialogCode.Accepted and not self.isReadOnly():
            self.setPlainText(dialog.get_result())
