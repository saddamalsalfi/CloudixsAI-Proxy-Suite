"""
CloudixsAI Proxy - Decoder Tab UI
Multi-format encoding/decoding utility.
"""

from PyQt6.QtWidgets import (
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.decoder_engine import DecoderEngine
from core.i18n import _


class DecoderTab(QWidget):
    """Decoder tab - encode/decode text in multiple formats."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        title = QLabel(_("Encoder / Decoder / Hasher"))
        title.setObjectName("sectionTitle")
        layout.addWidget(title)

        # ── Input ──
        input_group = QGroupBox(_("Input"))
        input_layout = QVBoxLayout(input_group)
        self.input_text = QTextEdit()
        self.input_text.setPlaceholderText(_("Enter text to encode/decode/hash..."))
        self.input_text.setMaximumHeight(200)
        input_layout.addWidget(self.input_text)
        layout.addWidget(input_group)

        # ── Controls ──
        ctrl = QHBoxLayout()

        self.encoding_combo = QComboBox()
        self.encoding_combo.addItems(DecoderEngine.get_available_encodings())
        self.encoding_combo.setMinimumWidth(200)
        ctrl.addWidget(self.encoding_combo)

        transform_btn = QPushButton(_("Transform"))
        transform_btn.setObjectName("sendBtn")
        transform_btn.clicked.connect(self._transform)
        ctrl.addWidget(transform_btn)

        smart_btn = QPushButton(_("Smart Decode"))
        smart_btn.setObjectName("successBtn")
        smart_btn.clicked.connect(self._smart_decode)
        ctrl.addWidget(smart_btn)

        clear_btn = QPushButton(_("Clear All"))
        clear_btn.clicked.connect(self._clear)
        ctrl.addWidget(clear_btn)

        swap_btn = QPushButton(_("Output → Input"))
        swap_btn.clicked.connect(self._swap)
        ctrl.addWidget(swap_btn)

        ctrl.addStretch()
        layout.addLayout(ctrl)

        # ── Output ──
        output_group = QGroupBox(_("Output"))
        output_layout = QVBoxLayout(output_group)
        self.output_text = QTextEdit()
        self.output_text.setReadOnly(True)
        self.output_text.setPlaceholderText(_("Result will appear here..."))
        output_layout.addWidget(self.output_text)
        layout.addWidget(output_group)

        # ── Quick Hash Panel ──
        hash_group = QGroupBox(_("Quick Hash Reference"))
        hash_layout = QVBoxLayout(hash_group)
        hash_info = QLabel(
            _(
                "Tip: Use the dropdown to select encoding type.\nAvailable: URL, Base64, HTML, Hex, MD5, SHA1, SHA256, SHA512,\nASCII Hex, Binary, ROT13, JSON Beautify/Minify, Unicode Escape, and more."
            )
        )
        hash_layout.addWidget(hash_info)
        layout.addWidget(hash_group)

    def _transform(self):
        text = self.input_text.toPlainText()
        if not text:
            return
        encoding = self.encoding_combo.currentText()
        result = DecoderEngine.transform(text, encoding)
        self.output_text.setPlainText(result)

    def _smart_decode(self):
        text = self.input_text.toPlainText().strip()
        if not text:
            return
        results = DecoderEngine.smart_decode(text)
        output = ""
        for encoding, decoded in results:
            output += f"[{encoding}]\n{decoded}\n\n"
        self.output_text.setPlainText(output)

    def _clear(self):
        self.input_text.clear()
        self.output_text.clear()

    def _swap(self):
        self.input_text.setPlainText(self.output_text.toPlainText())
        self.output_text.clear()

    def load_text(self, text):
        self.input_text.setPlainText(text)
