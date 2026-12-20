"""
CloudixsAI Proxy - Custom Scanner Widgets
Reusable UI widgets for the scanner tab.
"""

from PyQt6.QtWidgets import (
    QLabel, QPushButton, QWidget, QVBoxLayout, QHBoxLayout, QFrame,
)
from PyQt6.QtCore import QPropertyAnimation, QEasingCurve, pyqtProperty
from PyQt6.QtCore import Qt
from ui.scanner_theme import ScannerTheme


class SeverityBadge(QLabel):
    """Colored severity badge widget."""
    
    def __init__(self, text, severity="Info", parent=None):
        super().__init__(text, parent)
        self._severity = severity
        self.setFixedHeight(24)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._update_style()
    
    def _update_style(self):
        bg = ScannerTheme.severity_color(self._severity)
        self.setStyleSheet(f"""
            QLabel {{
                background: {bg}22;
                color: {bg};
                border: 1px solid {bg}44;
                border-radius: 4px;
                padding: 2px 10px;
                font-weight: bold;
                font-size: 11px;
            }}
        """)


class AnimatedButton(QPushButton):
    """Button with hover glow animation."""
    
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self._glow = 0
        self._animation = QPropertyAnimation(self, b"glow")
        self._animation.setDuration(300)
        self._animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        
    def get_glow(self):
        return self._glow
    
    def set_glow(self, val):
        self._glow = val
        self.update()
    
    glow = pyqtProperty(float, get_glow, set_glow)
    
    def enterEvent(self, event):
        self._animation.setStartValue(0)
        self._animation.setEndValue(1)
        self._animation.start()
        super().enterEvent(event)
    
    def leaveEvent(self, event):
        self._animation.setStartValue(1)
        self._animation.setEndValue(0)
        self._animation.start()
        super().leaveEvent(event)


class CollapsibleSection(QWidget):
    """Expandable/collapsible section widget."""
    
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self._expanded = True
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        self.toggle_btn = QPushButton(f"  ▼ {title}")
        self.toggle_btn.setStyleSheet(f"""
            QPushButton {{
                background: {ScannerTheme.BG_MID};
                color: {ScannerTheme.BLUE};
                border: 1px solid {ScannerTheme.BORDER};
                border-radius: 4px;
                padding: 8px 12px;
                text-align: left;
                font-weight: bold;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background: {ScannerTheme.BG_LIGHT};
                border-color: {ScannerTheme.BLUE};
            }}
        """)
        self.toggle_btn.clicked.connect(self._toggle)
        layout.addWidget(self.toggle_btn)
        
        self.content = QWidget()
        self.content.setStyleSheet(f"background: {ScannerTheme.BG_DARK};")
        layout.addWidget(self.content)
        
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(4, 4, 4, 4)
    
    def _toggle(self):
        self._expanded = not self._expanded
        self.content.setVisible(self._expanded)
        prefix = "▼" if self._expanded else "▶"
        current_text = self.toggle_btn.text().split(" ", 1)[1] if " " in self.toggle_btn.text() else ""
        self.toggle_btn.setText(f"  {prefix} {current_text}")


def separator():
    """Create a horizontal line separator."""
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setStyleSheet(f"color: {ScannerTheme.BORDER};")
    return line


def separator_vertical():
    """Create a vertical line separator."""
    line = QFrame()
    line.setFrameShape(QFrame.Shape.VLine)
    line.setStyleSheet(f"color: {ScannerTheme.BORDER};")
    line.setFixedWidth(1)
    return line


def quick_btn_style(color):
    """Generate stylesheet for quick-action buttons."""
    return f"""
        QPushButton {{
            background: {color}22;
            color: {color};
            border: 1px solid {color}44;
            border-radius: 4px;
            padding: 6px 12px;
            font-weight: bold;
            font-size: 11px;
        }}
        QPushButton:hover {{
            background: {color}44;
        }}
        QPushButton:disabled {{
            background: {ScannerTheme.BG_DARK};
            color: {ScannerTheme.TEXT_MUTED};
            border-color: {ScannerTheme.BORDER};
        }}
    """