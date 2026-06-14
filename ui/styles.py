"""
SwiftProxy Security Suite - Professional Dark Theme Styles
"""

MAIN_STYLESHEET = """
/* ══════════════ Global ══════════════ */
QMainWindow {
    background-color: #0d1117;
}

QWidget {
    color: #c9d1d9;
    font-family: 'Segoe UI', 'Consolas', monospace;
    font-size: 13px;
}

/* ══════════════ Tab Widget ══════════════ */
QTabWidget::pane {
    border: 1px solid #21262d;
    background: #0d1117;
    border-radius: 4px;
}

QTabBar::tab {
    background: #161b22;
    color: #8b949e;
    padding: 10px 22px;
    border: 1px solid #21262d;
    border-bottom: none;
    margin-right: 2px;
    font-weight: 600;
    font-size: 12px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}

QTabBar::tab:selected {
    background: #0d1117;
    color: #ff7b00;
    border-bottom: 2px solid #ff7b00;
}

QTabBar::tab:hover:!selected {
    background: #1c2333;
    color: #e6edf3;
}

/* ══════════════ Table Widget ══════════════ */
QTableWidget {
    background-color: #0d1117;
    alternate-background-color: #161b22;
    gridline-color: #21262d;
    border: 1px solid #21262d;
    border-radius: 4px;
    selection-background-color: #1f3a5f;
    selection-color: #e6edf3;
    font-size: 12px;
}

QTableWidget::item {
    padding: 4px 8px;
    border-bottom: 1px solid #21262d;
}

QTableWidget::item:hover {
    background-color: #1c2333;
}

QHeaderView::section {
    background-color: #161b22;
    color: #ff7b00;
    border: 1px solid #21262d;
    padding: 6px 10px;
    font-weight: bold;
    font-size: 12px;
}

/* ══════════════ Text Edit ══════════════ */
QTextEdit, QPlainTextEdit {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #21262d;
    border-radius: 4px;
    padding: 8px;
    font-family: 'Cascadia Code', 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    selection-background-color: #1f3a5f;
}

/* ══════════════ Buttons ══════════════ */
QPushButton {
    background-color: #21262d;
    color: #c9d1d9;
    border: 1px solid #30363d;
    padding: 8px 18px;
    border-radius: 6px;
    font-weight: 600;
    font-size: 12px;
}

QPushButton:hover {
    background-color: #30363d;
    border-color: #8b949e;
    color: #e6edf3;
}

QPushButton:pressed {
    background-color: #0d1117;
}

QPushButton#sendBtn {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff7b00, stop:1 #ff9500);
    color: #0d1117;
    border: none;
    font-size: 14px;
    font-weight: bold;
    padding: 10px 30px;
    border-radius: 6px;
}

QPushButton#sendBtn:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff9500, stop:1 #ffb000);
}

QPushButton#dangerBtn {
    background-color: #da3633;
    color: white;
    border: none;
}

QPushButton#dangerBtn:hover {
    background-color: #f85149;
}

QPushButton#successBtn {
    background-color: #238636;
    color: white;
    border: none;
}

QPushButton#successBtn:hover {
    background-color: #2ea043;
}

/* ══════════════ Combo Box ══════════════ */
QComboBox {
    background-color: #161b22;
    color: #c9d1d9;
    border: 1px solid #30363d;
    padding: 6px 12px;
    border-radius: 6px;
    min-width: 150px;
}

QComboBox:hover {
    border-color: #ff7b00;
}

QComboBox::drop-down {
    border: none;
    width: 30px;
}

QComboBox QAbstractItemView {
    background-color: #161b22;
    color: #c9d1d9;
    border: 1px solid #30363d;
    selection-background-color: #1f3a5f;
}

/* ══════════════ Line Edit ══════════════ */
QLineEdit {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #30363d;
    padding: 8px 12px;
    border-radius: 6px;
    font-size: 13px;
}

QLineEdit:focus {
    border-color: #ff7b00;
}

/* ══════════════ Labels ══════════════ */
QLabel {
    color: #8b949e;
    font-size: 12px;
}

QLabel#sectionTitle {
    color: #ff7b00;
    font-size: 14px;
    font-weight: bold;
    padding: 4px 0;
}

QLabel#statusOk {
    color: #3fb950;
    font-weight: bold;
}

QLabel#statusError {
    color: #f85149;
    font-weight: bold;
}

/* ══════════════ Splitter ══════════════ */
QSplitter::handle {
    background-color: #21262d;
}

QSplitter::handle:horizontal {
    width: 2px;
}

QSplitter::handle:vertical {
    height: 2px;
}

/* ══════════════ Progress Bar ══════════════ */
QProgressBar {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 4px;
    text-align: center;
    color: #e6edf3;
    font-weight: bold;
    height: 22px;
}

QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff7b00, stop:1 #ff9500);
    border-radius: 3px;
}

/* ══════════════ Scroll Bar ══════════════ */
QScrollBar:vertical {
    background: #0d1117;
    width: 10px;
    border: none;
}

QScrollBar::handle:vertical {
    background: #30363d;
    border-radius: 5px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background: #484f58;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}

QScrollBar:horizontal {
    background: #0d1117;
    height: 10px;
    border: none;
}

QScrollBar::handle:horizontal {
    background: #30363d;
    border-radius: 5px;
    min-width: 30px;
}

QScrollBar::handle:horizontal:hover {
    background: #484f58;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0;
}

/* ══════════════ Group Box ══════════════ */
QGroupBox {
    border: 1px solid #21262d;
    border-radius: 6px;
    margin-top: 12px;
    padding-top: 16px;
    font-weight: bold;
    color: #ff7b00;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}

/* ══════════════ Check Box ══════════════ */
QCheckBox {
    spacing: 8px;
    color: #c9d1d9;
}

QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 2px solid #30363d;
    border-radius: 3px;
    background-color: #0d1117;
}

QCheckBox::indicator:checked {
    background-color: #ff7b00;
    border-color: #ff7b00;
}

/* ══════════════ Spin Box ══════════════ */
QSpinBox {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #30363d;
    padding: 4px 8px;
    border-radius: 4px;
}

/* ══════════════ Status Bar ══════════════ */
QStatusBar {
    background-color: #161b22;
    color: #8b949e;
    border-top: 1px solid #21262d;
    font-size: 11px;
}

/* ══════════════ Menu Bar ══════════════ */
QMenuBar {
    background-color: #161b22;
    color: #c9d1d9;
    border-bottom: 1px solid #21262d;
}

QMenuBar::item:selected {
    background-color: #21262d;
}

QMenu {
    background-color: #161b22;
    color: #c9d1d9;
    border: 1px solid #30363d;
}

QMenu::item:selected {
    background-color: #1f3a5f;
}
"""
