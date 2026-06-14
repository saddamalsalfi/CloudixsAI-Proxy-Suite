"""
SwiftProxy Security Suite
Professional Web Application Security Testing Platform

Usage:
    python main.py

WARNING: This tool is intended for authorized security testing only.
Unauthorized access to computer systems is illegal.
"""

import sys
import os
import argparse
from core.logging_utils import configure_logging, get_logger

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

configure_logging()
logger = get_logger("main")

# ╔══════════════════════════════════════════════════════════════╗
# ║  CRITICAL: QtWebEngine MUST be imported BEFORE QApplication ║
# ╚══════════════════════════════════════════════════════════════╝
try:
    from PyQt6.QtWebEngineWidgets import QWebEngineView  # noqa: F401
    from PyQt6.QtWebEngineCore import QWebEnginePage  # noqa: F401
    WEBENGINE_READY = True
except ImportError:
    WEBENGINE_READY = False
    logger.warning("PyQt6-WebEngine not found. Browser tab will be disabled.")
    logger.warning("Install with: pip install PyQt6-WebEngine")

from PyQt6.QtWidgets import QApplication, QSplashScreen
from PyQt6.QtGui import QPixmap, QFont, QPainter, QColor, QLinearGradient
from PyQt6.QtCore import Qt, QTimer


def create_splash():
    """Create a professional splash screen."""
    pixmap = QPixmap(600, 350)
    pixmap.fill(QColor("#0d1117"))

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    # Background gradient accent
    gradient = QLinearGradient(0, 0, 600, 0)
    gradient.setColorAt(0, QColor("#ff7b00"))
    gradient.setColorAt(1, QColor("#ff9500"))
    painter.setBrush(gradient)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRect(0, 0, 600, 4)

    # Title
    painter.setPen(QColor("#ff7b00"))
    font = QFont("Segoe UI", 28, QFont.Weight.Bold)
    painter.setFont(font)
    painter.drawText(pixmap.rect().adjusted(0, 60, 0, -100),
                     Qt.AlignmentFlag.AlignHCenter, "SwiftProxy")

    # Subtitle
    painter.setPen(QColor("#8b949e"))
    font = QFont("Segoe UI", 14)
    painter.setFont(font)
    painter.drawText(pixmap.rect().adjusted(0, 110, 0, -80),
                     Qt.AlignmentFlag.AlignHCenter, "Security Suite")

    # Version
    painter.setPen(QColor("#484f58"))
    font = QFont("Segoe UI", 11)
    painter.setFont(font)
    painter.drawText(pixmap.rect().adjusted(0, 160, 0, -60),
                     Qt.AlignmentFlag.AlignHCenter, "v1.0.0")

    # Loading text
    painter.setPen(QColor("#8b949e"))
    font = QFont("Segoe UI", 10)
    painter.setFont(font)
    status = "Loading browser engine..." if WEBENGINE_READY else "Loading (no browser engine)..."
    painter.drawText(pixmap.rect().adjusted(0, 250, 0, -30),
                     Qt.AlignmentFlag.AlignHCenter, status)

    # Warning
    painter.setPen(QColor("#484f58"))
    font = QFont("Segoe UI", 9)
    painter.setFont(font)
    painter.drawText(pixmap.rect().adjusted(0, 300, 0, -10),
                     Qt.AlignmentFlag.AlignHCenter,
                     "For authorized security testing only")

    # Bottom accent
    painter.setBrush(gradient)
    painter.drawRect(0, 346, 600, 4)

    painter.end()
    return pixmap


def main():
    parser = argparse.ArgumentParser(description="SwiftProxy Security Suite")
    parser.add_argument("--mode", choices=["gui", "headless"], default="gui", help="Execution mode (gui or headless)")
    parser.add_argument("--target", help="Target URL for headless mode")
    parser.add_argument("--config", help="Path to config.json for headless mode")
    parser.add_argument("--report-format", choices=["json", "sarif"], default="sarif", help="Report format (json or sarif)")
    parser.add_argument("--out", default="report.sarif", help="Output report path")
    args = parser.parse_args()

    if args.mode == "headless":
        if not args.target:
            logger.error("--target is required in headless mode.")
            sys.exit(2)
        try:
            from core.cli_runner import CLIRunner
            runner = CLIRunner(args.target, args.config, args.report_format, args.out)
            runner.run()
        except Exception:
            logger.exception("Fatal error during headless execution")
            sys.exit(2)
        return

    app = QApplication(sys.argv)
    app.setApplicationName("SwiftProxy Security Suite")
    app.setApplicationVersion("1.0.0")

    # Set default font
    font = QFont("Segoe UI", 10)
    app.setFont(font)

    # Show splash screen
    splash_pixmap = create_splash()
    splash = QSplashScreen(splash_pixmap)
    splash.show()
    app.processEvents()

    # Import and create main window
    from ui.main_window import MainWindow
    window = MainWindow()

    # Close splash and show main window after a short delay
    def show_main():
        splash.close()
        window.showMaximized()

    QTimer.singleShot(2000, show_main)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
