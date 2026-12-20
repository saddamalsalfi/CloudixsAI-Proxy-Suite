"""
CloudixsAI Proxy Suite
Professional Web Application Security Testing Platform

Usage:
    python main.py

WARNING: This tool is intended for authorized security testing only.
Unauthorized access to computer systems is illegal.
"""

import argparse
import os
import sys

from core.__about__ import __app_name__, __version__
from core.logging_utils import configure_logging, get_logger

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

configure_logging()
logger = get_logger("main")

# ╔══════════════════════════════════════════════════════════════╗
# ║  CRITICAL: QtWebEngine MUST be imported BEFORE QApplication ║
# ╚══════════════════════════════════════════════════════════════╝
try:
    from PyQt6.QtWebEngineCore import QWebEnginePage  # noqa: F401
    from PyQt6.QtWebEngineWidgets import QWebEngineView  # noqa: F401

    WEBENGINE_READY = True
except ImportError:
    WEBENGINE_READY = False
    logger.warning("PyQt6-WebEngine not found. Browser tab will be disabled.")
    logger.warning("Install with: pip install PyQt6-WebEngine")

from PyQt6.QtCore import Qt, QTimer  # noqa: E402
from PyQt6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPixmap  # noqa: E402
from PyQt6.QtWidgets import QApplication, QSplashScreen  # noqa: E402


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
    painter.drawText(
        pixmap.rect().adjusted(0, 60, 0, -100),
        Qt.AlignmentFlag.AlignHCenter,
        "CloudixsAI",
    )

    # Subtitle
    painter.setPen(QColor("#8b949e"))
    font = QFont("Segoe UI", 14)
    painter.setFont(font)
    painter.drawText(
        pixmap.rect().adjusted(0, 110, 0, -80),
        Qt.AlignmentFlag.AlignHCenter,
        "Proxy Suite",
    )

    # Version
    painter.setPen(QColor("#484f58"))
    font = QFont("Segoe UI", 11)
    painter.setFont(font)
    painter.drawText(
        pixmap.rect().adjusted(0, 160, 0, -60),
        Qt.AlignmentFlag.AlignHCenter,
        f"v{__version__}",
    )

    # Loading text
    painter.setPen(QColor("#8b949e"))
    font = QFont("Segoe UI", 10)
    painter.setFont(font)
    status = (
        "Loading browser engine..."
        if WEBENGINE_READY
        else "Loading (no browser engine)..."
    )
    painter.drawText(
        pixmap.rect().adjusted(0, 250, 0, -30), Qt.AlignmentFlag.AlignHCenter, status
    )

    # Warning
    painter.setPen(QColor("#484f58"))
    font = QFont("Segoe UI", 9)
    painter.setFont(font)
    painter.drawText(
        pixmap.rect().adjusted(0, 300, 0, -10),
        Qt.AlignmentFlag.AlignHCenter,
        "For authorized security testing only",
    )

    # Bottom accent
    painter.setBrush(gradient)
    painter.drawRect(0, 346, 600, 4)

    painter.end()
    return pixmap


def run_gui():
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)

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


def main():
    parser = argparse.ArgumentParser(description="CloudixsAI Proxy Suite CLI")
    parser.add_argument(
        "--version", action="version", version=f"{__app_name__} {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # GUI Mode
    subparsers.add_parser("gui", help="Launch Graphical User Interface")

    # Scan Mode
    parser_scan = subparsers.add_parser("scan", help="Run active vulnerability scanner")
    parser_scan.add_argument("--target", required=True, help="Target URL")
    parser_scan.add_argument("--config", help="Path to config.json")
    parser_scan.add_argument(
        "--report-format",
        choices=["json", "sarif"],
        default="sarif",
        help="Report format",
    )
    parser_scan.add_argument("--out", default="report.sarif", help="Output report path")

    # Recon Mode
    parser_recon = subparsers.add_parser("recon", help="Run reconnaissance on a target")
    parser_recon.add_argument(
        "--target", required=True, help="Target domain (e.g., example.com)"
    )

    # Proxy Mode
    parser_proxy = subparsers.add_parser("proxy", help="Run intercepting proxy")
    parser_proxy.add_argument(
        "--port", type=int, default=8080, help="Proxy listener port"
    )

    # Decoder Mode
    parser_decoder = subparsers.add_parser("decoder", help="Encode/Decode text")
    parser_decoder.add_argument("--text", required=True, help="Text to decode/encode")
    parser_decoder.add_argument(
        "--encoding", default="smart", help="Encoding type or 'smart' for auto-detect"
    )

    # Intruder Mode
    parser_intruder = subparsers.add_parser("intruder", help="Fuzz endpoints")
    parser_intruder.add_argument(
        "--request-file",
        required=True,
        help="File containing raw HTTP request with § injection points",
    )
    parser_intruder.add_argument(
        "--wordlist", required=True, help="Path to wordlist file"
    )

    args = parser.parse_args()

    if not args.command or args.command == "gui":
        run_gui()
    else:
        try:
            from core.cli_runner import CLIRunner

            runner = CLIRunner(args)
            runner.run()
        except Exception:
            logger.exception("Fatal error during CLI execution")
            sys.exit(2)


if __name__ == "__main__":
    main()
