"""
CloudixsAI Proxy - Scanner Theme Constants
Unified dark theme colors and utilities for scanner UI.
"""


class ScannerTheme:
    """Unified dark theme colors for scanner UI."""

    BG_DARK = "#0d1117"
    BG_MID = "#161b22"
    BG_LIGHT = "#1c2333"
    BORDER = "#30363d"
    BORDER_LIGHT = "#21262d"
    TEXT_PRIMARY = "#e6edf3"
    TEXT_SECONDARY = "#8b949e"
    TEXT_MUTED = "#484f58"

    # Severity colors
    CRITICAL = "#ff0000"
    HIGH = "#f85149"
    MEDIUM = "#d29922"
    LOW = "#58a6ff"
    INFO = "#8b949e"

    # Accent colors
    ORANGE = "#ff7b00"
    GREEN = "#3fb950"
    BLUE = "#58a6ff"
    PURPLE = "#bc8cff"
    CYAN = "#39d2c0"

    # Gradient helpers
    DANGER_GRADIENT = (
        "qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff0000, stop:1 #f85149)"
    )
    WARNING_GRADIENT = (
        "qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #f85149, stop:1 #ff7b00)"
    )
    SUCCESS_GRADIENT = (
        "qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #3fb950, stop:1 #39d2c0)"
    )
    INFO_GRADIENT = (
        "qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #58a6ff, stop:1 #bc8cff)"
    )

    @classmethod
    def severity_color(cls, severity):
        colors = {
            "Critical": cls.CRITICAL,
            "High": cls.HIGH,
            "Medium": cls.MEDIUM,
            "Low": cls.LOW,
            "Info": cls.INFO,
        }
        return colors.get(severity, cls.TEXT_PRIMARY)

    @classmethod
    def severity_gradient(cls, severity):
        gradients = {
            "Critical": cls.DANGER_GRADIENT,
            "High": cls.WARNING_GRADIENT,
            "Medium": "qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #d29922, stop:1 #ff7b00)",
            "Low": cls.INFO_GRADIENT,
            "Info": "qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #8b949e, stop:1 #484f58)",
        }
        return gradients.get(severity, cls.INFO_GRADIENT)

    @classmethod
    def source_color(cls, source):
        return cls.HIGH if source == "Active" else cls.BLUE
