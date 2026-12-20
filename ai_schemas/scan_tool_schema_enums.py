"""
CloudixsAI Proxy Suite - Shared Enumerations & Type Definitions
Centralized enums for severity levels, confidence ratings, and vulnerability types.
"""

from enum import Enum


class SeverityLevel(str, Enum):
    """Security vulnerability severity levels."""

    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @classmethod
    def values(cls):
        return [e.value for e in cls]

    @classmethod
    def from_priority(cls, priority: int) -> "SeverityLevel":
        """Get severity from numeric priority (1-5)."""
        mapping = {
            1: cls.INFO,
            2: cls.LOW,
            3: cls.MEDIUM,
            4: cls.HIGH,
            5: cls.CRITICAL,
        }
        return mapping.get(priority, cls.MEDIUM)


class ConfidenceLevel(str, Enum):
    """Confidence ratings for vulnerability findings."""

    CERTAIN = "Certain"
    FIRM = "Firm"
    TENTATIVE = "Tentative"

    @classmethod
    def values(cls):
        return [e.value for e in cls]


class VulnerabilityType(str, Enum):
    """Types of vulnerabilities the scanner can detect."""

    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting"
    RCE = "Remote Code Execution"
    LFI = "Local File Inclusion"
    SSTI = "Server-Side Template Injection"
    OPEN_REDIRECT = "Open Redirect"
    CRLF_INJECTION = "CRLF Injection"
    CSRF = "Cross-Site Request Forgery"
    SSRF = "Server-Side Request Forgery"
    IDOR = "Insecure Direct Object Reference"
    INFO_DISCLOSURE = "Information Disclosure"
    HEADER_MISSING = "Missing Security Header"
    MISCONFIGURATION = "Security Misconfiguration"

    @classmethod
    def values(cls):
        return [e.value for e in cls]


class ScanSource(str, Enum):
    """Source of the scan finding."""

    PASSIVE = "Passive"
    ACTIVE = "Active"
    MANUAL = "Manual"
    AI = "AI"


class ScanStatus(str, Enum):
    """Status of a scan operation."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ProxyInterceptType(str, Enum):
    """Types of proxy interception."""

    REQUEST = "request"
    RESPONSE = "response"


class InjectionPoint(str, Enum):
    """HTTP injection point locations."""

    QUERY = "Query"
    BODY = "Body"
    HEADER = "Header"
    PATH = "Path"
    COOKIE = "Cookie"


class SSLVerificationMode(str, Enum):
    """SSL verification modes."""

    FULL = "full"
    DISABLED = "disabled"


class WhitelistRuleType(str, Enum):
    """Types of proxy whitelist rules."""

    DOMAIN = "Domain"
    SUBDOMAIN = "Subdomain"
    PATH = "Path"
    EXTENSION = "Extension"


class SessionRuleTarget(str, Enum):
    """Target locations for session rule injection."""

    HEADER = "Header"
    BODY = "Body"
    QUERY = "Query"


class ReportFormat(str, Enum):
    """Output report formats."""

    JSON = "json"
    SARIF = "sarif"
    HTML = "html"
    TEXT = "text"
