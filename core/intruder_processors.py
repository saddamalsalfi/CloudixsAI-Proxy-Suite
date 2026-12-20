"""
CloudixsAI Proxy - Intruder Payload Processors
Encoders, hashers, case transformers, prefix/suffix, etc.
"""

import base64
import hashlib
import re
import urllib.parse


class PayloadProcessor:
    """Base payload processor interface."""

    name = "base"
    description = "Base processor"

    def process(self, payload: str) -> str:
        return payload

    def __repr__(self):
        return f"<{self.name}>"


class RawProcessor(PayloadProcessor):
    name = "Raw"
    description = "No processing"


class URLEncodeProcessor(PayloadProcessor):
    name = "URL Encode All"
    description = "URL-encode all special characters"

    def process(self, payload: str) -> str:
        return urllib.parse.quote(payload, safe="")


class URLEncodeKeyProcessor(PayloadProcessor):
    name = "URL Encode Key Chars"
    description = "URL-encode only key characters"

    def process(self, payload: str) -> str:
        return urllib.parse.quote(payload, safe=" ,./?=&;:")


class URLDecodeProcessor(PayloadProcessor):
    name = "URL Decode"
    description = "URL-decode the payload"

    def process(self, payload: str) -> str:
        return urllib.parse.unquote(payload)


class Base64EncodeProcessor(PayloadProcessor):
    name = "Base64 Encode"
    description = "Base64 encode the payload"

    def process(self, payload: str) -> str:
        return base64.b64encode(payload.encode()).decode()


class Base64DecodeProcessor(PayloadProcessor):
    name = "Base64 Decode"
    description = "Base64 decode the payload (if valid)"

    def process(self, payload: str) -> str:
        try:
            return base64.b64decode(payload).decode()
        except Exception:
            return payload


class DoubleURLEncodeProcessor(PayloadProcessor):
    name = "Double URL Encode"
    description = "URL-encode twice"

    def process(self, payload: str) -> str:
        first = urllib.parse.quote(payload, safe="")
        return urllib.parse.quote(first, safe="")


class HTMLEncodeProcessor(PayloadProcessor):
    name = "HTML Encode"
    description = "HTML entity encode the payload"

    def process(self, payload: str) -> str:
        return "".join(f"&#{ord(c)};" for c in payload)


class HexEncodeProcessor(PayloadProcessor):
    name = "Hex Encode"
    description = "Encode payload as hex bytes"

    def process(self, payload: str) -> str:
        return payload.encode().hex()


class HexDecodeProcessor(PayloadProcessor):
    name = "Hex Decode"
    description = "Decode hex-encoded payload"

    def process(self, payload: str) -> str:
        try:
            return bytes.fromhex(payload).decode(errors="replace")
        except Exception:
            return payload


class UpperCaseProcessor(PayloadProcessor):
    name = "To Upper Case"
    description = "Convert all characters to uppercase"

    def process(self, payload: str) -> str:
        return payload.upper()


class LowerCaseProcessor(PayloadProcessor):
    name = "To Lower Case"
    description = "Convert all characters to lowercase"

    def process(self, payload: str) -> str:
        return payload.lower()


class CapitalizeProcessor(PayloadProcessor):
    name = "Capitalize First"
    description = "Capitalize first character of each word"

    def process(self, payload: str) -> str:
        return payload.title()


class ReverseCaseProcessor(PayloadProcessor):
    name = "Reverse Case"
    description = "Swap upper/lower case"

    def process(self, payload: str) -> str:
        return payload.swapcase()


class MD5HashProcessor(PayloadProcessor):
    name = "MD5 Hash"
    description = "Hash payload with MD5"

    def process(self, payload: str) -> str:
        return hashlib.md5(payload.encode()).hexdigest()


class SHA1HashProcessor(PayloadProcessor):
    name = "SHA-1 Hash"
    description = "Hash payload with SHA-1"

    def process(self, payload: str) -> str:
        return hashlib.sha1(payload.encode()).hexdigest()


class SHA256HashProcessor(PayloadProcessor):
    name = "SHA-256 Hash"
    description = "Hash payload with SHA-256"

    def process(self, payload: str) -> str:
        return hashlib.sha256(payload.encode()).hexdigest()


class SHA512HashProcessor(PayloadProcessor):
    name = "SHA-512 Hash"
    description = "Hash payload with SHA-512"

    def process(self, payload: str) -> str:
        return hashlib.sha512(payload.encode()).hexdigest()


class ReverseProcessor(PayloadProcessor):
    name = "Reverse String"
    description = "Reverse the payload string"

    def process(self, payload: str) -> str:
        return payload[::-1]


class RemoveWhitespaceProcessor(PayloadProcessor):
    name = "Remove Whitespace"
    description = "Remove all whitespace characters"

    def process(self, payload: str) -> str:
        return re.sub(r"\s+", "", payload)


class AddNullByteProcessor(PayloadProcessor):
    name = "Append Null Byte"
    description = "Append a null byte (%00) to the payload"

    def process(self, payload: str) -> str:
        return payload + "\x00"


class UnicodeEscapeProcessor(PayloadProcessor):
    name = "Unicode Escape"
    description = "Encode as unicode escapes (\\uXXXX)"

    def process(self, payload: str) -> str:
        return "".join(f"\\u{ord(c):04x}" for c in payload)


class UnicodeNormalizeProcessor(PayloadProcessor):
    name = "Unicode Normalize"
    description = "Normalize unicode characters"

    def process(self, payload: str) -> str:
        import unicodedata

        return unicodedata.normalize("NFKC", payload)


# Composite processor that chains multiple processors
class CompositeProcessor(PayloadProcessor):
    name = "Custom Chain"
    description = "Chain multiple processors together"

    def __init__(self, processors=None):
        self.processors = processors or []

    def process(self, payload: str) -> str:
        for proc in self.processors:
            payload = proc.process(payload)
        return payload

    def add(self, processor: PayloadProcessor):
        self.processors.append(processor)
        return self

    def __repr__(self):
        return f"<Composite: {' -> '.join(p.name for p in self.processors)}>"


class PrefixSuffixProcessor(PayloadProcessor):
    """Adds prefix and/or suffix to payload."""

    def __init__(self, prefix="", suffix=""):
        super().__init__()
        self._prefix = prefix
        self._suffix = suffix
        self.name = "Prefix/Suffix"
        self.description = f"Add prefix '{prefix}' and suffix '{suffix}'"

    def process(self, payload: str) -> str:
        return f"{self._prefix}{payload}{self._suffix}"


class ReplaceProcessor(PayloadProcessor):
    """Find and replace text in payload."""

    def __init__(self, find="", replace=""):
        super().__init__()
        self._find = find
        self._replace = replace
        self.name = "Find/Replace"
        self.description = f"Replace '{find}' -> '{replace}'"

    def process(self, payload: str) -> str:
        return payload.replace(self._find, self._replace)


# Registry of all built-in processors
BUILTIN_PROCESSORS = [
    RawProcessor(),
    URLEncodeProcessor(),
    URLEncodeKeyProcessor(),
    URLDecodeProcessor(),
    DoubleURLEncodeProcessor(),
    Base64EncodeProcessor(),
    Base64DecodeProcessor(),
    HTMLEncodeProcessor(),
    HexEncodeProcessor(),
    HexDecodeProcessor(),
    UpperCaseProcessor(),
    LowerCaseProcessor(),
    CapitalizeProcessor(),
    ReverseCaseProcessor(),
    MD5HashProcessor(),
    SHA1HashProcessor(),
    SHA256HashProcessor(),
    SHA512HashProcessor(),
    ReverseProcessor(),
    RemoveWhitespaceProcessor(),
    AddNullByteProcessor(),
    UnicodeEscapeProcessor(),
    UnicodeNormalizeProcessor(),
]


def get_processor_by_name(name: str) -> PayloadProcessor:
    """Find a processor by its display name."""
    for p in BUILTIN_PROCESSORS:
        if p.name == name:
            return p
    return RawProcessor()
