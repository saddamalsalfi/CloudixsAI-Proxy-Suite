"""
CloudixsAI Proxy Suite - Decoder Engine
Encode/Decode utilities for various formats.
"""

import base64
import hashlib
import html
import urllib.parse
import binascii
import json


class DecoderEngine:
    """Multi-format encoder/decoder utility."""

    ENCODERS = {
        "URL Encode": lambda t: urllib.parse.quote(t, safe=""),
        "URL Decode": lambda t: urllib.parse.unquote(t),
        "Base64 Encode": lambda t: base64.b64encode(t.encode()).decode(),
        "Base64 Decode": lambda t: base64.b64decode(t).decode(
            "utf-8", errors="replace"
        ),
        "HTML Encode": lambda t: html.escape(t),
        "HTML Decode": lambda t: html.unescape(t),
        "Hex Encode": lambda t: binascii.hexlify(t.encode()).decode(),
        "Hex Decode": lambda t: binascii.unhexlify(t).decode("utf-8", errors="replace"),
        "MD5 Hash": lambda t: hashlib.md5(t.encode()).hexdigest(),
        "SHA1 Hash": lambda t: hashlib.sha1(t.encode()).hexdigest(),
        "SHA256 Hash": lambda t: hashlib.sha256(t.encode()).hexdigest(),
        "SHA512 Hash": lambda t: hashlib.sha512(t.encode()).hexdigest(),
        "ASCII Hex": lambda t: " ".join(f"{ord(c):02x}" for c in t),
        "Binary": lambda t: " ".join(f"{ord(c):08b}" for c in t),
        "ROT13": lambda t: t.translate(
            str.maketrans(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
            )
        ),
        "Reverse": lambda t: t[::-1],
        "Lowercase": lambda t: t.lower(),
        "Uppercase": lambda t: t.upper(),
        "Length": lambda t: str(len(t)),
        "JSON Beautify": lambda t: json.dumps(
            json.loads(t), indent=2, ensure_ascii=False
        ),
        "JSON Minify": lambda t: json.dumps(json.loads(t), separators=(",", ":")),
        "Unicode Escape": lambda t: t.encode("unicode_escape").decode("ascii"),
    }

    @classmethod
    def get_available_encodings(cls):
        return list(cls.ENCODERS.keys())

    @classmethod
    def transform(cls, text, encoding_name):
        if encoding_name not in cls.ENCODERS:
            return f"Unknown encoding: {encoding_name}"
        try:
            return cls.ENCODERS[encoding_name](text)
        except Exception as e:
            return f"Error: {str(e)}"

    @classmethod
    def smart_decode(cls, text):
        """Try to auto-detect and decode the input."""
        results = []
        # Try Base64
        try:
            decoded = base64.b64decode(text).decode("utf-8")
            if decoded.isprintable():
                results.append(("Base64", decoded))
        except Exception:
            pass
        # Try URL decode
        try:
            decoded = urllib.parse.unquote(text)
            if decoded != text:
                results.append(("URL Encoded", decoded))
        except Exception:
            pass
        # Try HTML decode
        try:
            decoded = html.unescape(text)
            if decoded != text:
                results.append(("HTML Encoded", decoded))
        except Exception:
            pass
        # Try Hex decode
        try:
            decoded = binascii.unhexlify(text.replace(" ", "")).decode("utf-8")
            if decoded.isprintable():
                results.append(("Hex", decoded))
        except Exception:
            pass
        return results if results else [("Unknown", "Could not detect encoding")]
