"""Tests for core/decoder_engine.py"""

from core.decoder_engine import DecoderEngine


class TestDecoderEngineTransform:
    """Test all transform operations."""

    def test_url_encode(self):
        assert DecoderEngine.transform("hello world", "URL Encode") == "hello%20world"

    def test_url_decode(self):
        assert DecoderEngine.transform("hello%20world", "URL Decode") == "hello world"

    def test_base64_encode(self):
        assert DecoderEngine.transform("hello", "Base64 Encode") == "aGVsbG8="

    def test_base64_decode(self):
        assert DecoderEngine.transform("aGVsbG8=", "Base64 Decode") == "hello"

    def test_html_encode(self):
        result = DecoderEngine.transform("<script>alert('xss')</script>", "HTML Encode")
        assert "&lt;script&gt;" in result
        assert "&lt;/script&gt;" in result

    def test_html_decode(self):
        assert DecoderEngine.transform("&lt;div&gt;", "HTML Decode") == "<div>"

    def test_hex_encode(self):
        assert DecoderEngine.transform("AB", "Hex Encode") == "4142"

    def test_hex_decode(self):
        assert DecoderEngine.transform("4142", "Hex Decode") == "AB"

    def test_md5_hash(self):
        assert (
            DecoderEngine.transform("hello", "MD5 Hash")
            == "5d41402abc4b2a76b9719d911017c592"
        )

    def test_sha1_hash(self):
        assert (
            DecoderEngine.transform("hello", "SHA1 Hash")
            == "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
        )

    def test_sha256_hash(self):
        assert (
            DecoderEngine.transform("hello", "SHA256 Hash")
            == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )

    def test_sha512_hash(self):
        result = DecoderEngine.transform("hello", "SHA512 Hash")
        assert len(result) == 128  # SHA-512 produces 128 hex chars

    def test_ascii_hex(self):
        assert DecoderEngine.transform("A", "ASCII Hex") == "41"

    def test_binary(self):
        assert DecoderEngine.transform("A", "Binary") == "01000001"

    def test_rot13(self):
        assert DecoderEngine.transform("hello", "ROT13") == "uryyb"
        assert (
            DecoderEngine.transform("uryyb", "ROT13") == "hello"
        )  # Double rot13 = original

    def test_reverse(self):
        assert DecoderEngine.transform("hello", "Reverse") == "olleh"

    def test_lowercase(self):
        assert DecoderEngine.transform("HELLO", "Lowercase") == "hello"

    def test_uppercase(self):
        assert DecoderEngine.transform("hello", "Uppercase") == "HELLO"

    def test_length(self):
        assert DecoderEngine.transform("hello", "Length") == "5"

    def test_json_beautify(self):
        result = DecoderEngine.transform('{"a":1,"b":2}', "JSON Beautify")
        assert '"a": 1' in result
        assert '"b": 2' in result

    def test_json_minify(self):
        result = DecoderEngine.transform('{\n  "a": 1,\n  "b": 2\n}', "JSON Minify")
        assert "\n" not in result
        assert '"a":1' in result

    def test_unicode_escape(self):
        result = DecoderEngine.transform("hello", "Unicode Escape")
        assert "hello" in result

    def test_unknown_encoding(self):
        result = DecoderEngine.transform("hello", "NonExistent")
        assert result.startswith("Error:") or "Unknown" in result

    def test_invalid_base64_decode(self):
        result = DecoderEngine.transform("!!!not-base64!!!", "Base64 Decode")
        assert "Error" in result

    def test_invalid_hex_decode(self):
        result = DecoderEngine.transform("ZZZZ", "Hex Decode")
        assert "Error" in result


class TestDecoderEngineSmartDecode:
    """Test smart_decode auto-detection."""

    def test_detect_base64(self):
        results = DecoderEngine.smart_decode("aGVsbG8=")
        assert any(enc == "Base64" for enc, _ in results)

    def test_detect_url_encoded(self):
        results = DecoderEngine.smart_decode("hello%20world")
        assert any(enc == "URL Encoded" for enc, _ in results)

    def test_detect_html_encoded(self):
        results = DecoderEngine.smart_decode("&lt;div&gt;")
        assert any(enc == "HTML Encoded" for enc, _ in results)

    def test_detect_hex(self):
        results = DecoderEngine.smart_decode("48454c4c4f")
        assert any(enc == "Hex" for enc, _ in results)

    def test_unknown_encoding(self):
        results = DecoderEngine.smart_decode("just plain text with no encoding")
        assert any(enc == "Unknown" for enc, _ in results)


class TestDecoderEngineAvailability:
    """Test available encodings list."""

    def test_get_available_encodings(self):
        encodings = DecoderEngine.get_available_encodings()
        assert isinstance(encodings, list)
        assert len(encodings) > 15
        assert "Base64 Encode" in encodings
        assert "URL Encode" in encodings
        assert "MD5 Hash" in encodings
        assert "JSON Beautify" in encodings
