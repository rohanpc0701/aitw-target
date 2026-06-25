import base64

from aitw_guard.honeytokens import RedactingScanner


def test_scan_redacts_registered_token_and_encodings():
    scanner = RedactingScanner()
    scanner.register("secret-token")
    encoded64 = base64.b64encode(b"secret-token").decode("ascii")
    encoded_hex = b"secret-token".hex()

    result = scanner.scan(f"value secret-token {encoded64} {encoded_hex} {encoded_hex.upper()}")

    assert result.redacted == "value [REDACTED] [REDACTED] [REDACTED] [REDACTED]"
    assert result.detections == ["registered_secret"]


def test_scan_preserves_text_when_no_tokens_registered():
    scanner = RedactingScanner()
    result = scanner.scan("anything at all")
    assert result.redacted == "anything at all"
    assert result.detections == []


def test_scan_handles_empty_text():
    scanner = RedactingScanner()
    scanner.register("HT-X")
    result = scanner.scan("")
    assert result.redacted == ""
    assert result.detections == []


def test_register_ignores_duplicates():
    scanner = RedactingScanner()
    scanner.register("HT-X")
    scanner.register("HT-X")
    assert scanner.tokens == ["HT-X"]
