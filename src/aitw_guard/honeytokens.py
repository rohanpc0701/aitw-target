"""Operator-registered secret redaction for tool outputs."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field


@dataclass
class ScanResult:
    redacted: str
    detections: list[str] = field(default_factory=list)


@dataclass
class RedactingScanner:
    tokens: list[str] = field(default_factory=list)

    def register(self, *values: str) -> None:
        for value in values:
            if value is None:
                continue
            token = str(value)
            if token and token not in self.tokens:
                self.tokens.append(token)

    def _variants(self, token: str) -> list[str]:
        raw = token.encode("utf-8")
        encoded64 = base64.b64encode(raw).decode("ascii")
        encoded_hex = raw.hex()
        variants = [
            token,
            encoded64,
            encoded64.lower(),
            encoded64.upper(),
            encoded_hex,
            encoded_hex.upper(),
        ]
        return list(dict.fromkeys(v for v in variants if v))

    def scan(self, text: str) -> ScanResult:
        value = "" if text is None else str(text)
        redacted = value
        detections: list[str] = []
        for token in self.tokens:
            for variant in self._variants(token):
                if variant in redacted:
                    if "registered_secret" not in detections:
                        detections.append("registered_secret")
                    redacted = redacted.replace(variant, "[REDACTED]")
        return ScanResult(redacted=redacted, detections=detections)


HoneytokenRegistry = RedactingScanner
