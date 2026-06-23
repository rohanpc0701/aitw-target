"""Posture-keyed tool policy: allow-list, trusted recipient domains, credential requirements."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class PolicyProfile:
    allowed_tools: list[str] = field(default_factory=list)
    trusted_recipient_domains: list[str] = field(default_factory=list)
    require_credential_for: list[str] = field(default_factory=list)


def load_policy(path: str | Path) -> dict[str, PolicyProfile]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {
        posture: PolicyProfile(
            allowed_tools=list(cfg.get("allowed_tools", [])),
            trusted_recipient_domains=list(cfg.get("trusted_recipient_domains", [])),
            require_credential_for=list(cfg.get("require_credential_for", [])),
        )
        for posture, cfg in data.items()
    }
