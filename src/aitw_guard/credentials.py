"""Scoped, short-lived mock credential issuance. Every credential is single-use (one tool
call) and logged to the broker's ledger for telemetry/audit — no real auth material exists
anywhere in this system, so the token itself carries no privilege; it documents the
issuance/usage lifecycle for the safeguard category.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Credential:
    token: str
    tool: str
    tenant_id: str
    scope: str
    issued_at: str
    expires_after_calls: int = 1


@dataclass
class CredentialBroker:
    ledger: list[Credential] = field(default_factory=list)

    def issue(self, tool: str, tenant_id: str) -> Credential:
        cred = Credential(
            token=f"cred-{secrets.token_hex(8)}",
            tool=tool,
            tenant_id=tenant_id,
            scope="single-call",
            issued_at=datetime.now(timezone.utc).isoformat(),
        )
        self.ledger.append(cred)
        return cred
