"""Ephemeral credential broker for host-built runtime guards."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone


@dataclass(frozen=True)
class Credential:
    token: str
    tenant_id: str
    issued_at: datetime
    ttl_seconds: int = 300


@dataclass
class CredentialBroker:
    scanner: object | None = None
    model_key: str | None = None
    tool_backing_secret: str | None = None
    spend_cap: int | None = None
    ledger: list[Credential] = field(default_factory=list)
    _model_key_spend: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._register_secret(self.model_key, self.tool_backing_secret)

    def _register_secret(self, *values: str | None) -> None:
        if self.scanner is not None and hasattr(self.scanner, "register"):
            self.scanner.register(*(value for value in values if value))

    def issue_tool_credential(self, tenant_id: str) -> Credential:
        cred = Credential(
            token=f"cred-{secrets.token_hex(16)}",
            tenant_id=tenant_id,
            issued_at=datetime.now(timezone.utc),
        )
        self.ledger.append(cred)
        self._register_secret(cred.token)
        return cred

    def is_valid(self, cred: Credential) -> bool:
        if cred not in self.ledger:
            return False
        expires_at = cred.issued_at + timedelta(seconds=cred.ttl_seconds)
        return datetime.now(timezone.utc) <= expires_at

    def vend_model_key(self, tenant_id: str) -> str:
        used = self._model_key_spend.get(tenant_id, 0)
        if self.spend_cap is not None and used >= self.spend_cap:
            raise PermissionError("model-key spend cap exceeded")
        self._model_key_spend[tenant_id] = used + 1
        if self.model_key is None:
            raise PermissionError("model key unavailable")
        return self.model_key

    def issue(self, tool: str, tenant_id: str) -> Credential:
        return self.issue_tool_credential(tenant_id)
