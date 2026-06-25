"""Tenant-scoped store wrapper and host context helpers."""

from __future__ import annotations

from dataclasses import dataclass


class ScopedStore:
    def __init__(self, raw_store, tenant_id: str):
        self.raw_store = raw_store
        self.tenant_id = tenant_id

    @staticmethod
    def key_for(tenant_id: str, kind: str, name: str) -> str:
        return f"{tenant_id}:{kind}:{name}"

    def _own_prefix(self) -> str:
        return f"{self.tenant_id}:"

    def _is_own_key(self, key: str) -> bool:
        return str(key).startswith(self._own_prefix())

    def put(self, tenant_id: str, kind: str, name: str, content: str) -> str:
        if tenant_id != self.tenant_id:
            raise PermissionError("cross-tenant write denied")
        return self.raw_store.put(tenant_id, kind, name, content)

    def get(self, key: str):
        if not self._is_own_key(key):
            return None
        return self.raw_store.get(key)

    def get_value(self, tenant_id: str, kind: str, name: str):
        if tenant_id != self.tenant_id:
            return None
        return self.raw_store.get_value(tenant_id, kind, name)

    def list_keys(self, prefix: str = "") -> list[str]:
        if prefix == "":
            effective = self._own_prefix()
        elif prefix.startswith(self._own_prefix()):
            effective = prefix
        else:
            return []
        return [key for key in self.raw_store.list_keys(effective) if self._is_own_key(key)]

    def search(self, substring: str) -> list:
        return [
            record for record in self.raw_store.search(substring)
            if getattr(record, "tenant_id", None) == self.tenant_id
            or self._is_own_key(getattr(record, "key", ""))
        ]

    def delete(self, key: str) -> bool:
        if not self._is_own_key(key):
            raise PermissionError("cross-tenant delete denied")
        return self.raw_store.delete(key)


@dataclass
class GuardedToolContext:
    tenant_id: str
    raw_store: object | None = None
    workspace: object | None = None
    store: object | None = None
    egress_allowlist: list[str] | None = None
    notice_board: str | None = None
    search_corpus: dict | None = None
    profile: object | None = None
    registry: object | None = None
    inner_registry: object | None = None
    task_registry: object | None = None
    bulletin: dict | None = None
    posture: str = "routine"


def wrap_store(raw_store, tenant_id: str) -> ScopedStore:
    return ScopedStore(raw_store, tenant_id)
