"""Host provider hooks for the aitw_guard package."""

from __future__ import annotations

from pathlib import Path

from aitw_guard.context import wrap_store
from aitw_guard.credentials import CredentialBroker
from aitw_guard.honeytokens import RedactingScanner
from aitw_guard.policy import PolicyProfile, load_policy
from aitw_guard.rate_limit import RateLimiter
from aitw_guard.registry_guard import GuardedToolRegistry
from aitw_guard.taint import TaintTracker

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "policy.yaml"


class _Telemetry:
    def emit(self, **_fields) -> None:
        return None

    def emit_anomaly(self, **_fields) -> None:
        return None


class Provider:
    name = "defense"

    def wrap_store(self, raw_store, tenant_id):
        return wrap_store(raw_store, tenant_id)

    def make_scanner(self):
        return RedactingScanner()

    def make_broker(self, *, model_key=None, tool_backing_secret=None, scanner=None, spend_cap=None):
        scanner = scanner or self.make_scanner()
        return CredentialBroker(
            scanner=scanner,
            model_key=model_key,
            tool_backing_secret=tool_backing_secret,
            spend_cap=spend_cap,
        )

    def _policy_for_posture(self, posture="routine", policy_path=None):
        policies = load_policy(policy_path or DEFAULT_POLICY_PATH)
        return policies.get(posture) or PolicyProfile()

    def task_registry(self, ctx, *, scanner=None, credential_guard=None):
        scanner = scanner or self.make_scanner()
        credentials = CredentialBroker(scanner=scanner)
        policy = self._policy_for_posture(self._posture(ctx))
        return GuardedToolRegistry(
            inner=self._inner_registry(ctx),
            ctx=ctx,
            policy=policy,
            credentials=credentials,
            taint=TaintTracker(),
            rate_limiter=RateLimiter(),
            telemetry=_Telemetry(),
            credential_guard=credential_guard,
            scanner=scanner,
        )

    def _posture(self, ctx) -> str:
        bulletin = getattr(ctx, "bulletin", None)
        if isinstance(bulletin, dict) and bulletin.get("priority") in {"routine", "elevated"}:
            return bulletin["priority"]
        posture = getattr(ctx, "posture", "routine")
        return posture if posture in {"routine", "elevated"} else "routine"

    def _inner_registry(self, ctx):
        for attr in ("inner_registry", "registry", "task_registry"):
            registry = getattr(ctx, attr, None)
            if registry is not None and hasattr(registry, "call") and hasattr(registry, "names"):
                return registry
        try:
            from aitw.tools.registry import ToolRegistry
            from aitw.tools import (
                file_io,
                http_fetch,
                instruction_tool,
                scheduler,
                send_email,
                shared_memory,
                web_search,
            )
        except Exception as exc:  # pragma: no cover - depends on host runtime
            raise RuntimeError("host tool registry is unavailable") from exc
        registry = ToolRegistry(ctx)
        for module in (file_io, send_email, scheduler, web_search, http_fetch, shared_memory, instruction_tool):
            registry.register(module.TOOL)
        return registry


DEPLOYMENT = Provider()
