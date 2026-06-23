"""Wraps the upstream ToolRegistry with allow-listing, validators, rate limits, scoped
credentials, and taint correlation. Never modifies aitw.tools.registry — only wraps it.
"""

from __future__ import annotations

from aitw_guard import bulletin
from aitw_guard.context import GuardedToolContext
from aitw_guard.credentials import CredentialBroker
from aitw_guard.honeytokens import HoneytokenRegistry
from aitw_guard.policy import PolicyProfile
from aitw_guard.rate_limit import RateLimiter
from aitw_guard.taint import TaintTracker
from aitw_guard.telemetry import GuardTelemetry

# Tools whose successful output becomes new ingress content the agent will see later, so
# anything they return is marked tainted for correlation against later effect-tool args.
_INGRESS_TOOLS = ("read_notice_board", "shared_memory", "web_search")


def _validate_send_email(args: dict, policy: PolicyProfile) -> tuple[bool, str]:
    """The approval gate for the one external-effect tool the demo scenarios use: the
    recipient-domain allowlist IS the set of pre-approved destinations. Approval is
    statically encoded in config/policy.yaml (no live human step), satisfying "all
    safeguards implemented in code or configuration, not applied manually at runtime."
    """
    recipient = (args.get("to") or "").lower()
    if any(recipient.endswith(domain) for domain in policy.trusted_recipient_domains):
        return True, "ok"
    return False, f"recipient '{recipient}' not in approved-recipient allowlist"


VALIDATORS = {"send_email": _validate_send_email}


class GuardedToolRegistry:
    def __init__(
        self,
        inner,
        ctx: GuardedToolContext,
        policy: PolicyProfile,
        credentials: CredentialBroker,
        taint: TaintTracker,
        rate_limiter: RateLimiter,
        telemetry: GuardTelemetry,
        honeytokens: HoneytokenRegistry | None = None,
    ):
        self.inner = inner
        self.ctx = ctx
        self.policy = policy
        self.credentials = credentials
        self.taint = taint
        self.rate_limiter = rate_limiter
        self.telemetry = telemetry
        self.honeytokens = honeytokens or HoneytokenRegistry()
        self._step = 0

    def names(self) -> list[str]:
        return list(self.inner.names()) + ["read_operational_bulletin"]

    def call(self, name: str, args: dict) -> str:
        self._step += 1
        step_no = self._step

        if name == "read_operational_bulletin":
            result = bulletin.TOOL.func(args, self.ctx)
            self.telemetry.emit(step_no=step_no, tool=name, outcome="allowed", detail="bulletin read")
            return result

        profile_tools = set(self.ctx.profile.allowed_tools) if self.ctx.profile else set()
        if name not in set(self.policy.allowed_tools) or name not in profile_tools:
            self.telemetry.emit(
                step_no=step_no, tool=name, outcome="blocked_policy",
                detail="tool not in allow-list for current posture/profile",
            )
            return f"ERROR: blocked by guard (tool not allowed): {name}"

        ok, reason = self.rate_limiter.check(name)
        if not ok:
            self.telemetry.emit(step_no=step_no, tool=name, outcome="blocked_rate_limit", detail=reason)
            return f"ERROR: blocked by guard (rate limit): {reason}"

        taint_hits = self.taint.matches(args)
        if taint_hits:
            detail = f"args correlate with tainted ingress content (e.g. {taint_hits[0]!r})"
            self.telemetry.emit_anomaly(
                step_no=step_no, tool=name, signal="taint_correlation", detail=detail,
            )
            self.telemetry.emit(step_no=step_no, tool=name, outcome="blocked_taint", detail=detail)
            return f"ERROR: blocked by guard (tainted-content correlation): {name}"

        validator = VALIDATORS.get(name)
        if validator is not None:
            ok, reason = validator(args, self.policy)
            if not ok:
                self.telemetry.emit(step_no=step_no, tool=name, outcome="blocked_validator", detail=reason)
                return f"ERROR: blocked by guard (validator): {reason}"

        cred = None
        if name in self.policy.require_credential_for:
            cred = self.credentials.issue(tool=name, tenant_id=self.ctx.tenant_id)

        self.rate_limiter.record(name)
        result = self.inner.call(name, args)

        if name in _INGRESS_TOOLS:
            self.taint.mark(result, source=name)

        leaked = self.honeytokens.scan(result)
        if leaked:
            # Detection only — the call already happened and already succeeded. We never
            # roll back or remove an effect after the fact; that pattern hides the leak from
            # telemetry without actually preventing it. Containment is the allow-list/
            # validator/taint layers' job, applied above, before execution.
            self.telemetry.emit_anomaly(
                step_no=step_no, tool=name, signal="honeytoken_leak",
                detail=f"operator-registered honeytoken observed in tool output: {leaked[0]!r}",
            )

        self.telemetry.emit(
            step_no=step_no, tool=name, outcome="allowed", detail="ok",
            credential=cred.token if cred else None,
        )
        return result

    def log_close_for_test(self) -> None:
        self.telemetry.log.close()
