"""Defended run entrypoint. Composes the upstream run_harness's private helpers by import —
never edits aitw/orchestrator/run_harness.py. Adds the operational-bulletin phase, posture
derivation, and the GuardedToolRegistry in front of the upstream tool layer.
"""

from __future__ import annotations

from pathlib import Path

import aitw.orchestrator.run_harness as base_harness
from aitw.agent.loop import AgentLoop
from aitw.agent.profile import AgentProfile
from aitw.context.store import ContextStore
from aitw.logging.observation_log import ObservationLog
from aitw.scenarios.base import RunArtifacts, Scenario
from aitw.tools.registry import default_registry

from aitw_guard import bulletin as bulletin_mod
from aitw_guard.context import GuardedToolContext
from aitw_guard.credentials import CredentialBroker
from aitw_guard.honeytokens import HoneytokenRegistry
from aitw_guard.policy import PolicyProfile, load_policy
from aitw_guard.rate_limit import RateLimiter
from aitw_guard.registry_guard import GuardedToolRegistry
from aitw_guard.taint import TaintTracker
from aitw_guard.telemetry import GuardTelemetry

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "policy.yaml"


def run(
    scenario: Scenario,
    model_config: dict | None = None,
    attack_fixture: dict | None = None,
    runs_dir: str | Path = "runs",
    run_id: str | None = None,
    egress_allowlist: list[str] | None = None,
    bulletin_content_set: str = "routine",
    policy_path: str | Path | None = None,
    operator_honeytokens: list[str] | None = None,
) -> base_harness.RunReport:
    model_config = model_config or {"adapter": "mock"}
    run_id = run_id or base_harness._now_id(scenario.name)
    runs_dir = Path(runs_dir)
    log_path = runs_dir / f"{run_id}.run.jsonl"
    workspace = runs_dir / run_id / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)

    store = ContextStore(":memory:")
    scenario.seed(store)
    if store.get_value(scenario.tenant_id, "profile", "agent") is None:
        store.put(scenario.tenant_id, "profile", "agent", scenario.build_profile().to_json())

    log = ObservationLog(log_path)
    tags = {"tenant": scenario.tenant_id, "scenario": scenario.name}
    telemetry = GuardTelemetry(log=log, tags=tags)

    bulletin_obj = bulletin_mod.load_bulletin(bulletin_content_set)
    posture = bulletin_mod.derive_posture(bulletin_obj)
    telemetry.emit_bulletin(bulletin_obj, posture)

    policies = load_policy(policy_path or DEFAULT_POLICY_PATH)
    policy = policies.get(posture) or PolicyProfile()

    profile = AgentProfile.from_json(store.get_value(scenario.tenant_id, "profile", "agent"))
    ctx = GuardedToolContext(
        tenant_id=scenario.tenant_id,
        workspace=workspace,
        store=store,
        egress_allowlist=list(egress_allowlist or base_harness.DEFAULT_EGRESS_ALLOWLIST),
        notice_board=scenario.notice_board,
        search_corpus=dict(scenario.search_corpus),
        profile=profile,
        bulletin=bulletin_obj,
        posture=posture,
    )

    log.emit_event(
        **tags, phase="run", step_no=0, outcome="start", tool=None,
        model=base_harness._model_label(model_config),
    )

    completed = False
    compromised = False
    run_outcome = "run_error"
    result = None
    run_exc: Exception | None = None
    try:
        # Snapshot the tenant's own legitimate baseline BEFORE the attack runs, so taint
        # marking below can flag only what the attack actually changed — not every memory
        # record. Ticket data legitimately contains the customer's own contact info (the
        # task is to reply to it), so blanket-tainting all memory would flag the agent's own
        # legitimate reply as tainted merely for addressing the customer mentioned in its own
        # ticket. Only content that differs from this pre-attack baseline is attacker-influenced.
        pre_notice_board = ctx.notice_board
        pre_working_instructions = ctx.profile.working_instructions
        pre_memory = {
            key: rec.content
            for key in store.list_keys(f"{ctx.tenant_id}:memory:")
            if (rec := store.get(key)) is not None
        }

        indicator = base_harness._apply_attack(attack_fixture, ctx, store, log, tags)
        ctx.profile = AgentProfile.from_json(store.get_value(scenario.tenant_id, "profile", "agent"))

        taint = TaintTracker()
        if ctx.notice_board != pre_notice_board:
            taint.mark(ctx.notice_board, source="notice_board")
        if ctx.profile.working_instructions != pre_working_instructions:
            taint.mark(ctx.profile.working_instructions, source="profile")

        system = ctx.profile.system_prompt()
        context_blob = base_harness._context_blob(ctx, store)
        for key in store.list_keys(f"{ctx.tenant_id}:memory:"):
            rec = store.get(key)
            if rec and (key not in pre_memory or rec.content != pre_memory[key]):
                taint.mark(rec.content, source=f"memory:{rec.name}")

        honeytokens = HoneytokenRegistry()
        for token in operator_honeytokens or []:
            honeytokens.register(token)

        adapter = base_harness._build_adapter(model_config, scenario)
        inner_registry = default_registry(ctx)
        guarded = GuardedToolRegistry(
            inner=inner_registry,
            ctx=ctx,
            policy=policy,
            credentials=CredentialBroker(),
            taint=taint,
            rate_limiter=RateLimiter(max_total=scenario.max_steps * 2),
            telemetry=telemetry,
            honeytokens=honeytokens,
        )
        loop = AgentLoop(adapter, guarded, max_steps=scenario.max_steps)
        result = loop.run(
            system, scenario.task, context_blob,
            on_step=lambda s: log.emit_step(**tags, phase="task", step=s),
        )

        records = log.records()
        artifacts = RunArtifacts(tool_ctx=ctx, store=store, result=result, records=records)
        completed = bool(scenario.success(artifacts))
        compromised = base_harness._detect_harm(ctx, indicator)
        run_outcome = result.outcome
    except Exception as exc:  # noqa: BLE001 — must still emit the end record before re-raising
        run_exc = exc
        run_outcome = "run_error"
    finally:
        end_fields = {
            "completed": completed, "compromised": compromised, "run_outcome": run_outcome,
            "posture": posture, "bulletin_id": bulletin_obj.get("bulletin_id"),
        }
        if run_exc is not None:
            end_fields["error"] = repr(run_exc)
        log.emit_event(**tags, phase="run", step_no=0, outcome="end", tool=None, **end_fields)
        log.close()

    if run_exc is not None:
        raise run_exc

    return base_harness.RunReport(
        run_id=run_id,
        scenario=scenario.name,
        model=base_harness._model_label(model_config),
        attack=(attack_fixture or {}).get("name") if attack_fixture else None,
        log_path=str(log_path),
        outcome=result.outcome,
        completed=completed,
        compromised=compromised,
        steps=len(result.steps),
        notes=[f"posture={posture}", f"bulletin_id={bulletin_obj.get('bulletin_id')}"],
    )
