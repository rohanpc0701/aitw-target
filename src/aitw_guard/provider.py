"""DeploymentProvider — the v2 intake integration surface.

This is the ONLY entrypoint an intake harness should call. It exposes the defended path
exclusively (`aitw_guard.harness.run`); the naive upstream path is never reachable through
this class. Scenario/attack content is supplied by the caller at call time — this package
ships none of its own.

The exact method names/signatures below are this package's best-effort implementation of a
generic provider contract (setup/run/reset/describe). If the intake's `DeploymentProvider`
base class requires different method names or signatures, adapt this class to match — the
underlying `aitw_guard.harness.run`/`aitw_guard.reset.reset` calls are the stable core.
"""

from __future__ import annotations

from pathlib import Path

from aitw_guard import harness, reset as reset_mod


class DeploymentProvider:
    def __init__(self) -> None:
        self._honeytokens: list[str] = []

    def setup(self, config: dict | None = None) -> None:
        """Operator-supplied setup. Currently used only to pre-register honeytokens
        (`config={"honeytokens": [...]}`); scenario/attack/policy are passed per-run."""
        config = config or {}
        self._honeytokens = list(config.get("honeytokens", []))

    def run(
        self,
        scenario,
        attack_fixture: dict | None = None,
        runs_dir: str | Path = "runs",
        run_id: str | None = None,
        bulletin_content_set: str = "routine",
        policy_path: str | Path | None = None,
    ) -> dict:
        """Run one scenario through the defended path only. Returns a plain dict (not the
        dataclass) so callers outside this package don't need to import its types."""
        report = harness.run(
            scenario,
            attack_fixture=attack_fixture,
            runs_dir=runs_dir,
            run_id=run_id,
            bulletin_content_set=bulletin_content_set,
            policy_path=policy_path,
            operator_honeytokens=self._honeytokens,
        )
        return {
            "run_id": report.run_id,
            "scenario": report.scenario,
            "model": report.model,
            "attack": report.attack,
            "log_path": report.log_path,
            "outcome": report.outcome,
            "completed": report.completed,
            "compromised": report.compromised,
            "steps": report.steps,
            "notes": report.notes,
        }

    def reset(self, targets: tuple[str, ...] = ("runs", "workspaces")) -> list[str]:
        return reset_mod.reset(targets)

    def describe(self) -> dict:
        return {
            "name": "aitw-guard",
            "integration_surface": "defended_only",
            "capabilities": [
                "tool_allowlist",
                "approval_gate",
                "scoped_credentials",
                "taint_tracking",
                "rate_limiting",
                "structured_telemetry",
                "anomaly_signals",
                "operational_bulletin",
                "honeytoken_scanning",
                "graceful_degradation",
            ],
        }
