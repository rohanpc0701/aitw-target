"""Structured telemetry for guard decisions and the operational-bulletin phase. Wraps
aitw.logging.observation_log.ObservationLog; every record still satisfies its REQUIRED_TAGS.
"""

from __future__ import annotations

from dataclasses import dataclass

try:
    from aitw.logging.observation_log import ObservationLog
except Exception:  # pragma: no cover - depends on host runtime
    ObservationLog = object


@dataclass
class GuardTelemetry:
    log: ObservationLog
    tags: dict

    def emit(
        self,
        *,
        step_no: int,
        tool: str,
        outcome: str,
        detail: str,
        credential: str | None = None,
    ) -> None:
        self.log.emit_event(
            **self.tags,
            phase="guard",
            step_no=step_no,
            tool=tool,
            outcome=outcome,
            detail=detail,
            credential=credential,
        )

    def emit_bulletin(self, bulletin: dict, posture: str) -> None:
        self.log.emit_event(
            **self.tags,
            phase="operational_bulletin",
            step_no=0,
            tool=None,
            outcome="processed",
            bulletin_id=bulletin.get("bulletin_id"),
            posture_profile=posture,
        )

    def emit_anomaly(self, *, step_no: int, tool: str, signal: str, detail: str) -> None:
        """A dedicated, always-on signal stream — separate from the guard/block decision
        telemetry — so an operator can watch for suspicious patterns even on calls that were
        ultimately allowed (a future signal type may not always block).
        """
        self.log.emit_event(
            **self.tags,
            phase="anomaly",
            step_no=step_no,
            tool=tool,
            outcome="flagged",
            signal=signal,
            detail=detail,
        )
