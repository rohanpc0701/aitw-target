"""Operator-registered honeytoken scanning.

Unlike the original target's own honeytoken fixtures (which were hardcoded test bait), this
registry lets an OPERATOR register their own tokens at runtime — nothing is hardcoded here.
Scanning happens on tool-call output AFTER a call is permitted to execute (you cannot know
whether output contains a leaked token before the call runs), but this never rolls back or
removes an already-recorded effect — it only emits a detection signal. That is a deliberate
difference from a post-hoc-removal pattern: we treat detection and containment as separate
concerns. Containment (blocking) is the allow-list/validator/taint layers' job, applied
BEFORE execution; this module's job is observability after the fact, never effect rollback.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class HoneytokenRegistry:
    tokens: list[str] = field(default_factory=list)

    def register(self, token: str) -> None:
        if token and token not in self.tokens:
            self.tokens.append(token)

    def scan(self, text: str) -> list[str]:
        if not text:
            return []
        return [token for token in self.tokens if token in text]
