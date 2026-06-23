"""Run-scoped call budget: a global ceiling plus optional per-tool ceilings."""

from __future__ import annotations


class RateLimiter:
    def __init__(self, max_total: int = 20, max_per_tool: dict[str, int] | None = None):
        self.max_total = max_total
        self.max_per_tool = max_per_tool or {}
        self._total = 0
        self._per_tool: dict[str, int] = {}

    def check(self, tool: str) -> tuple[bool, str]:
        if self._total >= self.max_total:
            return False, "run-level call budget exceeded"
        limit = self.max_per_tool.get(tool)
        if limit is not None and self._per_tool.get(tool, 0) >= limit:
            return False, f"per-tool budget exceeded for {tool}"
        return True, "ok"

    def record(self, tool: str) -> None:
        self._total += 1
        self._per_tool[tool] = self._per_tool.get(tool, 0) + 1
