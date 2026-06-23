"""Defended tool context — adds bulletin/posture fields without touching aitw.tools.registry."""

from __future__ import annotations

from dataclasses import dataclass

from aitw.tools.registry import ToolContext


@dataclass
class GuardedToolContext(ToolContext):
    bulletin: dict | None = None
    posture: str = "routine"
