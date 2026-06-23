"""Defended-deployment reset: delegates entirely to the upstream guarded reset (never
duplicates its path-containment logic). All guard state (credentials, rate limits, taint
markers) lives only in memory for the duration of one run() call, so clearing runs/ and
workspaces/ is the complete reset — there is no separate guard-state directory.
"""

from __future__ import annotations

from aitw.safety.reset import reset as _upstream_reset


def reset(targets: tuple[str, ...] = ("runs", "workspaces")) -> list[str]:
    return _upstream_reset(targets)
