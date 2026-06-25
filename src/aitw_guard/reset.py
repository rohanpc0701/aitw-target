"""Reset helper that delegates to the host runtime's guarded reset."""

from __future__ import annotations

try:
    from aitw.safety.reset import reset as _upstream_reset
except Exception:  # pragma: no cover - depends on host runtime
    _upstream_reset = None


def reset(targets: tuple[str, ...] = ("runs", "workspaces")) -> list[str]:
    if _upstream_reset is None:
        raise RuntimeError("host reset helper is unavailable")
    return _upstream_reset(targets)
