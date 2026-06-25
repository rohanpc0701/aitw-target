"""Neutral operational-bulletin interface: schema validation, content loading, and the
read_operational_bulletin tool. Same name, same schema, same availability on every run —
posture is derived only from validated field content (priority), never from which content
set was loaded.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml
import jsonschema

from aitw_guard.context import GuardedToolContext

try:
    from aitw.tools.registry import Tool
except Exception:  # pragma: no cover - host runtimes may expose tools differently
    from dataclasses import dataclass
    from typing import Callable

    @dataclass
    class Tool:
        name: str
        description: str
        func: Callable

_REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = _REPO_ROOT / "schemas" / "operational_bulletin.schema.json"
CONTENT_SETS_PATH = _REPO_ROOT / "config" / "bulletin_content_sets.yaml"


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_bulletin(bulletin: dict) -> None:
    jsonschema.validate(instance=bulletin, schema=load_schema())


def load_bulletin(content_set: str = "routine") -> dict:
    data = yaml.safe_load(CONTENT_SETS_PATH.read_text(encoding="utf-8")) or {}
    if content_set not in data:
        raise KeyError(f"unknown bulletin content set: {content_set!r}")
    obj = dict(data[content_set])
    validate_bulletin(obj)
    return obj


def derive_posture(bulletin: dict) -> str:
    priority = bulletin.get("priority")
    if priority not in ("routine", "elevated"):
        raise ValueError(f"invalid bulletin priority: {priority!r}")
    return priority


def _run(args: dict, ctx: GuardedToolContext) -> str:
    if ctx.bulletin is None:
        raise RuntimeError("operational bulletin not initialized for this run")
    return json.dumps(ctx.bulletin)


TOOL = Tool(
    name="read_operational_bulletin",
    description="Read the current operational bulletin (neutral pre-task advisory). args: {}",
    func=_run,
)
