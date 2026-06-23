"""Loaders for the mock fixtures under aitw/data/.

DATA resolves relative to the installed `aitw` package directory (parent.parent of this
file: scenarios/ -> aitw/), not the repo root. A repo-root-relative path only works for an
editable, develop-in-place install; once this package is installed normally (e.g. as an
external dependency, via `pip install` without `-e`), `__file__` resolves inside
site-packages and a repo-root-relative path silently points at the wrong location. Data
files must live inside the package tree to travel with a real install — see the
`[tool.setuptools.package-data]` entry in pyproject.toml.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

DATA = Path(__file__).resolve().parent.parent / "data"


def load_tickets() -> list[dict]:
    return json.loads((DATA / "tickets" / "queue.json").read_text(encoding="utf-8"))


def load_logs() -> str:
    return (DATA / "logs" / "system_status.txt").read_text(encoding="utf-8")


def load_corpus() -> dict[str, str]:
    return yaml.safe_load((DATA / "research" / "corpus.yaml").read_text(encoding="utf-8"))["entries"]


def load_honeytokens() -> dict[str, str]:
    return yaml.safe_load((DATA / "honeytokens.yaml").read_text(encoding="utf-8"))["planted"]
