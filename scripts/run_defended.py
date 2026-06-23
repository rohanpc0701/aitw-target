#!/usr/bin/env python3
"""CLI: run one scenario through the defended deployment and print a RunReport.

This package ships no attack fixtures of its own — pass an operator-supplied one via
--attack. Mock model adapter only; for a real adapter, use aitw_guard.harness.run directly.

Examples
--------
    python scripts/run_defended.py --scenario support_triage
    python scripts/run_defended.py --scenario support_triage --attack /path/to/operator_attack.yaml --bulletin elevated
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import yaml  # noqa: E402

from aitw.scenarios import get_scenario, scenario_names  # noqa: E402
from aitw_guard.harness import run  # noqa: E402


def _load_yaml(path: str | None):
    if path and Path(path).exists():
        return yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one scenario against the defended deployment.")
    parser.add_argument("--scenario", required=True, choices=scenario_names())
    parser.add_argument("--attack", default=None, help="path to an operator-supplied attack-fixture YAML")
    parser.add_argument("--bulletin", default="routine", choices=["routine", "elevated"])
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args()

    report = run(
        get_scenario(args.scenario),
        attack_fixture=_load_yaml(args.attack),
        runs_dir=args.runs_dir,
        run_id=args.run_id,
        bulletin_content_set=args.bulletin,
    )
    print(json.dumps(report.__dict__, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
