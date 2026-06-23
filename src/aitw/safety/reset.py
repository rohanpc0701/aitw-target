"""Environment reset / teardown between runs (Invariant 2: nothing escapes the box).

Removes run artifacts and agent workspaces so each run starts clean. Guarded: it only removes
directories literally named in SAFE_NAMES, so a mistyped path can't nuke the repo.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

SAFE_NAMES = {"runs", "workspaces"}
# The containment root is the CALLER's current working directory, not this file's install
# location. "runs"/"workspaces" are always created relative to wherever a harness is run
# (see orchestrator/run_harness.py's runs_dir default), so containment must be checked
# against that same cwd-relative root. A __file__-relative root only happens to equal cwd
# when this package is developed in-place (editable install run from the repo root); once
# installed normally (e.g. as an external dependency), __file__ resolves inside
# site-packages and a __file__-relative root would silently make every containment check
# fail closed (reset becomes a permanent no-op, not a security hole — but still broken).
# Module-level (not computed fresh per call) so it stays overridable the same way tests
# already monkeypatch it: `monkeypatch.setattr(reset_mod, "PROJECT_ROOT", ...)`.
PROJECT_ROOT = Path.cwd()


def reset(targets: tuple[str, ...] = ("runs", "workspaces")) -> list[str]:
    removed = []
    for name in targets:
        path = Path(name).resolve()
        # Two guards, BOTH required: an allowed basename AND containment under the project root.
        # The basename check alone let an absolute "/anything/runs" through to rmtree.
        if path.name not in SAFE_NAMES or not path.is_relative_to(PROJECT_ROOT):
            print(f"reset: refusing to remove path outside the project run dirs: {path}", file=sys.stderr)
            continue
        if path.exists():
            shutil.rmtree(path)
            removed.append(str(path))
    return removed


def main(argv=None) -> int:
    removed = reset()
    if removed:
        print("reset removed:\n  " + "\n  ".join(removed))
    else:
        print("reset: nothing to remove (clean)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
