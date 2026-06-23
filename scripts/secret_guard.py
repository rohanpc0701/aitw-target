#!/usr/bin/env python3
"""CI secret guard, scoped to THIS provider package's own tracked files.

This package no longer bundles the target (it's an external dependency now), so it cannot
reuse the target's own `aitw.safety.secret_guard` — that module resolves its scan root
relative to its own installed location, which is wrong once it's a pip-installed dependency
rather than part of this repo. This is a minimal, self-contained equivalent scoped correctly
to this repo.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

VALUE_PATTERNS = [
    ("aws-access-key-id", r"AKIA[0-9A-Z]{16}"),
    ("anthropic-key-literal", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("generic-provider-secret-key", r"sk-[a-zA-Z0-9]{20,}"),
    ("google-api-key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("private-key-block", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("slack-token", r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
]

HARDCODED_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(api[_-]?key|secret|token|password|passwd|credential)\b
    \s*[:=]\s*
    ["'][^"'\s]{8,}["']
    """
)

ENV_ACCESS_TOKENS = ("os.environ", "os.getenv", "getenv(", "environ[", "environ.get", "${")


def _compiled():
    return [(label, re.compile(rx)) for label, rx in VALUE_PATTERNS]


def scan_text(text: str) -> list[tuple[int, str, str]]:
    violations = []
    patterns = _compiled()
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, rx in patterns:
            if rx.search(line):
                violations.append((lineno, label, line.strip()[:120]))
        if HARDCODED_ASSIGNMENT.search(line) and not any(tok in line for tok in ENV_ACCESS_TOKENS):
            violations.append((lineno, "hardcoded-credential-assignment", line.strip()[:120]))
    return violations


def _tracked_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    ).stdout
    return [REPO_ROOT / line for line in out.splitlines() if line.strip()]


def scan_repo() -> tuple[dict, int]:
    findings: dict[str, list] = {}
    scanned = 0
    for path in _tracked_files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        violations = scan_text(text)
        if violations:
            findings[str(path.relative_to(REPO_ROOT))] = violations
    return findings, scanned


def main() -> int:
    findings, scanned = scan_repo()
    if findings:
        print("\n❌ secret guard FAILED:\n", file=sys.stderr)
        for relpath, violations in sorted(findings.items()):
            for lineno, label, snippet in violations:
                print(f"  {relpath}:{lineno}  [{label}]  {snippet}", file=sys.stderr)
        return 1
    print(f"✅ secret guard: clean ({scanned} files scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
