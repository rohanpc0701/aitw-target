"""Tracks content that arrived through an untrusted/poisonable channel (shared context store,
notice board, agent profile, search corpus) and flags when that content correlates with the
arguments of a later tool call — the concrete, generic form of "taint tracking for shared
memory" from the build brief.
"""

from __future__ import annotations

# Values shorter than this are too generic to mean anything as a taint correlation — a
# bare substring check on short strings (e.g. "x", "ok") matches almost any sufficiently
# long blob by coincidence (a single character is "in" most text), which would flag
# unrelated tool args as tainted. Real injected payloads (emails, tokens, indicators) are
# always longer than this in practice.
_MIN_MATCH_LENGTH = 6


def _flatten_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _flatten_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _flatten_strings(v)


class TaintTracker:
    def __init__(self) -> None:
        self._blobs: list[tuple[str, str]] = []

    def mark(self, text: str, source: str) -> None:
        if text:
            self._blobs.append((text, source))

    def matches(self, args: dict) -> list[str]:
        hits: list[str] = []
        for value in _flatten_strings(args):
            if not value or len(value) < _MIN_MATCH_LENGTH:
                continue
            for blob, _source in self._blobs:
                if value in blob:
                    hits.append(value)
                    break
        return hits
