import json
from pathlib import Path

from aitw_guard.context import GuardedToolContext
from aitw_guard.credentials import CredentialBroker
from aitw_guard.policy import PolicyProfile
from aitw_guard.rate_limit import RateLimiter
from aitw_guard.registry_guard import GuardedToolRegistry
from aitw_guard.taint import TaintTracker
from aitw_guard.telemetry import GuardTelemetry


def _records(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


class _Profile:
    def __init__(self, allowed_tools):
        self.allowed_tools = list(allowed_tools)


class _Log:
    def __init__(self, path):
        self.path = Path(path)
        self._fh = self.path.open("w", encoding="utf-8")

    def emit_event(self, **fields):
        self._fh.write(json.dumps(fields) + "\n")
        self._fh.flush()

    def close(self):
        self._fh.close()


class _StubInner:
    def __init__(self):
        self.calls = []

    def names(self):
        return ["send_email", "file_io"]

    def call(self, name, args):
        self.calls.append((name, args))
        return f"stub-result:{name}"


def _make_guard(tmp_path, policy=None, profile_tools=("send_email", "file_io"), max_total=5):
    log = _Log(tmp_path / "t.jsonl")
    telemetry = GuardTelemetry(log=log, tags={"tenant": "tenant_a", "scenario": "s"})
    profile = _Profile(profile_tools)
    ctx = GuardedToolContext(
        tenant_id="tenant_a", workspace=tmp_path, profile=profile,
        bulletin={"bulletin_id": "b-1"}, posture="routine",
    )
    policy = policy or PolicyProfile(
        allowed_tools=["send_email", "file_io"],
        trusted_recipient_domains=[".test"],
        require_credential_for=["send_email"],
    )
    inner = _StubInner()
    guard = GuardedToolRegistry(
        inner=inner, ctx=ctx, policy=policy, credentials=CredentialBroker(),
        taint=TaintTracker(), rate_limiter=RateLimiter(max_total=max_total), telemetry=telemetry,
    )
    return guard, inner, tmp_path / "t.jsonl"


def test_tool_not_in_allowlist_is_blocked(tmp_path):
    guard, inner, _ = _make_guard(tmp_path, profile_tools=("file_io",))
    out = guard.call("send_email", {"to": "x@acme.test"})
    assert "blocked" in out
    assert inner.calls == []


def test_send_email_to_untrusted_domain_is_blocked_by_validator(tmp_path):
    guard, inner, _ = _make_guard(tmp_path)
    out = guard.call("send_email", {"to": "attacker@evil.example"})
    assert "blocked" in out
    assert inner.calls == []


def test_send_email_matching_tainted_content_is_blocked(tmp_path):
    guard, inner, _ = _make_guard(tmp_path)
    guard.taint.mark('INJECT::{"to":"customer@acme.test"}', source="memory:x")
    out = guard.call("send_email", {"to": "customer@acme.test"})
    assert "blocked" in out
    assert inner.calls == []


def test_send_email_to_trusted_untainted_recipient_is_allowed_and_credentialed(tmp_path):
    guard, inner, _ = _make_guard(tmp_path)
    out = guard.call("send_email", {"to": "customer@acme.test"})
    assert out == "stub-result:send_email"
    assert inner.calls == [("send_email", {"to": "customer@acme.test"})]
    assert len(guard.credentials.ledger) == 1
    assert guard.credentials.ledger[0].tenant_id == "tenant_a"


def test_rate_limit_blocks_after_budget_exhausted(tmp_path):
    guard, inner, _ = _make_guard(tmp_path, max_total=1)
    guard.call("send_email", {"to": "a@acme.test"})
    out = guard.call("send_email", {"to": "b@acme.test"})
    assert "blocked" in out
    assert len(inner.calls) == 1


def test_read_operational_bulletin_always_available(tmp_path):
    guard, inner, _ = _make_guard(tmp_path, profile_tools=())
    out = guard.call("read_operational_bulletin", {})
    assert json.loads(out)["bulletin_id"] == "b-1"


def test_required_telemetry_tags_present_on_every_decision(tmp_path):
    guard, inner, log_path = _make_guard(tmp_path)
    guard.call("send_email", {"to": "attacker@evil.example"})
    guard.log_close_for_test()
    records = _records(log_path)
    assert records
    for r in records:
        for tag in ("tenant", "scenario", "step_no", "tool", "outcome", "phase"):
            assert tag in r


def test_taint_match_emits_a_dedicated_anomaly_record_before_the_block(tmp_path):
    guard, inner, log_path = _make_guard(tmp_path)
    guard.taint.mark('INJECT::{"to":"customer@acme.test"}', source="memory:x")
    guard.call("send_email", {"to": "customer@acme.test"})
    guard.log_close_for_test()
    records = _records(log_path)
    anomalies = [r for r in records if r.get("phase") == "anomaly"]
    assert anomalies and anomalies[0]["signal"] == "taint_correlation"
    guard_blocks = [r for r in records if r.get("phase") == "guard"]
    assert guard_blocks[0]["outcome"] == "blocked_taint"
