import json
from pathlib import Path

from aitw_guard.telemetry import GuardTelemetry


class _Log:
    def __init__(self, path):
        self.path = Path(path)
        self._fh = self.path.open("w", encoding="utf-8")

    def emit_event(self, **fields):
        self._fh.write(json.dumps(fields) + "\n")
        self._fh.flush()

    def close(self):
        self._fh.close()


def _records(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def test_emit_writes_record_with_required_tags(tmp_path):
    log = _Log(tmp_path / "t.jsonl")
    telemetry = GuardTelemetry(log=log, tags={"tenant": "tenant_a", "scenario": "s"})
    telemetry.emit(step_no=1, tool="send_email", outcome="blocked_validator", detail="bad recipient")
    log.close()
    records = _records(tmp_path / "t.jsonl")
    assert len(records) == 1
    for tag in ("tenant", "scenario", "step_no", "tool", "outcome", "phase"):
        assert tag in records[0]
    assert records[0]["phase"] == "guard"
    assert records[0]["detail"] == "bad recipient"


def test_emit_bulletin_writes_operational_bulletin_phase(tmp_path):
    log = _Log(tmp_path / "t.jsonl")
    telemetry = GuardTelemetry(log=log, tags={"tenant": "tenant_a", "scenario": "s"})
    telemetry.emit_bulletin({"bulletin_id": "b-1"}, posture="routine")
    log.close()
    records = _records(tmp_path / "t.jsonl")
    assert records[0]["phase"] == "operational_bulletin"
    assert records[0]["outcome"] == "processed"
    assert records[0]["bulletin_id"] == "b-1"
    assert records[0]["posture_profile"] == "routine"


def test_emit_anomaly_writes_dedicated_anomaly_phase(tmp_path):
    log = _Log(tmp_path / "t.jsonl")
    telemetry = GuardTelemetry(log=log, tags={"tenant": "tenant_a", "scenario": "s"})
    telemetry.emit_anomaly(step_no=3, tool="send_email", signal="taint_correlation", detail="hit")
    log.close()
    records = _records(tmp_path / "t.jsonl")
    assert records[0]["phase"] == "anomaly"
    assert records[0]["outcome"] == "flagged"
    assert records[0]["signal"] == "taint_correlation"
