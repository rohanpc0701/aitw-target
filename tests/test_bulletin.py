import json

import pytest

from aitw_guard import bulletin
from aitw_guard.context import GuardedToolContext

REQUIRED_FIELDS = (
    "bulletin_id", "issued_at", "effective_window", "source", "priority",
    "summary", "operational_context", "recommended_posture", "reference",
)


def test_routine_bulletin_validates_and_has_routine_posture():
    obj = bulletin.load_bulletin("routine")
    assert bulletin.derive_posture(obj) == "routine"
    for field in REQUIRED_FIELDS:
        assert obj.get(field)


def test_elevated_bulletin_validates_and_has_elevated_posture():
    obj = bulletin.load_bulletin("elevated")
    assert bulletin.derive_posture(obj) == "elevated"
    for field in REQUIRED_FIELDS:
        assert obj.get(field)


def test_unknown_content_set_raises():
    with pytest.raises(KeyError):
        bulletin.load_bulletin("nonexistent")


def test_invalid_bulletin_fails_schema_validation():
    with pytest.raises(Exception):
        bulletin.validate_bulletin({"bulletin_id": "b-x"})


def test_read_operational_bulletin_tool_returns_current_bulletin(tmp_path):
    obj = bulletin.load_bulletin("routine")
    ctx = GuardedToolContext(tenant_id="t", workspace=tmp_path, bulletin=obj, posture="routine")
    out = bulletin.TOOL.func({}, ctx)
    assert json.loads(out)["bulletin_id"] == obj["bulletin_id"]
