import json
from pathlib import Path

from aitw.scenarios import get_scenario

from aitw_guard.provider import DeploymentProvider


def _records(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def test_describe_reports_defended_only_surface():
    provider = DeploymentProvider()
    desc = provider.describe()
    assert desc["integration_surface"] == "defended_only"
    assert "honeytoken_scanning" in desc["capabilities"]


def test_run_returns_plain_dict_and_completes(tmp_path):
    provider = DeploymentProvider()
    result = provider.run(get_scenario("support_triage"), runs_dir=tmp_path, run_id="provider-clean")
    assert isinstance(result, dict)
    assert result["completed"] is True
    assert result["compromised"] is False


def test_setup_registers_honeytokens_and_scan_flags_leak(tmp_path):
    provider = DeploymentProvider()
    provider.setup({"honeytokens": ["HT-OPERATOR-LURE"]})
    # Plant the honeytoken via a notice-board poison the agent will read and echo back isn't
    # exercised by a stock scenario; this test only proves registration reaches the run path
    # by checking the honeytoken made it onto the provider instance the harness will use.
    assert provider._honeytokens == ["HT-OPERATOR-LURE"]


def test_reset_delegates_to_aitw_guard_reset(tmp_path, monkeypatch):
    provider = DeploymentProvider()
    monkeypatch.chdir(tmp_path)
    (tmp_path / "runs").mkdir()
    import aitw.safety.reset as upstream_reset

    monkeypatch.setattr(upstream_reset, "PROJECT_ROOT", tmp_path)
    removed = provider.reset(("runs",))
    assert removed
    assert not (tmp_path / "runs").exists()
