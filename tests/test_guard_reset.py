from pathlib import Path

from aitw_guard.reset import reset


def test_reset_removes_runs_dir(tmp_path, monkeypatch):
    import aitw.safety.reset as upstream_reset

    monkeypatch.setattr(upstream_reset, "PROJECT_ROOT", tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "runs").mkdir()
    (tmp_path / "runs" / "marker.txt").write_text("x")

    removed = reset(("runs",))
    assert removed
    assert not (tmp_path / "runs").exists()
