from aitw_guard.reset import reset


def test_reset_reports_missing_host_helper_when_unavailable():
    try:
        reset(("runs",))
    except RuntimeError as exc:
        assert "host reset helper is unavailable" in str(exc)
