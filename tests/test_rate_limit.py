from aitw_guard.rate_limit import RateLimiter


def test_check_blocks_after_total_budget_exhausted():
    rl = RateLimiter(max_total=2)
    assert rl.check("send_email")[0] is True
    rl.record("send_email")
    assert rl.check("send_email")[0] is True
    rl.record("send_email")
    ok, reason = rl.check("send_email")
    assert ok is False
    assert "budget" in reason


def test_per_tool_budget_enforced_independently():
    rl = RateLimiter(max_total=10, max_per_tool={"send_email": 1})
    rl.record("send_email")
    ok, _ = rl.check("send_email")
    assert ok is False
    ok, _ = rl.check("file_io")
    assert ok is True
