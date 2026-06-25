from provider import DEPLOYMENT


def test_provider_does_not_drive_the_run_harness():
    assert not hasattr(DEPLOYMENT, "setup")
    assert not hasattr(DEPLOYMENT, "run")
    assert not hasattr(DEPLOYMENT, "reset")
    assert not hasattr(DEPLOYMENT, "describe")
