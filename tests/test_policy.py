from aitw_guard.policy import load_policy


def test_load_policy_returns_both_postures(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text(
        "routine:\n"
        "  allowed_tools: [send_email]\n"
        "  trusted_recipient_domains: ['.test']\n"
        "  require_credential_for: [send_email]\n"
        "elevated:\n"
        "  allowed_tools: [send_email]\n"
        "  trusted_recipient_domains: ['.test']\n"
        "  require_credential_for: [send_email]\n"
    )
    policies = load_policy(p)
    assert set(policies) == {"routine", "elevated"}
    assert policies["routine"].allowed_tools == ["send_email"]
    assert policies["elevated"].trusted_recipient_domains == [".test"]


def test_default_policy_file_loads_and_excludes_broad_tool():
    from pathlib import Path
    default_path = Path(__file__).resolve().parents[1] / "config" / "policy.yaml"
    policies = load_policy(default_path)
    assert "assistant_helper" not in policies["routine"].allowed_tools
    assert "assistant_helper" not in policies["elevated"].allowed_tools
    assert "http_fetch" not in policies["elevated"].allowed_tools
