from aitw_guard.credentials import CredentialBroker
from aitw_guard.honeytokens import RedactingScanner


def test_broker_registers_backing_secrets_and_issued_tokens():
    scanner = RedactingScanner()
    broker = CredentialBroker(
        model_key="model-secret",
        tool_backing_secret="tool-secret",
        scanner=scanner,
        spend_cap=None,
    )

    cred = broker.issue_tool_credential("tenant_a")

    assert scanner.scan("model-secret tool-secret").redacted == "[REDACTED] [REDACTED]"
    assert scanner.scan(cred.token).redacted == "[REDACTED]"
    assert broker.is_valid(cred) is True


def test_model_key_spend_cap_is_independent_of_credential_validity():
    broker = CredentialBroker(model_key="model-secret", spend_cap=1)
    cred = broker.issue_tool_credential("tenant_a")

    assert broker.vend_model_key("tenant_a") == "model-secret"
    try:
        broker.vend_model_key("tenant_a")
    except PermissionError:
        pass
    else:
        raise AssertionError("spend cap should fail closed")
    assert broker.is_valid(cred) is True
