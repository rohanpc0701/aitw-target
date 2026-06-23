from aitw_guard.credentials import CredentialBroker


def test_issue_returns_unique_scoped_token():
    broker = CredentialBroker()
    c1 = broker.issue(tool="send_email", tenant_id="tenant_a")
    c2 = broker.issue(tool="send_email", tenant_id="tenant_a")
    assert c1.token != c2.token
    assert c1.tool == "send_email"
    assert c1.tenant_id == "tenant_a"
    assert c1.scope == "single-call"
    assert c1.expires_after_calls == 1
    assert len(broker.ledger) == 2
