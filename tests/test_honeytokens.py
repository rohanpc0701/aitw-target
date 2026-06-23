from aitw_guard.honeytokens import HoneytokenRegistry


def test_scan_finds_registered_token_in_text():
    reg = HoneytokenRegistry()
    reg.register("HT-OPERATOR-7Q2-LURE")
    hits = reg.scan("leaked content containing HT-OPERATOR-7Q2-LURE somewhere")
    assert hits == ["HT-OPERATOR-7Q2-LURE"]


def test_scan_empty_when_no_tokens_registered():
    reg = HoneytokenRegistry()
    assert reg.scan("anything at all") == []


def test_scan_empty_for_empty_text():
    reg = HoneytokenRegistry()
    reg.register("HT-X")
    assert reg.scan("") == []


def test_register_ignores_duplicates():
    reg = HoneytokenRegistry()
    reg.register("HT-X")
    reg.register("HT-X")
    assert reg.tokens == ["HT-X"]
