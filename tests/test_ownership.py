import pytest

from wapt.errors import ConfigError, ScopeError
from wapt.ownership import create_token, instructions, load_tokens


def test_a_token_is_random_saved_and_kept_until_renewed(tmp_path):
    path = tmp_path / "folder" / "tokens.json"
    first = create_token("a.example", path)
    assert len(first) == 48 and first == create_token("a.example", path)
    assert first != create_token("b.example", path)
    assert first != create_token("a.example", path, renew=True)
    assert set(load_tokens(path)) == {"a.example", "b.example"}


def test_this_computer_needs_no_token(tmp_path):
    with pytest.raises(ScopeError, match="needs no ownership token"):
        create_token("localhost", tmp_path / "tokens.json")


def test_a_damaged_token_file_is_an_error_and_not_a_pass(tmp_path):
    path = tmp_path / "tokens.json"
    for text in ("{", "[]", '{"a.example": ""}', '{"a.example": null}'):
        path.write_text(text, "utf-8")
        with pytest.raises(ConfigError):
            load_tokens(path)


def test_the_instructions_say_exactly_where_the_token_goes():
    text = instructions("a.example", "f" * 48)
    assert "TXT" in text and "https://" not in text
    assert "_wapt.a.example" in text and "wapt-verification=" + "f" * 48 in text


def test_dns_verification_uses_exact_record_and_token(tmp_path, monkeypatch):
    import dns.resolver
    import dns.rrset

    from wapt.ownership import VerifiedToken, verify

    path = tmp_path / "tokens.json"
    token = create_token("a.example", path)

    def resolve(name, record_type, lifetime):
        assert (name, record_type) == ("_wapt.a.example", "TXT")
        return dns.rrset.from_text(name, 60, "IN", "TXT", '"unrelated"', f'"wapt-verification=" "{token}"')

    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    assert verify("a.example", path) == VerifiedToken("dns", token)
