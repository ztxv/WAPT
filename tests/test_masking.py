import base64
import json
import logging

import pytest

from wapt.masking import RedactingFormatter, clean, redact
from wapt.patterns import find_keys


def jwt(**claims):
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.{'c2lnbmF0dXJl' * 3}"


# Joined at run time so that no key-shaped text is ever stored in this repository.
BODY = "".join(("aB3dE5fG", "7hJ9kL1m", "N3pQ5rS7", "tU9vW1xY", "3zA5bC7d", "E9fG"))
KEYS = {
    "Stripe or Clerk live secret key": "sk_" + "live_" + BODY[:24],
    "Stripe or Clerk test secret key": "sk_" + "test_" + BODY[:24],
    "Stripe or Clerk publishable key": "pk_" + "live_" + BODY[:24],
    "Anthropic API key": "sk-" + "ant-api03-" + BODY,
    "OpenAI API key": "sk-" + "proj-" + BODY,
    "AWS access key ID": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
    "GitHub token": "gh" + "p_" + BODY[:36],
    "Google API key": "AI" + "za" + BODY[:35],
    "Supabase secret key": "sb_" + "secret_" + BODY[:24],
    "Supabase service_role key": jwt(role="service_role"),
    "Supabase anon key": jwt(role="anon"),
    "Signed token (JWT)": jwt(sub="1234567890"),
    "Database address with a password": "postgres" + "://admin:" + "hunter2" * 2 + "@db.example.com/app",
    "Private key": "-----BEGIN " + "PRIVATE KEY-----\n" + BODY + "\n-----END " + "PRIVATE KEY-----",
}


@pytest.mark.parametrize("label", KEYS)
def test_each_kind_of_key_is_recognised_and_masked(label):
    key = KEYS[label]
    found = list(find_keys(f'const k = "{key}";'))
    assert [match.kind.label for match in found] == [label]
    masked = redact(f'const k = "{key}";')
    assert key not in masked and "****" in masked
    assert BODY[:12] not in masked and "hunter2" not in masked


def test_masked_text_can_be_masked_again_without_changing():
    for key in KEYS.values():
        once = redact(f"value {key} end")
        assert redact(once) == once


@pytest.mark.parametrize(
    "text",
    ["DB_PASSWORD=correcthorse", 'api_key: "abcdefgh"', "https://bob:correcthorse@site.test/", "token = 'correcthorse'"],
)
def test_passwords_without_a_known_shape_are_masked(text):
    assert "correcthorse" not in redact(text) and "abcdefgh" not in redact(text)


def test_ordinary_text_is_left_alone():
    for text in ("default-src 'self'; script-src 'self'", "http://localhost:3000/task-list-overview", "SameSite=Lax"):
        assert clean(text) == text


def test_hidden_characters_and_nonces_are_removed_and_long_text_is_cut():
    assert clean("a\x00b\u202ec\x1b[31m") == "abc[31m"
    assert clean("script-src 'nonce-abc123'") == "script-src 'nonce-...'"
    assert clean("x" * 5000).endswith("[cut short]")


def test_a_key_split_by_the_length_limit_is_still_masked():
    key = KEYS["Stripe or Clerk live secret key"]
    assert key[:20] not in clean("x " * 290 + key)


def test_logs_are_masked_even_in_tracebacks():
    key = KEYS["Stripe or Clerk live secret key"]
    try:
        raise ValueError(f"bad key {key}")
    except ValueError as error:
        record = logging.LogRecord("wapt", 40, "f", 1, "saw %s", (key,), (type(error), error, error.__traceback__))
    line = RedactingFormatter("%(message)s").format(record)
    assert key not in line and line.count("sk_live_****") >= 2


@pytest.mark.parametrize("piece", ["x", "token", "eyJ", "eyJaaaaaaaaa.", "sk-", "SG.", "://a:", "-----BEGIN PRIVATE KEY-----", "secret=", "' ", "redis://:"])
def test_no_text_can_make_masking_slow(piece):
    """Scanned sites choose this text, so it must not be able to stall WAPT."""
    import time

    started = time.perf_counter()
    redact(piece * (200_000 // len(piece)))
    assert time.perf_counter() - started < 3
