import time

import pytest
from helpers import HTML, JS, check, scan, serve
from test_masking import KEYS

from wapt.checks.frontend_secrets import _keys_in, looks_random
from wapt.demo import fake_keys

PAGE = (200, HTML, '<html><script src="/a.js"></script>')


def secrets(result):
    return [f for f in result["findings"] if f["check"] == "secrets"]


def test_the_insecure_demo_is_caught(demo_results):
    found = [(f["rule_id"], f["evidence"][2]["value"]) for f in secrets(demo_results["insecure"])]
    assert sorted(found) == [
        ("SECRETS-001", "openai"), ("SECRETS-001", "stripeSecret"), ("SECRETS-001", "supabaseAdmin"),
        ("SECRETS-002", "stripeTest"), ("SECRETS-003", "mapsKey"), ("SECRETS-004", "adminSecret"),
    ]  # fmt: skip


def test_the_fixed_demo_is_quiet_and_its_public_keys_are_explained(demo_results):
    result = check(demo_results["fixed"], "secrets")
    assert result["status"] == "passed"
    assert len(result["notes"]) == 2 and all("meant to be public" in note for note in result["notes"])


def test_no_demo_key_appears_in_full_anywhere(tmp_path, demos, capsys):
    """Runs the real command with full logging on, then looks in every file and every line printed."""
    from helpers import FAST, settings_for

    from wapt.cli import print_summary
    from wapt.engine import run_scan

    demo = demos["insecure"]
    settings = settings_for(tmp_path)
    print_summary(run_scan(demo.https_url, settings, local_ca_file=demo.ca_file, client_options=FAST))
    text = capsys.readouterr().out + "".join(
        path.read_text("utf-8") for path in settings.scans_dir.rglob("*") if path.is_file()
    )
    assert "sk_live_****" in text
    values = [value for name, value in vars(fake_keys).items() if name.isupper() and isinstance(value, str)]
    assert len(values) >= 10
    for value in values:
        assert value not in text and value[-20:] not in text


@pytest.mark.parametrize(
    "label, rule",
    [
        ("Stripe or Clerk live secret key", "SECRETS-001"),
        ("Supabase service_role key", "SECRETS-001"),
        ("Private key", "SECRETS-001"),
        ("Database address with a password", "SECRETS-001"),
        ("Stripe or Clerk test secret key", "SECRETS-002"),
        ("Google API key", "SECRETS-003"),
        ("Signed token (JWT)", "SECRETS-004"),
        ("Supabase anon key", None),
        ("Stripe or Clerk publishable key", None),
    ],
)
def test_public_and_secret_keys_are_told_apart(tmp_path, label, rule):
    with serve({"/": PAGE, "/a.js": (200, JS, f"const k = `{KEYS[label]}`;")}) as site:
        result = scan(tmp_path, site.url)
    assert [f["rule_id"] for f in secrets(result)] == ([rule] if rule else [])
    assert KEYS[label] not in str(result)


def test_a_key_used_twice_is_one_finding_that_lists_both_places(tmp_path):
    key = KEYS["OpenAI API key"]
    page = (200, HTML, f'<html>\n<script>const k="{key}"</script><script src="/a.js"></script>')
    with serve({"/": page, "/a.js": (200, JS, f"x('{key}')")}) as site:
        found = secrets(scan(tmp_path, site.url))
    assert len(found) == 1
    assert found[0]["evidence"][-1]["value"] == f"{site.url}/ (line 2)\n{site.url}/a.js (line 1)"


def test_a_script_that_cannot_be_read_is_not_a_pass(tmp_path):
    with serve({"/": PAGE}) as site:
        result = check(scan(tmp_path, site.url), "secrets")
    assert result["status"] == "could_not_check" and "/a.js is used by a page" in result["problems"][0]


@pytest.mark.parametrize(
    "code, found",
    [
        ('apiSecret:"RANDOM"', True),
        ("const API_KEY = 'RANDOM'", True),
        ('"client_secret": "HEX"', True),
        ('passwordLabel:"forgot-password-page-title-2"', False),
        ('publicApiKey:"RANDOM"', False),
        ('className:"RANDOM"', False),
        ('tokenUrl:"/Api/v1/auth/Token/refresh/2024"', False),
        ("password: process.env.DATABASE_PASSWORD_2A", False),
    ],
)
def test_unknown_keys_are_only_reported_when_name_and_value_both_fit(code, found):
    code = code.replace("RANDOM", fake_keys.UNKNOWN_SECRET[:24]).replace("HEX", "0123456789abcdef" * 2)
    assert bool(_keys_in(code)) is found


def test_ordinary_words_do_not_look_random():
    assert not looks_random("PleaseEnterYourPasswordAgain") and looks_random(fake_keys.UNKNOWN_SECRET)


@pytest.mark.parametrize("piece", ["a", "secret", "apiKey:'", "function e(t){return t.token}", "x='AAAAAAAAAAAAAAAAAAAAAAAA1a';"])
def test_big_and_hostile_scripts_are_read_quickly(piece):
    text = piece * (1_500_000 // len(piece))
    started = time.perf_counter()
    _keys_in(text)
    assert time.perf_counter() - started < 8
