from pathlib import Path

import pytest
from helpers import write_scope

from wapt.errors import ConfigError, ScopeError
from wapt.scope import load_scope
from wapt.urls import is_local_host, parse_url

REPO = Path(__file__).parent.parent


def test_the_shipped_scope_file_lists_only_localhost():
    assert [site.host for site in load_scope(REPO / "scope.toml").sites] == ["localhost"]


def test_only_exact_hosts_are_allowed(tmp_path):
    scope = load_scope(write_scope(tmp_path, "example.com"))
    assert scope.allows("example.com")
    for other in ("www.example.com", "example.com.evil.test", "evilexample.com", "localhost", "127.0.0.1"):
        assert not scope.allows(other)
        with pytest.raises(ScopeError, match="not in the scope file"):
            scope.require(parse_url(f"http://{other}/"))


@pytest.mark.parametrize(
    "text, message",
    [
        ('[[sites]]\nhost = "*.example.com"', "wildcards"),
        ('[[sites]]\nname = "x"', "no host"),
        ('[[sites]]\nhost = "a.com"\nhots = "b.com"', "unknown setting"),
        ('[[sites]]\nhost = "a.com"\n[[sites]]\nhost = "A.com."', "twice"),
        ('[[sites]]\nhost = "a.com"\nurl = "https://b.com/"', "different host"),
        ('[[sites]]\nhost = 5', "text in quotes"),
        ("[limits]\nrequests_per_second = 1000", "no more than 10"),
        ("[limits]\nmax_requests = 99999", "no more than 500"),
        ("[limits]\ntimeout_seconds = 0", "above 0"),
        ("[limits]\nmax_pages = true", "must be a number"),
        ("not toml", "can't be read"),
    ],
)
def test_mistakes_in_the_scope_file_are_errors(tmp_path, text, message):
    path = tmp_path / "scope.toml"
    path.write_text(text, "utf-8")
    with pytest.raises(ConfigError, match=message):
        load_scope(path)


def test_missing_scope_file_says_what_to_do(tmp_path):
    with pytest.raises(ConfigError, match="No scope file"):
        load_scope(tmp_path / "scope.toml")


def test_a_scope_file_saved_by_notepad_still_loads(tmp_path):
    path = tmp_path / "scope.toml"
    path.write_bytes(b'\xef\xbb\xbf[[sites]]\r\nhost = "localhost"\r\n')
    assert load_scope(path).allows("localhost")


@pytest.mark.parametrize(
    "address",
    [
        "ftp://localhost/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://localhost@evil.test/",
        "http://user:pass@localhost/",
        "http://localhost\\@evil.test/",
        "http://local host/",
        "http://localhost/\r\nX-Injected: 1",
        "http://localhost:99999/",
        "http://localhost:0/",
        "http:///path",
        "localhost:3000",
        "",
    ],
)
def test_ambiguous_addresses_are_rejected(address):
    with pytest.raises(ScopeError):
        parse_url(address)


def test_host_names_are_normalised():
    assert parse_url("HTTP://LocalHost.:80/a").origin == "http://localhost"
    assert parse_url("http://[::1]:3000/").host == "::1"
    assert parse_url("https://bücher.example/ü").host == "xn--bcher-kva.example"


def test_only_this_computer_counts_as_local():
    assert all(map(is_local_host, ("localhost", "127.0.0.1", "127.9.9.9", "::1")))
    assert not any(map(is_local_host, ("localhost.evil.test", "127.1", "10.0.0.1", "0.0.0.0", "2130706433")))
