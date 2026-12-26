"""Offline authorization decisions. No scan worker or real DNS needed."""

import pytest
from helpers import client_for, settings_for

from wapt import authorization, ownership
from wapt.api.jobs import Jobs
from wapt.client import Response
from wapt.errors import NotInScopeError, OwnershipError, RequestLimitError, ScopeError
from wapt.scope import load_scope
from wapt.urls import parse_url

TARGET = parse_url("https://app.example/")


def test_queue_decision_preserves_the_reason_and_never_grants_live_access(tmp_path):
    settings = settings_for(tmp_path, TARGET.host)
    outside = authorization.queue_job(parse_url("https://other.example"), settings.scope_file, settings.token_file)
    assert outside.allowed is False and not outside
    with pytest.raises(NotInScopeError):
        outside.require()

    waiting = authorization.queue_job(TARGET, settings.scope_file, settings.token_file)
    assert waiting.allowed is False
    with pytest.raises(OwnershipError):
        Jobs(settings).start(str(TARGET))

    ownership.remember_proof(settings.token_file, TARGET.host, "file")
    queued = authorization.queue_job(TARGET, settings.scope_file, settings.token_file)
    assert queued.allowed is True and queued
    client = client_for(tmp_path, str(TARGET), TARGET.host, txt_lookup=pytest.fail, resolve=pytest.fail)
    with pytest.raises(OwnershipError):
        client.fetch(TARGET)
    assert client.requests_sent == 0
    assert not ownership.load_proofs(settings.token_file)


def test_even_a_direct_proof_check_requires_scope(tmp_path):
    client = client_for(tmp_path, str(TARGET), txt_lookup=pytest.fail, resolve=pytest.fail)
    with pytest.raises(NotInScopeError):
        client.prove_ownership(TARGET)


def test_live_proof_does_not_approve_an_unsafe_destination(tmp_path):
    token = ownership.create_token(TARGET.host, tmp_path / "tokens.json")
    client = client_for(
        tmp_path, str(TARGET), TARGET.host, txt_lookup=lambda _: [ownership.proof_text(token)],
        resolve=lambda *_: ["127.0.0.1"], connect=pytest.fail,
    )
    assert client.prove_ownership(TARGET).how == "dns"
    denied = client._policy.request(TARGET, "GET", {}, 100)
    assert denied.allowed is False
    with pytest.raises(ScopeError, match="private network"):
        denied.require()
    assert client.requests_sent == 0


def test_each_request_needs_its_own_approval_and_budget(tmp_path):
    client = client_for(
        tmp_path, "http://localhost/", extra="[limits]\nmax_requests = 1\n",
        resolve=lambda *_: ["127.0.0.1"], connect=pytest.fail,
    )
    target = client.target
    headers = {"Origin": "https://origin.example"}
    first = client._policy.request(target, "GET", headers, 100)
    assert first.allowed is True
    headers.clear()
    request = first.require()
    assert request.url == target and request.addresses == ("127.0.0.1",)
    assert request.headers == (("Origin", "https://origin.example"),)
    second = client._policy.request(target, "GET", {}, 100)
    assert second.allowed is False
    with pytest.raises(RequestLimitError):
        second.require()
    assert client.requests_sent == 1


def test_challenge_is_the_only_preapproval_request_and_retains_the_reason(tmp_path):
    settings = settings_for(tmp_path, TARGET.host)
    ownership.create_token(TARGET.host, settings.token_file)
    sent = []

    def missing(request):
        sent.append(request)
        return Response(request.url, 404, ())

    policy = authorization.ScanPolicy(
        scope=load_scope(settings.scope_file), target=TARGET, http_port=None,
        verifier=ownership.Verifier(settings.token_file, lambda _: []),
        send=missing, reserve=lambda _: ["93.184.215.14"],
    )
    denied = policy.request(parse_url("https://app.example/page?q=1"), "OPTIONS", {"Origin": "x"}, 5000)
    assert denied.allowed is False
    with pytest.raises(ownership.ProofPending) as caught:
        denied.require()
    assert caught.value.reason == "file_missing"
    assert sent == [authorization.ApprovedRequest(
        TARGET.with_path(ownership.WELL_KNOWN_PATH), "GET", (), 1000, ("93.184.215.14",)
    )]
