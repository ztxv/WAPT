"""Decide whether one specific action may proceed. Never reuse an approval for a later action."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from wapt import ownership
from wapt.errors import ScopeError, WaptError
from wapt.scope import Scope, load_scope
from wapt.urls import Url

if TYPE_CHECKING:
    from wapt.client import Response

ALLOWED_METHODS = frozenset({"GET", "OPTIONS"})
ALLOWED_EXTRA_HEADERS = frozenset({"Origin", "Access-Control-Request-Method"})


@dataclass(frozen=True)
class Decision[T]:
    """One yes/no answer. Keep the original refusal so the dashboard can explain it."""

    _result: T | WaptError

    @property
    def allowed(self) -> bool:
        return not isinstance(self._result, WaptError)

    def __bool__(self) -> bool:
        return self.allowed

    def require(self) -> T:
        """Stop on refusal before handing a caller the approved result."""
        if isinstance(self._result, WaptError):
            raise self._result
        return self._result


def queue_job(target: Url, scope_file: Path, token_file: Path) -> Decision[None]:
    """Authorize dashboard queue admission only. This does no network I/O."""
    try:
        load_scope(scope_file).require(target)
        ownership.require_previous_proof(target, token_file)
    except WaptError as error:
        return Decision(error)
    return Decision(None)


@dataclass(frozen=True)
class ApprovedRequest:
    """Keep the approved URL, request details and validated addresses together."""

    url: Url
    method: str
    headers: tuple[tuple[str, str], ...]
    max_bytes: int
    addresses: tuple[str, ...]


class ScanPolicy:
    """One client's policy. Recheck every request even after proving ownership."""

    def __init__(
        self,
        scope: Scope,
        target: Url,
        http_port: int | None,
        verifier: ownership.Verifier,
        send: Callable[[ApprovedRequest], Response],
        reserve: Callable[[Url], list[str]],
    ):
        self._scope = scope
        self._ports = {target.port} | ({http_port} if http_port else set())
        self._verifier = verifier
        self._send = send
        self._reserve = reserve

    def require_destination(self, url: Url) -> None:
        self._scope.require(url)
        allowed = self._ports if url.is_local else self._ports | {80, 443}
        if url.port not in allowed:
            raise ScopeError(
                f"Refused: port {url.port} on {url.host} is a different app from the one being scanned."
            )

    def _read_challenge(self, url: Url) -> Response:
        """The only pre-proof HTTP operation is a bounded GET with no redirects."""
        challenge = url.with_path(ownership.WELL_KNOWN_PATH)
        self.require_destination(challenge)
        return self._send(ApprovedRequest(challenge, "GET", (), 1_000, tuple(self._reserve(challenge))))

    def _require_target(self, url: Url) -> ownership.VerifiedToken | None:
        self.require_destination(url)
        return self._verifier.prove(url, self._read_challenge)

    def target(self, url: Url) -> Decision[ownership.VerifiedToken | None]:
        """Check scope, port and ownership. This alone never authorizes a send."""
        try:
            return Decision(self._require_target(url))
        except WaptError as error:
            return Decision(error)

    def request(self, url: Url, method: str, headers: dict[str, str], max_bytes: int) -> Decision[ApprovedRequest]:
        """Authorize one send, including its pinned addresses and a single request slot."""
        try:
            if method not in ALLOWED_METHODS:
                raise ScopeError(f"Refused: WAPT only sends read-only requests, not {method}.")
            fields = tuple(headers.items())
            if any(name not in ALLOWED_EXTRA_HEADERS for name, _ in fields):
                raise ScopeError("Refused: WAPT doesn't send custom headers beyond its CORS test.")
            self._require_target(url)
            addresses = tuple(self._reserve(url))
            return Decision(ApprovedRequest(url, method, fields, max_bytes, addresses))
        except WaptError as error:
            return Decision(error)
