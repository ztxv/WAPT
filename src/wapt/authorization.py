"""Decide whether one specific action may proceed. Never reuse an approval for a later action."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from wapt import databases, ownership, ports
from wapt.errors import ScopeError, WaptError
from wapt.scope import Scope, load_scope
from wapt.skip import require_not_skipped
from wapt.urls import Url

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
        reserve: Callable[[Url], list[str]],
        skip_pages: tuple[str, ...] = (),
    ):
        self._scope, self._site = scope, target
        self._ports = {target.port} | ({http_port} if http_port else set())
        self._verifier = verifier
        self._reserve = reserve
        self._skip_pages = skip_pages

    def require_destination(self, url: Url) -> None:
        self._scope.require(url)
        allowed = self._ports if url.is_local else self._ports | {80, 443}
        if url.port not in allowed:
            raise ScopeError(
                f"Refused: port {url.port} on {url.host} is a different app from the one being scanned."
            )
        require_not_skipped(url.path, self._skip_pages)

    def _require_target(self, url: Url, *, fresh: bool = False) -> ownership.VerifiedToken | None:
        self.require_destination(url)
        return self._verifier.prove(url, fresh=fresh)

    def target(self, url: Url, *, fresh: bool = False) -> Decision[ownership.VerifiedToken | None]:
        """Check scope, port and ownership. This alone never authorizes a send."""
        try:
            return Decision(self._require_target(url, fresh=fresh))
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

    def port(self, numbers: tuple[int, ...], message: bytes = ports.LISTEN) -> Decision[None]:
        """Authorize opening ports on the site's own server, and saying one of the greetings in ports.py. Never on this computer."""
        try:
            self._scope.require(self._site)
            self._verifier.prove(self._site)
            ports.require_harmless(self._site, numbers, message)
        except WaptError as error:
            return Decision(error)
        return Decision(None)

    def database(self, url: Url, method: str, headers: dict[str, str], max_bytes: int) -> Decision[ApprovedRequest]:
        """Authorize one question to the database behind the site. It's the only thing that may go to a host outside the scope file.

        The site itself still has to be allowed and verified, and only the questions listed in databases.py may be asked.
        """
        try:
            self._scope.require(self._site)
            self._verifier.prove(self._site)
            databases.require_harmless(self._site, url, method, headers)
            addresses = tuple(self._reserve(url))
            return Decision(ApprovedRequest(url, method, tuple(headers.items()), max_bytes, addresses))
        except WaptError as error:
            return Decision(error)
