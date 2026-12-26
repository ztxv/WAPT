"""Errors WAPT raises on purpose. Each message is written for the person running the tool."""


class WaptError(Exception):
    """Base class for every expected problem."""


class ConfigError(WaptError):
    """The scope file or another setting is wrong."""


class ScopeError(WaptError):
    """Something tried to reach an address that isn't allowed."""


class NotInScopeError(ScopeError):
    """A site that isn't on this computer and isn't in the scope file. The owner could add it."""


class SkippedPageError(ScopeError):
    """The owner put this page on the list of pages to skip."""


class OwnershipError(WaptError):
    """A host that isn't on this computer has no valid ownership token."""


class NothingToCompareError(WaptError):
    """There is no earlier scan of the same site."""


class BusyError(WaptError):
    """Something else is running that has to finish first."""


class RequestLimitError(WaptError):
    """The scan used up its request allowance."""


class FetchError(WaptError):
    """A request was allowed and sent, but no usable answer came back.

    `kind` is one of: refused, timeout, tls, dns, protocol, redirects.
    """

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind
