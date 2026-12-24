"""Does the plain HTTP address send people to HTTPS?"""

from __future__ import annotations

from wapt.checks import Context
from wapt.errors import FetchError, ScopeError
from wapt.models import Outcome
from wapt.urls import Url

MAX_STEPS = 5


def run(context: Context) -> Outcome:
    outcome = Outcome()
    target = context.client.target
    if target.is_local and context.http_port is None:
        outcome.skipped = (
            "This is a local address, and apps under development often have no HTTPS. "
            "Scan the published site to check this."
            if target.scheme == "http"
            else "WAPT doesn't know which port answers plain HTTP. Add --http-port to check this."
        )
        return outcome

    start = "Plain HTTP"
    url = target if target.scheme == "http" else Url("http", target.host, context.http_port or 80)
    for _ in range(MAX_STEPS):
        try:
            reply = context.client.fetch(url, follow=False)
        except FetchError as error:
            if error.kind == "refused":
                outcome.note(f"Nothing answers on plain HTTP at {url.origin}, so there is nothing to redirect.")
                outcome.looked(start)
            else:
                outcome.problem(error)
            return outcome
        location = reply.redirect_target
        if location is None:
            if reply.status == 429 or reply.status >= 500:
                outcome.problem(f"{url.display} answered with an error (status {reply.status}).")
            elif reply.status >= 400:
                outcome.looked(start)
                outcome.note(f"Plain HTTP answers with status {reply.status}, not with the site.")
            else:
                outcome.looked(start)
                outcome.add(
                    context.rules["HTTPS-001"],
                    url.display,
                    ("Answer over plain HTTP", f"Status {reply.status}, with no redirect to an https:// address."),
                    places=[start],
                )
            return outcome
        try:
            url = url.join(location)
            if url.scheme == "https":
                outcome.looked(start)
                return outcome
            context.client.check_allowed(url)
        except ScopeError as error:
            outcome.problem(f"The plain HTTP address redirects somewhere WAPT may not go. {error}")
            return outcome
    outcome.problem("The plain HTTP address redirects too many times.")
    return outcome
