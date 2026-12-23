"""What known API keys look like, and whether each kind is meant to be public.

Used twice: by the masking code, so no key is ever written down in full, and by the
"secrets in front-end code" check, so both always agree on what a key is.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass

# How exposed a key of this kind is allowed to be.
SECRET = "secret"  # must never reach a browser
TEST_SECRET = "test-secret"  # a secret, but for a test mode with no real money or data
RESTRICT = "restrict"  # fine in a browser only if it's locked down in the provider's console
PUBLIC = "public"  # designed to be seen by everyone


@dataclass(frozen=True)
class KeyKind:
    label: str
    exposure: str
    regex: re.Pattern[str]
    prefix: str = ""  # the part that says what kind of key it is; safe to show


def _kind(label: str, exposure: str, pattern: str, prefix: str = "") -> KeyKind:
    # The lookbehind stops a match starting in the middle of a longer word.
    return KeyKind(label, exposure, re.compile(r"(?<![A-Za-z0-9_])" + pattern), prefix)


KEY_KINDS: tuple[KeyKind, ...] = (
    _kind("Stripe or Clerk live secret key", SECRET, r"sk_live_[A-Za-z0-9]{16,}", "sk_live_"),
    _kind("Stripe live restricted key", SECRET, r"rk_live_[A-Za-z0-9]{16,}", "rk_live_"),
    _kind("Stripe webhook secret", SECRET, r"whsec_[A-Za-z0-9+/=]{24,}", "whsec_"),
    _kind("Stripe or Clerk test secret key", TEST_SECRET, r"[sr]k_test_[A-Za-z0-9]{16,}", "sk_test_"),
    _kind("Stripe or Clerk publishable key", PUBLIC, r"pk_live_[A-Za-z0-9]{16,}", "pk_live_"),
    _kind("Stripe or Clerk test publishable key", PUBLIC, r"pk_test_[A-Za-z0-9]{16,}", "pk_test_"),
    _kind("Anthropic API key", SECRET, r"sk-ant-[A-Za-z0-9_-]{20,}", "sk-ant-"),
    _kind("OpenAI API key", SECRET, r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}", "sk-"),
    _kind("OpenAI API key", SECRET, r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}", "sk-"),
    _kind("OpenRouter API key", SECRET, r"sk-or-v1-[a-f0-9]{32,}", "sk-or-"),
    _kind("Groq API key", SECRET, r"gsk_[A-Za-z0-9]{40,}", "gsk_"),
    _kind("Hugging Face token", SECRET, r"hf_[A-Za-z0-9]{30,}", "hf_"),
    _kind("AWS access key ID", SECRET, r"(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Za-z0-9])", "AKIA"),
    _kind("GitHub token", SECRET, r"gh[pousr]_[A-Za-z0-9]{36,}", "gh"),
    _kind("GitHub fine-grained token", SECRET, r"github_pat_[A-Za-z0-9_]{50,}", "github_pat_"),
    _kind("GitLab token", SECRET, r"glpat-[A-Za-z0-9_-]{20,}", "glpat-"),
    _kind("Slack token", SECRET, r"xox[abeprs]-[A-Za-z0-9-]{20,}", "xox"),
    _kind("SendGrid API key", SECRET, r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}", "SG."),
    _kind("Resend API key", SECRET, r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}", "re_"),
    _kind("npm token", SECRET, r"npm_[A-Za-z0-9]{36}", "npm_"),
    _kind("Google OAuth client secret", SECRET, r"GOCSPX-[A-Za-z0-9_-]{24,}", "GOCSPX-"),
    _kind("Google API key", RESTRICT, r"AIza[A-Za-z0-9_-]{35}", "AIza"),
    _kind("Mapbox secret token", SECRET, r"sk\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", "sk."),
    _kind("Mapbox public token", PUBLIC, r"pk\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", "pk."),
    _kind("PostHog project key", PUBLIC, r"phc_[A-Za-z0-9]{30,}", "phc_"),
    _kind("Supabase secret key", SECRET, r"sb_secret_[A-Za-z0-9_-]{16,}", "sb_secret_"),
    _kind("Supabase publishable key", PUBLIC, r"sb_publishable_[A-Za-z0-9_-]{16,}", "sb_publishable_"),
    _kind(
        "Private key",
        SECRET,
        r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----(?:(?!-----END)[\s\S]){20,8000}(?:-----END [A-Z ]{0,20}PRIVATE KEY-----)?",
        "-----BEGIN PRIVATE KEY-----",
    ),
    _kind(
        "Database address with a password",
        SECRET,
        r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^\s:/@\"'`]{0,80}:[^\s/@\"'`$<{]{3,200}@[^\s\"'`]{3,200}",
        "",
    ),
)

_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}")

JWT_SERVICE = KeyKind("Supabase service_role key", SECRET, _JWT, "eyJ")
JWT_ANON = KeyKind("Supabase anon key", PUBLIC, _JWT, "eyJ")
JWT_OTHER = KeyKind("Signed token (JWT)", "unknown", _JWT, "eyJ")


@dataclass(frozen=True)
class KeyMatch:
    kind: KeyKind
    value: str
    start: int
    end: int

    @property
    def masked(self) -> str:
        return mask_value(self.value, self.kind.prefix)


def mask_value(value: str, prefix: str = "") -> str:
    """Hide a key, keeping only its type prefix and, if it's long enough, its last 4 characters."""
    shown = prefix if value.startswith(prefix) else ""
    hidden = value[len(shown) :]
    if shown.startswith("-----") or "://" in value or len(hidden) < 16:
        return f"{shown}****"
    return f"{shown}****{hidden[-4:]}"


def _jwt_kind(token: str) -> KeyKind:
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        role = claims.get("role")
    except (ValueError, AttributeError):
        return JWT_OTHER
    return {"service_role": JWT_SERVICE, "anon": JWT_ANON}.get(role, JWT_OTHER) if isinstance(role, str) else JWT_OTHER


def find_keys(text: str) -> Iterator[KeyMatch]:
    """Yield every recognised key, in the order it appears."""
    found: list[KeyMatch] = []
    for kind in KEY_KINDS:
        found.extend(KeyMatch(kind, m.group(), m.start(), m.end()) for m in kind.regex.finditer(text))
    found.extend(KeyMatch(_jwt_kind(m.group()), m.group(), m.start(), m.end()) for m in _JWT.finditer(text))
    last_end = -1
    for match in sorted(found, key=lambda m: (m.start, -m.end)):
        if match.start >= last_end:
            last_end = match.end
            yield match
