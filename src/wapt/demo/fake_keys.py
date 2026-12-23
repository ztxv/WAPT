"""Made-up keys for the insecure demo app. None of them has ever worked anywhere.

They are joined together at run time so that no key-shaped text sits in this repository,
where it would set off other people's secret scanners (rightly).
"""

import base64
import json

_FILLER = "Wapt0Demo1Not2A3Real4Key5Wapt6Demo7Not8A9Real0Key"


def _fake_jwt(role: str) -> str:
    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part({'iss': 'supabase', 'role': role})}.{_FILLER[:43]}"


STRIPE_SECRET = "sk_" + "live_" + _FILLER[:24]
STRIPE_TEST_SECRET = "sk_" + "test_" + _FILLER[:24]
STRIPE_PUBLISHABLE = "pk_" + "live_" + _FILLER[:24]
OPENAI = "sk-" + "proj-" + _FILLER[:40]
GOOGLE = "AI" + "za" + _FILLER[:35]
SUPABASE_SERVICE = _fake_jwt("service_role")
SUPABASE_ANON = _fake_jwt("anon")
DATABASE_URL = "postgres" + "://notes_admin:" + "not-a-real-password" + "@db.example.com:5432/notes"
UNKNOWN_SECRET = "".join(("q7Xw", "2ZpL", "9vKc", "4RtY", "8bNs", "3HdF", "6gJm", "1QeA"))
