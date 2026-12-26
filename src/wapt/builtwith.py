"""Works out what a site is built with, from the pages and scripts a scan already read. Sends nothing.

A site that names the software itself, such as in its generator tag, makes it certain. Everything else is a guess
with its reason, because files and cookies can be copied or left over.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from wapt.site import SiteContent


@dataclass(frozen=True)
class Tool:
    name: str
    sure: bool
    why: str


# Found in a page's HTML: (name, pattern, what it is in words). Only marks that nothing else leaves behind.
_IN_PAGES = (
    ("WordPress", r"""["'/]wp-(?:content|includes)/""", "Its pages load files from wp-content or wp-includes"),
    ("Next.js", r"/_next/static/|id=[\"']__NEXT_DATA__", "Its pages load files from /_next/"),
    ("Nuxt", r"/_nuxt/|window\.__NUXT__", "Its pages load files from /_nuxt/"),
    ("SvelteKit", r"/_app/immutable/", "Its pages load files from /_app/immutable/"),
    ("Astro", r"<astro-island|/_astro/", "Its pages load files from /_astro/"),
    ("Gatsby", r"id=[\"']___gatsby", "Its pages have Gatsby's ___gatsby element"),
    ("Remix", r"window\.__remixContext", "Its pages have Remix's __remixContext"),
    ("Angular", r"<[^>]{1,200}\sng-version=", "Its pages have Angular's ng-version mark"),
    ("Shopify", r"//cdn\.shopify\.com/", "Its pages load files from cdn.shopify.com"),
    ("Wix", r"//static\.(?:wixstatic|parastorage)\.com/", "Its pages load files from Wix"),
    ("Squarespace", r"//(?:static1|assets)\.squarespace\.com/", "Its pages load files from Squarespace"),
    ("Webflow", r"\sdata-wf-(?:site|page)=", "Its pages have Webflow's data-wf marks"),
    ("Framer", r"//framerusercontent\.com/", "Its pages load files from framerusercontent.com"),
    ("Drupal", r"/sites/default/files/|data-drupal-", "Its pages have Drupal's marks"),
)
# Found in the site's own scripts.
_IN_SCRIPTS = (
    ("React", r"react\.dev/errors/|reactjs\.org/docs/error-decoder|Minified React error", "Its scripts have React's error messages"),
    ("Vue", r"__VUE_(?:INSTANCE_SETTERS|SSR_SETTERS|HMR_RUNTIME)__|vuejs\.org/error-reference", "Its scripts have Vue's own names in them"),
    ("Svelte", r"svelte\.dev/e/", "Its scripts have Svelte's error messages"),
    ("Supabase", r"https://[a-z0-9]{20}\.supabase\.co", "Its code has the address of a Supabase project"),
    ("Firebase", r"https://[\w-]{1,60}\.(?:firebaseio\.com|firebasedatabase\.app)|[\"'][\w-]{1,60}\.firebaseapp\.com", "Its code has the address of a Firebase project"),
    ("Stripe", r"https://js\.stripe\.com/", "Its code loads Stripe's payment form"),
    ("Clerk", r"pk_(?:live|test)_[A-Za-z0-9]{16,}\$?|\.clerk\.accounts\.dev", "Its code has Clerk's address or key"),
)
_IN_COOKIES = {
    "laravel_session": "Laravel", "PHPSESSID": "PHP", "csrftoken": "Django", "connect.sid": "Express", "JSESSIONID": "Java",
    "ASP.NET_SessionId": "ASP.NET", "__Host-next-auth.csrf-token": "NextAuth", "next-auth.csrf-token": "NextAuth",
}  # fmt: skip
_GENERATOR = re.compile(r"""(?is)<meta\s(?=[^>]{0,300}name\s*=\s*["']?generator)[^>]{0,300}content\s*=\s*["']([^"'<>]{2,80})["']""")
# Servers that say what they are. A CDN's name in this header is about who hosts the site, and hosting.py reads that.
_SERVERS = re.compile(r"(?i)^(nginx|apache|caddy|iis|microsoft-iis|litespeed|openresty|gunicorn|uvicorn|werkzeug|kestrel|envoy|jetty|puma|cowboy)\b")


def find_tools(site: SiteContent) -> list[Tool]:
    """Everything recognised, the certain ones first. Each name is listed once, with its best reason."""
    found: list[Tool] = []
    pages = [page.response for page in site.pages]
    html = [reply.text for reply in pages]
    code = html + [script.text for script in site.scripts]

    for text in html:
        for name in _GENERATOR.findall(text):
            found.append(Tool(name.strip(), True, "Its pages say so themselves, in their generator tag."))
    for reply in pages:
        for header in ("X-Powered-By", "X-Generator"):
            if value := reply.header(header):
                found.append(Tool(value[:80], True, f"Its answers say so themselves, in the {header} header."))
        if (server := reply.header("Server")) and _SERVERS.match(server):
            found.append(Tool(server[:80], True, "Its answers say so themselves, in the Server header."))
        for cookie in reply.get_all("Set-Cookie"):
            if name := _IN_COOKIES.get(cookie.split("=", 1)[0].strip()):
                found.append(Tool(name, False, f"It sets a cookie called {cookie.split('=', 1)[0].strip()}."))
    for patterns, texts in ((_IN_PAGES, html), (_IN_SCRIPTS, code)):
        for name, pattern, why in patterns:
            if any(re.search(pattern, text) for text in texts):
                found.append(Tool(name, False, f"{why}."))

    unique: list[Tool] = []
    for tool in sorted(found, key=lambda tool: (not tool.sure, tool.name.lower())):
        # "WordPress 6.4" from the generator tag or "PHP/8.3" from a header already covers a guess of "WordPress" or "PHP".
        if not any(re.match(rf"{re.escape(tool.name)}(?:[ /]|$)", other.name, re.IGNORECASE) for other in unique):
            unique.append(tool)
    return unique
