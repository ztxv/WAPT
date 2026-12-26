"""Works out who hosts a site, from what its address, DNS records and answers give away.

Nothing is sent to find this out. Only an address that belongs to one company, by name or by number, makes it certain.
Everything else is a clue, and is reported as "probably" together with the clue.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from wapt.client import Response


@dataclass(frozen=True)
class Host:
    name: str
    sure: bool
    why: str
    shared: bool  # the machine is the company's and serves many sites, so its open ports say nothing about this one


# The end of the free address that each company hands out.
_ENDINGS = {
    "vercel.app": "Vercel", "now.sh": "Vercel", "netlify.app": "Netlify", "pages.dev": "Cloudflare Pages", "workers.dev": "Cloudflare Workers",
    "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages", "onrender.com": "Render", "fly.dev": "Fly.io", "railway.app": "Railway",
    "herokuapp.com": "Heroku", "web.app": "Firebase Hosting", "firebaseapp.com": "Firebase Hosting", "run.app": "Google Cloud Run",
    "appspot.com": "Google App Engine", "azurewebsites.net": "Azure App Service", "azurestaticapps.net": "Azure Static Web Apps",
    "cloudfront.net": "Amazon CloudFront", "amplifyapp.com": "AWS Amplify", "awsapprunner.com": "AWS App Runner", "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "amazonaws.com": "Amazon Web Services", "ondigitalocean.app": "DigitalOcean App Platform", "deno.dev": "Deno Deploy", "surge.sh": "Surge",
    "replit.app": "Replit", "repl.co": "Replit", "lovable.app": "Lovable", "bolt.host": "Bolt", "base44.app": "Base44", "streamlit.app": "Streamlit",
    "hf.space": "Hugging Face Spaces", "pythonanywhere.com": "PythonAnywhere", "myshopify.com": "Shopify", "wixsite.com": "Wix", "webflow.io": "Webflow",
    "squarespace.com": "Squarespace", "framer.app": "Framer", "framer.website": "Framer", "wordpress.com": "WordPress.com", "blogspot.com": "Blogger",
    "supabase.co": "Supabase", "glitch.me": "Glitch", "bubbleapps.io": "Bubble",
}  # fmt: skip
# Names that people's own domains point to with a CNAME record.
_POINTS_TO = {
    **_ENDINGS, "vercel-dns.com": "Vercel", "netlifyglobalcdn.com": "Netlify", "cdn.cloudflare.net": "Cloudflare", "shopify.com": "Shopify",
    "ghs.googlehosted.com": "Google", "wixdns.net": "Wix", "webflow.com": "Webflow", "herokudns.com": "Heroku", "azureedge.net": "Azure",
    "azurefd.net": "Azure Front Door", "fastly.net": "Fastly", "edgekey.net": "Akamai", "edgesuite.net": "Akamai", "akamaiedge.net": "Akamai", "b-cdn.net": "Bunny CDN",
}  # fmt: skip
# Published address ranges. Everything in them is the company's own network edge.
_NETWORKS = {
    "Cloudflare": (
        "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 "
        "197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 "
        "2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32"
    ),
    "Vercel": "76.76.21.0/24",
    "GitHub Pages": "185.199.108.0/22 2606:50c0:8000::/46",
    "Fastly": "151.101.0.0/16 199.232.0.0/16 2a04:4e40::/32",
}
_RANGES = [(ipaddress.ip_network(text), name) for name, texts in _NETWORKS.items() for text in texts.split()]
# (header, the start of its value or "" for any, company). The first match wins, so a company's own header comes before its CDN's.
_HEADERS = (
    ("x-vercel-id", "", "Vercel"), ("x-nf-request-id", "", "Netlify"), ("x-github-request-id", "", "GitHub Pages"), ("fly-request-id", "", "Fly.io"),
    ("rndr-id", "", "Render"), ("x-render-origin-server", "", "Render"), ("x-railway-request-id", "", "Railway"), ("x-shopid", "", "Shopify"),
    ("x-wix-request-id", "", "Wix"), ("x-amz-cf-id", "", "Amazon CloudFront"), ("x-azure-ref", "", "Azure"), ("server", "vercel", "Vercel"),
    ("server", "netlify", "Netlify"), ("server", "heroku", "Heroku"), ("server", "railway", "Railway"), ("server", "amazons3", "Amazon S3"),
    ("server", "google frontend", "Google Cloud"), ("server", "akamaighost", "Akamai"), ("cf-ray", "", "Cloudflare"), ("server", "cloudflare", "Cloudflare"),
    ("x-served-by", "cache-", "Fastly"),
)  # fmt: skip
# What a server's own name (its PTR record) ends in, if the company rents out whole servers.
_RENTED = {
    "compute.amazonaws.com": "Amazon EC2", "compute-1.amazonaws.com": "Amazon EC2", "your-server.de": "Hetzner", "clients.your-server.de": "Hetzner",
    "googleusercontent.com": "Google Compute Engine", "linodeusercontent.com": "Linode", "members.linode.com": "Linode", "vultrusercontent.com": "Vultr",
    "ovh.net": "OVH", "contaboserver.net": "Contabo", "cloudapp.azure.com": "Azure", "hstgr.cloud": "Hostinger",
}  # fmt: skip

# The same, for companies that put many customers on one server.
_SHARES = {
    "bluehost.com": "Bluehost", "hostgator.com": "HostGator", "secureserver.net": "GoDaddy", "dreamhost.com": "DreamHost", "sgvps.net": "SiteGround",
    "siteground.eu": "SiteGround", "web-hosting.com": "Namecheap", "main-hosting.eu": "Hostinger", "hosting.ovh.net": "OVH", "kasserver.com": "All-Inkl",
    "kundenserver.de": "IONOS", "perfora.net": "IONOS", "infomaniak.ch": "Infomaniak", "one.com": "one.com", "a2hosting.com": "A2 Hosting",
}  # fmt: skip


def _ending(name: str, endings: dict[str, str]) -> tuple[str, str] | None:
    name = name.lower().rstrip(".")
    return next(((ending, company) for ending, company in endings.items() if name == ending or name.endswith(f".{ending}")), None)


def handed_out_by(host: str) -> str | None:
    """The company that gave this address out, if it isn't a domain the owner registered."""
    match = _ending(host, _ENDINGS)
    return match[1] if match else None


def find_host(host: str, answer: Response, addresses: list[str], cnames: list[str], server_names: list[str]) -> Host | None:
    """Say who hosts a site. The strongest evidence comes first."""
    if match := _ending(host, _ENDINGS):
        return Host(match[1], True, f"The address ends in {match[0]}.", True)
    for name in cnames:
        if match := _ending(name, _POINTS_TO):
            return Host(match[1], True, f"The domain points to {name} in DNS.", True)
    company = None
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        company = company or next((name for network, name in _RANGES if ip.version == network.version and ip in network), None)
    by_header = next(
        ((name, header) for header, start, name in _HEADERS if (value := answer.header(header)) and value.lower().startswith(start)), None
    )
    if company == "Cloudflare" and (by_header is None or by_header[0] == "Cloudflare"):
        return Host("Cloudflare", True, "The address is one of Cloudflare's. It passes visitors on, so the real server may be somewhere else.", True)
    if by_header:
        return Host(by_header[0], False, f"Its answers have the {by_header[1]} header.", True)
    if company:
        return Host(company, True, f"The address is one of {company}'s.", True)
    for name in server_names:
        if match := _ending(name, _SHARES):
            return Host(match[1], False, f"The server's own name in DNS is {name.rstrip('.')}.", True)
        if match := _ending(name, _RENTED):
            return Host(match[1], False, f"The server's own name in DNS is {name.rstrip('.')}.", False)
    return None
