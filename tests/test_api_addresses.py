"""Finding API addresses in front-end code the way people (and build tools) really write it."""

import time

import pytest

from wapt.checks.api_addresses import find_addresses

HOST = "https://myapp.example"

# Taken from real Vite and Next.js builds, shortened.
TABSPLIT = 'async function Cs(e,{method:t="GET",body:n}={}){let r=await fetch(`/api${e}`,{method:t});return r.json()}'
AXIOS_BUILD = (
    "var th=$.create({baseURL:`/backend`,withCredentials:!0}),nh=`/api/v2`,rh=async(e,t={})=>(await fetch(nh+e,t)).json(),"
    "ih=class{constructor(e){this.base=e}list(e){return fetch(`${this.base}/lists/${e}`)}},ah=`${location.origin}/api`;"
    "$.defaults.baseURL=`/services`;async()=>{await th.get(`/projects`),await th.post(`/projects/${prompt()}`),await $.get(`/people`),"
    "await rh(`/invoices`),await rh(`/invoices/${prompt()}/lines`),await new ih(`/api/v3`).list(`x`),await fetch(ah+`/tags`),await fetch(`/healthz`)}"
)


@pytest.mark.parametrize(
    "code, exact, prefixes",
    [
        ('fetch("/api/notes")', ["/api/notes"], []),
        ("fetch(`/api/notes/${id}`)", [], ["/api/notes"]),
        ("fetch(`/api/note-${id}`)", [], ["/api"]),
        ("fetch(`/api/search?q=${q}`)", ["/api/search"], []),
        ('fetch("/api/notes/" + id)', [], ["/api/notes"]),
        ('fetch("/api".concat(path))', [], ["/api"]),
        (TABSPLIT, [], ["/api"]),
        (TABSPLIT + 'Cs("/groups"),Cs(`/groups/${g}/bills`)', ["/api/groups"], ["/api", "/api/groups"]),
        ('const API = "/api";\nfetch(`${API}/notes`)', ["/api/notes"], ["/api"]),
        ('const API = "/api";\nconst call = (path) => fetch(API + path);\ncall("/notes")', ["/api/notes"], ["/api"]),
        ('const BASE = import.meta.env.VITE_API ?? "/backend";\nfetch(BASE + "/notes")', ["/backend/notes"], []),
        ('const get = (p) => call(p);\nfunction call(p) { return fetch(`/api${p}`) }\nget("/me")', ["/api/me"], ["/api"]),
        ('const http = axios.create({ baseURL: "/api" });\nhttp.get("/notes")', ["/api/notes"], ["/api"]),
        ('axios.defaults.baseURL = "/backend";\naxios.get("/notes")', ["/backend/notes"], ["/backend"]),
        (AXIOS_BUILD, ["/api/tags", "/api/v2/invoices", "/backend/projects", "/healthz", "/services/people"],
         ["/api/v2", "/api/v2/invoices", "/api/v3", "/backend", "/backend/projects", "/services"]),
        (TABSPLIT + 'Cs("for")', [], ["/api"]),
        ('fetch("https://myapp.example/api/notes")', ["/api/notes"], []),
        ('fetch("/data/countries.json"); fetch("/logo.svg")', [], []),
        ('import { Link } from "x"; navigate("/login"); const HOME = "/home";', [], []),
        ('open("https://supabase.com/docs/api/x")', [], []),
    ],
)  # fmt: skip
def test_common_styles(code, exact, prefixes):
    found = find_addresses([code], HOST)
    assert (list(found.exact), list(found.prefixes)) == (exact, prefixes)


def test_addresses_that_sound_like_actions_are_never_used():
    code = """
    fetch("/api/users/delete"); fetch(`/api/invites/accept/${token}`); fetch("/api/logout"); fetch("/api/sendEmail");
    const http = axios.create({ baseURL: "/api" }); http.post("/reports/generate"); http.get("/jobs/run");
    function call(path) { return fetch(`/api${path}`) } call("/bills/pay");
    """
    found = find_addresses([code], HOST)
    assert found.exact == () and found.prefixes == ("/api",)
    assert "/api/bills/pay" in found.avoided and "/api/jobs/run" in found.avoided and "/api/reports/generate" in found.avoided


def test_the_start_of_an_address_that_sounds_like_an_action_can_still_be_tested():
    assert find_addresses(['fetch("/api/logout")'], HOST).prefixes == ("/api",)
    assert find_addresses(['fetch("/api/logout"); fetch("/api/me")'], HOST).prefixes == ()
    assert find_addresses(['fetch("/users/delete")'], HOST).prefixes == ()


def test_apis_on_other_hosts_are_named_but_not_used():
    found = find_addresses(['fetch("https://api.elsewhere.example/v1/rates"); axios.create({baseURL: "https://b.example/api"})'], HOST)
    assert found.exact == found.prefixes == () and found.elsewhere == ("https://api.elsewhere.example", "https://b.example")


@pytest.mark.parametrize("piece", ["fetch(`/api${", "a=", "fetch(", "/api/", "x=`/api`,", "fetch(a+", ".get(`/", "baseURL:", "`/api`+", "f(e)=>"])
def test_hostile_code_does_not_slow_it_down(piece):
    text = (piece * 300_000)[:1_500_000]
    start = time.process_time()
    find_addresses([text], HOST)
    assert time.process_time() - start < 4
