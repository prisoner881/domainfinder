"""SecurityTrails and DomainTools: inert without a key, mocked API answers with one."""

import hashlib
import hmac
import json
import sqlite3
import zlib
from urllib.parse import parse_qs, urlsplit

import httpx
import respx
from helpers import seed_fp
from test_pipeline import FakeSource, fake_ct_org, fake_fingerprint

from domainfinder import pipeline
from domainfinder.cache import Cache
from domainfinder.config import Settings
from domainfinder.http import Http
from domainfinder.sources import ALL_SOURCES
from domainfinder.sources.base import SourceContext
from domainfinder.sources.paid import DomainToolsSource, SecurityTrailsSource

ORG = "Zyntara Data Processing, Inc."
ST_KEY = "st_SECRETKEY123"
DT_KEY = "dt_SECRETKEY456"
DT_USER = "zdp-analyst"
ST_LIST = "https://api.securitytrails.com/v1/domains/list"
ST_ASSOC = "https://api.securitytrails.com/v1/domain/zdp.com/associated"
DT_URL = "https://api.domaintools.com/v1/iris-investigate/"


class Collectors:
    def __init__(self, http):
        self.http = http
        self.resolver = None


def ctx_for(http, orgs=(ORG,), seed=None):
    return SourceContext(seed=seed or seed_fp(), settings=Settings(), collectors=Collectors(http),
                         org_names=list(orgs), brand_labels=["zdp"])


def cache_rows(path):
    db = sqlite3.connect(path)
    return [(k, zlib.decompress(v).decode() if isinstance(v, bytes) else v) for k, v in db.execute("SELECT k, v FROM kv")]


# --------------------------------------------------------------------------- no key: inert


def test_off_without_keys():
    for cls in (SecurityTrailsSource, DomainToolsSource):
        s = cls(Settings())
        assert not s.enabled() and "API key" in s.disabled_reason()
    # A DomainTools user name alone does not turn it on.
    assert not DomainToolsSource(Settings(domaintools_user=DT_USER)).enabled()
    assert SecurityTrailsSource(Settings(securitytrails_key=ST_KEY)).enabled()
    assert DomainToolsSource(Settings(domaintools_key=DT_KEY)).enabled()


async def test_ns_usage_without_a_bound_client_asks_nothing():
    for s in (SecurityTrailsSource(Settings(securitytrails_key=ST_KEY)), DomainToolsSource(Settings(domaintools_key=DT_KEY))):
        assert await s.ns_usage("dns1.p01.nsone.net") is None


async def _pipeline_run(monkeypatch, tmp_path, sources, settings):
    monkeypatch.setattr(pipeline, "fingerprint", fake_fingerprint)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", fake_ct_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", sources)
    urls: list[str] = []
    orig = Http._request

    async def spy(self, url, **kw):
        urls.append(url)
        return await orig(self, url, **kw)

    monkeypatch.setattr(Http, "_request", spy)
    rep = await pipeline.run("zdp.com", settings)
    return rep, urls


def _summary(rep):
    return ([(r.domain, r.score, r.classification, [e.kind for e in r.evidence]) for r in rep.results],
            [n for n in rep.notes if "securitytrails" not in n and "domaintools" not in n])


async def test_pipeline_without_keys_sends_nothing_and_changes_nothing(monkeypatch, tmp_path):
    base, _ = await _pipeline_run(monkeypatch, tmp_path / "a", [FakeSource], Settings(cache_dir=tmp_path, use_cache=False))
    rep, urls = await _pipeline_run(monkeypatch, tmp_path / "b", [FakeSource, SecurityTrailsSource, DomainToolsSource],
                                    Settings(cache_dir=tmp_path, use_cache=False))
    assert not any("securitytrails" in u or "domaintools" in u for u in urls)
    assert "securitytrails" not in rep.sources_used and "domaintools" not in rep.sources_used
    assert rep.sources_disabled["securitytrails"].startswith("no API key")
    assert rep.sources_disabled["domaintools"].startswith("no API key")
    assert not any("securitytrails" in n or "domaintools" in n for n in rep.notes)
    assert _summary(rep) == _summary(base)


def test_default_source_list_still_has_both_and_they_are_off():
    on = {cls(Settings()).name: cls(Settings()).enabled() for cls in ALL_SOURCES}
    assert on["securitytrails"] is False and on["domaintools"] is False


# --------------------------------------------------------------------------- SecurityTrails


def st_api(calls, answers):
    """answers: {(filter key, value): response}; anything else answers no records."""
    def handler(request):
        body = json.loads(request.content)
        calls.append((request.headers.get("APIKEY"), body))
        (k, v), = body["filter"].items()
        resp = answers.get((k, v), {"records": [], "record_count": 0})
        return resp if isinstance(resp, httpx.Response) else httpx.Response(200, json=resp)
    return handler


@respx.mock
async def test_securitytrails_candidates(tmp_path):
    calls = []
    answers = {
        ("whois_organization", ORG): {"record_count": 3, "records": [
            {"hostname": "timeguard.com"}, {"hostname": "www.zdpcloud.net"}, {"hostname": "zdp.com"}]},
        ("ns", "a1-199.akam.net"): {"record_count": 3, "records": [
            {"hostname": "staffnow.com"}, {"hostname": "other.com"}]},
        ("ns", "a14-65.akam.net"): {"record_count": 3, "records": [{"hostname": "staffnow.com"}]},
        ("ns", "a18-66.akam.net"): {"record_count": 3, "records": [{"hostname": "staffnow.com"}]},
        ("mx", "mxa-0099aa01.gslb.pphosted.com"): {"record_count": 1, "records": [{"hostname": "votenow.com"}]},
    }
    respx.post(url__startswith=ST_LIST).mock(side_effect=st_api(calls, answers))
    assoc = respx.get(url__startswith=ST_ASSOC).respond(json={"record_count": 1, "records": [{"hostname": "zdp.de"}]})
    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    ctx = ctx_for(http)
    out = {c.domain: c for c in await SecurityTrailsSource(Settings(securitytrails_key=ST_KEY)).candidates(ctx)}
    assert set(out) == {"timeguard.com", "zdpcloud.net", "zdp.de", "staffnow.com", "votenow.com"}
    assert "WHOIS organization" in out["timeguard.com"].sources["securitytrails"]
    assert out["staffnow.com"].sources["securitytrails"] == "shares NS (intersection)"  # pooled NS: both hosts
    assert all(not c.hints for c in out.values())  # verification decides, not the source
    assert all(k == ST_KEY for k, _ in calls) and assoc.calls[0].request.headers["APIKEY"] == ST_KEY
    assert not any(ST_KEY in str(c.request.url) for c in respx.calls)  # header only, never the URL

    # Second run: all from the cache, nothing sent; the key never reaches the cache.
    n = len(respx.calls)
    await SecurityTrailsSource(Settings(securitytrails_key=ST_KEY)).candidates(ctx_for(http))
    assert len(respx.calls) == n
    await http.aclose()
    rows = cache_rows(tmp_path / "c.sqlite")
    assert rows and not any(ST_KEY in k + v for k, v in rows)


@respx.mock
async def test_securitytrails_error_stops_and_hides_the_key():
    calls = []
    err = httpx.Response(403, json={"message": f"Invalid authentication credentials {ST_KEY}"})
    respx.post(url__startswith=ST_LIST).mock(side_effect=st_api(calls, {("whois_organization", ORG): err}))
    assoc = respx.get(url__startswith=ST_ASSOC).respond(json={"records": []})
    http = Http(retries=0)
    ctx = ctx_for(http)
    assert await SecurityTrailsSource(Settings(securitytrails_key=ST_KEY)).candidates(ctx) == []
    assert len(calls) == 1 and not assoc.called
    assert any("HTTP 403" in n for n in ctx.notes) and not any(ST_KEY in n for n in ctx.notes)
    await http.aclose()


@respx.mock
async def test_securitytrails_shared_ns_and_ns_usage():
    calls = []
    seed = seed_fp()
    seed.ns = ["ns1.zdpdns.net", "ns2.zdpdns.net"]
    seed.mx = []
    answers = {("ns", "ns1.zdpdns.net"): {"record_count": 9000, "records": [{"hostname": "customer.com"}]}}
    respx.post(url__startswith=ST_LIST).mock(side_effect=st_api(calls, answers))
    respx.get(url__startswith=ST_ASSOC).respond(json={"records": []})
    http = Http()
    src = SecurityTrailsSource(Settings(securitytrails_key=ST_KEY))
    ctx = ctx_for(http, orgs=(), seed=seed)
    out = await src.candidates(ctx)
    assert out == []
    assert any("serves 9000 domains" in n for n in ctx.notes)
    assert any("reverse WHOIS skipped" in n for n in ctx.notes)
    src.bind(http)
    assert await src.ns_usage("ns1.zdpdns.net") == 9000
    assert await src.ns_usage("ns9.zdpdns.net") == 0
    await http.aclose()


# --------------------------------------------------------------------------- DomainTools


def dt_api(calls, answers):
    """answers: {(param, value): response}; anything else answers no results."""
    def handler(request):
        q = {k: v[0] for k, v in parse_qs(urlsplit(str(request.url)).query).items()}
        calls.append((q, dict(request.headers)))
        key = next(((k, q[k]) for k in ("registrant_org", "email_domain", "nameserver_host") if k in q), None)
        resp = answers.get(key, {"response": {"results": [], "results_count": 0, "total_count": 0,
                                              "has_more_results": False}})
        return resp if isinstance(resp, httpx.Response) else httpx.Response(200, json=resp)
    return handler


def iris(*rows, total=None, more=False):
    return {"response": {"limit_exceeded": False, "has_more_results": more, "results_count": len(rows),
                         "total_count": len(rows) if total is None else total, "results": list(rows)}}


@respx.mock
async def test_domaintools_candidates_and_registrant_filter(tmp_path):
    calls = []
    answers = {
        ("registrant_org", ORG): iris(
            {"domain": "timeguard.com", "registrant_org": {"value": "Zyntara Data Processing, Inc.", "count": 4}},
            {"domain": "zdp.com", "registrant_org": {"value": ORG, "count": 4}},
            {"domain": "lookalike.com",
             "registrant_org": {"value": "Zyntara Data Processing, Inc. Employees Credit Union", "count": 1}},
            more=True),
        ("email_domain", "zdp.com"): iris({"domain": "zdp-benefits.com"}, {"domain": "timeguard.com"}),
        ("nameserver_host", "a1-199.akam.net"): iris({"domain": "staffnow.com"}, {"domain": "x.org"}),
        ("nameserver_host", "a14-65.akam.net"): iris({"domain": "staffnow.com"}),
        ("nameserver_host", "a18-66.akam.net"): iris({"domain": "staffnow.com"}),
    }
    respx.get(url__startswith=DT_URL).mock(side_effect=dt_api(calls, answers))
    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    ctx = ctx_for(http)
    s = Settings(domaintools_key=DT_KEY)
    out = {c.domain: c for c in await DomainToolsSource(s).candidates(ctx)}
    assert set(out) == {"timeguard.com", "zdp-benefits.com", "staffnow.com"}  # lookalike dropped
    assert [h.kind for h in out["timeguard.com"].hints] == ["whois_org"]
    assert out["timeguard.com"].hints[0].points == 60
    assert not out["zdp-benefits.com"].hints and not out["staffnow.com"].hints
    assert any("1 with another organization" in n and "more results not fetched" in n for n in ctx.notes)
    # Header authentication without a user name; the key is never in a URL.
    assert all(h.get("x-api-key") == DT_KEY for _, h in calls)
    assert not any(DT_KEY in str(c.request.url) for c in respx.calls)

    n = len(respx.calls)
    await DomainToolsSource(s).candidates(ctx_for(http))
    assert len(respx.calls) == n  # cached
    await http.aclose()
    rows = cache_rows(tmp_path / "c.sqlite")
    assert rows and not any(DT_KEY in k + v for k, v in rows)


@respx.mock
async def test_domaintools_hmac_signing_is_cached_without_the_signature(tmp_path):
    calls = []
    respx.get(url__startswith=DT_URL).mock(side_effect=dt_api(calls, {}))
    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    s = Settings(domaintools_user=DT_USER, domaintools_key=DT_KEY)
    await DomainToolsSource(s).candidates(ctx_for(http))
    assert calls
    for q, headers in calls:
        assert "x-api-key" not in headers and "api_key" not in q and q["api_username"] == DT_USER
        expect = hmac.new(DT_KEY.encode(), (DT_USER + q["timestamp"] + "/v1/iris-investigate/").encode(),
                          hashlib.sha256).hexdigest()
        assert q["signature"] == expect
    n = len(calls)
    await DomainToolsSource(s).candidates(ctx_for(http))
    assert len(calls) == n  # a new timestamp does not defeat the cache
    await http.aclose()
    rows = cache_rows(tmp_path / "c.sqlite")
    assert rows and not any(DT_KEY in k + v or "signature" in k or DT_USER in k for k, v in rows)


@respx.mock
async def test_domaintools_errors():
    calls = []
    too_many = {"response": {"error": {"code": 413, "message": "More than 10000 matched"}}}
    bad = httpx.Response(403, json={"error": {"code": 403, "message": f"bad key {DT_KEY}"}})
    respx.get(url__startswith=DT_URL).mock(side_effect=dt_api(calls, {
        ("registrant_org", ORG): too_many,
        ("email_domain", "zdp.com"): bad,
        ("nameserver_host", "a1-199.akam.net"): too_many,
    }))
    http = Http(retries=0)
    ctx = ctx_for(http)
    src = DomainToolsSource(Settings(domaintools_key=DT_KEY))
    assert await src.candidates(ctx) == []
    assert any("error 413" in n for n in ctx.notes)  # too many: noted, the source goes on
    assert any("HTTP 403" in n for n in ctx.notes) and not any(DT_KEY in n for n in ctx.notes)
    src.bind(http)
    assert await src.ns_usage("a1-199.akam.net") == 10_001  # more than 10,000 → shared
    await http.aclose()


# --------------------------------------------------------------------------- with keys, end to end


@respx.mock
async def test_pipeline_with_keys_uses_both(monkeypatch, tmp_path):
    st_calls, dt_calls = [], []
    respx.post(url__startswith=ST_LIST).mock(side_effect=st_api(st_calls, {
        ("whois_organization", ORG): {"record_count": 1, "records": [{"hostname": "myzdp.com"}]}}))
    respx.get(url__startswith=ST_ASSOC).respond(json={"records": []})
    respx.get(url__startswith=DT_URL).mock(side_effect=dt_api(dt_calls, {
        ("registrant_org", ORG): iris({"domain": "staffnow.com", "registrant_org": {"value": ORG}})}))
    respx.route().pass_through()  # everything else meets the offline guard, as in other pipeline tests
    s = Settings(cache_dir=tmp_path, use_cache=False, securitytrails_key=ST_KEY, domaintools_key=DT_KEY)
    rep, _ = await _pipeline_run(monkeypatch, tmp_path, [SecurityTrailsSource, DomainToolsSource], s)
    assert {"securitytrails", "domaintools"} <= set(rep.sources_used)
    by = {r.domain: r for r in rep.results}
    assert "securitytrails" in by["myzdp.com"].sources
    assert "domaintools" in by["staffnow.com"].sources
    assert any(e.kind == "whois_org" for e in by["staffnow.com"].evidence)
    assert st_calls and dt_calls
    assert not any(ST_KEY in n or DT_KEY in n for n in rep.notes)
