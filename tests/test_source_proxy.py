"""The optional source cache: source lookups go through it, websites never do."""
import asyncio

import httpx
import pytest

from domainfinder import source_proxy
from domainfinder.cache import Cache
from domainfinder.collectors import whois
from domainfinder.config import Settings
from domainfinder.dns import Resolver
from domainfinder.http import Http


def wired(through_cache):
    """An Http whose three clients record who was asked for what."""
    http = Http(cache=Cache.memory(), source_proxy="http://127.0.0.1:3128")
    seen = []

    def client(name, answer):
        def handle(request):
            seen.append((name, request.url.host))
            return answer(request)
        return httpx.AsyncClient(transport=httpx.MockTransport(handle))

    ok = lambda request: httpx.Response(200, json={"from": "direct"})
    http._source, http._client, http._web = client("cache", through_cache), client("api", ok), client("web", ok)
    return http, seen


async def test_sources_go_through_the_cache_and_websites_never():
    http, seen = wired(lambda r: httpx.Response(200, json={}, headers={"X-Source-Cache": "HIT; source=rdap_domain"}))
    assert (await http.get("https://rdap.example/domain/zdp.com")).ok
    await http.fetch_page("https://zdp.com/")
    await http.fetch_page("https://rdap.example/")  # a website, whatever its name
    assert seen == [("cache", "rdap.example"), ("web", "zdp.com"), ("web", "rdap.example")]
    assert http.source_cache == {"HIT": 1}


async def test_a_host_the_cache_refuses_is_asked_directly_from_then_on():
    def refuse(request):
        raise httpx.ProxyError("403 Forbidden")

    http, seen = wired(refuse)
    for n in range(2):
        r = await http.get(f"https://api.keyed.example/?n={n}", retries=0)
        assert r.json() == {"from": "direct"}
    assert seen == [("cache", "api.keyed.example"), ("api", "api.keyed.example"), ("api", "api.keyed.example")]
    assert http.direct_hosts == {"api.keyed.example"} and http.stats["api.keyed.example"] == 2


async def test_a_cache_that_is_down_is_a_failure_not_a_way_around_it():
    def down(request):
        raise httpx.ConnectError("connection refused")

    http, seen = wired(down)
    r = await http.get("https://rdap.example/domain/zdp.com", retries=0)
    assert r.status == 0 and seen == [("cache", "rdap.example")]


async def test_without_the_setting_nothing_changes():
    http = Http(cache=Cache.memory())
    assert http._source is None and not http.direct_hosts
    assert Resolver(http).server == ""
    s = Settings()
    assert (s.source_proxy, s.source_ca, s.dns_server) == ("", "", "")
    assert await source_proxy.problem(s) == ""


class Writer:
    def __init__(self):
        self.sent, self.closed = b"", False

    def write(self, data):
        self.sent += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True


@pytest.mark.parametrize("status, works", [(b"200 Connection Established", True), (b"403 Forbidden", False)])
async def test_whois_goes_through_the_cache(monkeypatch, status, works):
    asked, writer = [], Writer()

    async def connect(host, port):
        asked.append((host, port))
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 " + status + b"\r\n\r\nDomain Name: ZDP.COM\r\n")
        reader.feed_eof()
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", connect)
    token = source_proxy.CURRENT.set("http://127.0.0.1:3128")
    try:
        text = await whois.whois_query("whois.registry.example", "zdp.com", Cache.memory())
    finally:
        source_proxy.CURRENT.reset(token)
    assert asked == [("127.0.0.1", 3128)] and writer.closed
    assert writer.sent.startswith(b"CONNECT whois.registry.example:43 HTTP/1.1\r\n")
    assert text == ("Domain Name: ZDP.COM\r\n" if works else None)


def test_addresses():
    assert source_proxy.host_port("http://127.0.0.1:3128") == ("127.0.0.1", 3128)
    assert source_proxy.server_port("127.0.0.2") == ("127.0.0.2", 53)
    assert source_proxy.server_port("127.0.0.1:5353") == ("127.0.0.1", 5353)
    assert source_proxy.server_port("::1") == ("::1", 53)
    for bad in ("127.0.0.1:3128", "https://x:1", "http://x", ""):
        with pytest.raises(ValueError):
            source_proxy.host_port(bad)


async def test_problems_are_found_before_a_run(monkeypatch, tmp_path):
    async def refused(host, port):
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", refused)
    ask = lambda **kw: source_proxy.problem(Settings(**kw))
    assert "does not answer" in await ask(source_proxy="http://127.0.0.1:3128")
    assert "SOURCE_PROXY" in await ask(source_proxy="127.0.0.1")
    assert "SOURCE_CA" in await ask(source_proxy="http://127.0.0.1:3128", source_ca=str(tmp_path / "none.pem"))
    assert "DNS_SERVER" in await ask(dns_server="resolver.example")


def test_settings_from_the_environment(monkeypatch):
    monkeypatch.setenv("DOMAINFINDER_SOURCE_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("DOMAINFINDER_SOURCE_CA", "/ca.pem")
    monkeypatch.setenv("DOMAINFINDER_DNS_SERVER", "127.0.0.2")
    s = Settings.from_env(load_dotenv_file=False)
    assert (s.source_proxy, s.source_ca, s.dns_server) == ("http://127.0.0.1:3128", "/ca.pem", "127.0.0.2")


def test_an_empty_whois_server_field_is_not_the_next_line():
    """IANA's answer for a TLD without WHOIS: "whois:" empty, then "status: ACTIVE"."""
    assert whois.IANA_SERVER.search("whois:        \n\nstatus:       ACTIVE\n") is None
    assert whois.IANA_SERVER.search("whois:        whois.nic.example\r\n").group(1) == "whois.nic.example"
    assert whois.REGISTRAR_SERVER.search("Registrar WHOIS Server:\r\nRegistrar URL: https://x\r\n") is None


async def test_web_pages_through_the_web_port_are_not_kept_here():
    """With the web port, the cache keeps the pages (and stands in for a dead site): none here."""
    cache = Cache.memory()
    http = Http(cache=cache, source_proxy="http://127.0.0.1:3128", web_proxy="http://127.0.0.1:3129")
    assert http.web_proxied
    answers = {
        "a.example": lambda r: httpx.Response(200, text="<html>a</html>", headers={"X-Source-Cache": "MISS; source=web"}),
        "dead.example": lambda r: httpx.Response(502, text="sourcecache: dead.example: no connection",
                                                 headers={"X-Source-Cache": "ERROR", "Content-Type": "text/plain"}),
        "own502.example": lambda r: httpx.Response(502, text="<html>bad gateway</html>",
                                                   headers={"X-Source-Cache": "MISS; source=web"}),
    }
    http._web = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: answers[r.url.host](r)))
    stored = []
    cache.set = lambda k, v: stored.append(k)
    hops, resp = await http.fetch_page("https://a.example/")
    assert resp.status == 200 and "a</html>" in resp.text
    hops, resp = await http.fetch_page("https://dead.example/")
    assert resp.status == 0 and "no connection" in resp.error  # the cache's error: no answer, not the site's 502
    hops, resp = await http.fetch_page("https://own502.example/")
    assert resp.status == 502  # the site's own 502 stays the site's
    assert stored == [] and http.web_cache == {"MISS": 2, "ERROR": 1}


async def test_crtsh_database_searches_go_through_the_cache_with_our_row_limit():
    from domainfinder.sources import crtsh, crtsh_db

    http, seen = wired(lambda r: httpx.Response(
        200, json=[{"id": 1, "name_value": "a.example", "common_name": "a.example", "result_count": 1}],
        headers={"X-Source-Cache": "MISS; source=crtsh", "X-Crtsh-Route": "database",
                 "Content-Type": "application/json"}))
    asked = []
    inner = http._source._transport.handler
    http._source = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: (asked.append(r.url.params), inner(r))[1]))
    db = crtsh_db.CrtshDb(limit=50_000, search_timeout=300)
    t1, t2 = crtsh_db.CURRENT.set(db), source_proxy.CURRENT.set("http://127.0.0.1:3128")
    try:
        rows = await crtsh.crtsh_json(http, {"O": "Acme Corp", "exclude": "expired"}, 120)
    finally:
        crtsh_db.CURRENT.reset(t1)
        source_proxy.CURRENT.reset(t2)
    assert rows.backend == "database" and rows.cap == 50_000 and len(rows) == 1
    assert asked[0]["limit"] == "50000" and asked[0]["O"] == "Acme Corp" and asked[0]["output"] == "json"
    assert db.queries == 0 and db.via_cache == {"database": 1}  # no connection of our own to port 5432
    assert "through the source cache: 1 database" in db.summary()


async def test_questions_for_a_nameserver_go_through_the_cache_and_need_its_echo(monkeypatch):
    import dns.asyncquery
    import dns.edns
    import dns.exception
    import dns.flags
    import dns.message
    import dns.rrset

    from domainfinder.dns import NAMESERVER_OPTION

    sent = []
    echo = {"on": True}

    async def fake(q, where, port=53, timeout=None, **kw):
        sent.append((where, port, [o for o in q.options if o.otype == NAMESERVER_OPTION]))
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA
        r.answer.append(dns.rrset.from_text(q.question[0].name, 300, "IN", "NS", "ns1.zdp.com."))
        r.use_edns(0, 0, 1232, options=[o for o in q.options if o.otype == NAMESERVER_OPTION] if echo["on"] else [])
        return r, False

    monkeypatch.setattr(dns.asyncquery, "udp_with_fallback", fake)
    resolver = Resolver(Http(cache=Cache.memory()), cache=Cache.memory(), nameserver_proxy="127.0.0.2")
    resp = await resolver._ask_server(dns.message.make_query("zdp.com", "NS"), "192.0.2.53")
    assert resp.answer and sent[0][:2] == ("127.0.0.2", 53)
    assert sent[0][2][0].data == b"\x00\x35" + bytes([192, 0, 2, 53])  # port 53, the nameserver's address
    echo["on"] = False
    with pytest.raises(dns.exception.DNSException):  # not sourcecache: its answer is not taken
        await resolver._ask_server(dns.message.make_query("zdp.com", "NS"), "192.0.2.53")


async def test_cache_only_hosts_are_answered_from_the_shared_cache_only():
    """A re-run's HackerTarget (cache only) without a cache of our own: the shared cache, only-if-cached."""
    def answer(request):
        assert request.headers.get("cache-control") == "only-if-cached"
        if "kept" in str(request.url):
            return httpx.Response(200, text="a.example,192.0.2.1", headers={"X-Source-Cache": "STALE; source=ht"})
        return httpx.Response(504, text="not in the cache", headers={"X-Source-Cache": "NOT-CACHED"})

    http, seen = wired(answer)
    http.cache_only = ("https://api.hackertarget.com/",)
    r = await http.get("https://api.hackertarget.com/hostsearch/?q=kept.example")
    assert r.ok and "192.0.2.1" in r.text
    r = await http.get("https://api.hackertarget.com/hostsearch/?q=new.example")
    assert r.status == 0 and r.error == "cache only"
    assert [s[0] for s in seen] == ["cache", "cache"]


async def test_a_failed_crtsh_search_in_the_cache_falls_back_to_our_earlier_answer(tmp_path):
    import json

    from domainfinder.sources import crtsh, crtsh_db

    http, seen = wired(lambda r: httpx.Response(504, text="timed out", headers={"X-Source-Cache": "ERROR"}))
    http.cache = Cache(tmp_path / "c.sqlite", 3600)
    db = crtsh_db.CrtshDb(limit=50_000, search_timeout=300)
    params = {"O": "Acme Corp", "exclude": "expired"}
    earlier = [{"id": 7, "name_value": "b.example", "common_name": "b.example"}]
    http.cache.set(f"CTDB {db.limit} " + json.dumps(params, sort_keys=True), earlier)
    t1, t2 = crtsh_db.CURRENT.set(db), source_proxy.CURRENT.set("http://127.0.0.1:3128")
    try:
        rows = await crtsh.crtsh_json(http, params, 120)
    finally:
        crtsh_db.CURRENT.reset(t1)
        source_proxy.CURRENT.reset(t2)
    assert rows is not None and rows.backend == "database" and [r["id"] for r in rows] == [7]


async def test_a_database_answer_cut_at_the_caches_lighter_limit_is_flagged():
    from domainfinder.sources import crtsh, crtsh_db

    rows10k = [{"id": i, "name_value": f"h{i}.example", "common_name": f"h{i}.example"} for i in range(10_000)]
    http, seen = wired(lambda r: httpx.Response(
        200, json=rows10k, headers={"X-Source-Cache": "MISS; source=crtsh", "X-Crtsh-Route": "database (limit 10000)",
                                    "X-Crtsh-Limit": "10000", "Content-Type": "application/json"}))
    db = crtsh_db.CrtshDb(limit=50_000, search_timeout=300)
    t1, t2 = crtsh_db.CURRENT.set(db), source_proxy.CURRENT.set("http://127.0.0.1:3128")
    try:
        rows = await crtsh.crtsh_json(http, {"O": "Acme Corp"}, 120)
    finally:
        crtsh_db.CURRENT.reset(t1)
        source_proxy.CURRENT.reset(t2)
    assert rows.cap == 10_000 and rows.truncated


def test_no_cache_of_our_own_behind_the_shared_cache(monkeypatch):
    from domainfinder.config import Settings

    monkeypatch.setenv("DOMAINFINDER_SOURCE_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("DOMAINFINDER_WEB_PROXY", "http://127.0.0.1:3129")
    monkeypatch.delenv("DOMAINFINDER_CACHE", raising=False)
    assert Settings.from_env(load_dotenv_file=False).use_cache is False
    monkeypatch.setenv("DOMAINFINDER_CACHE", "1")
    assert Settings.from_env(load_dotenv_file=False).use_cache is True
    monkeypatch.setenv("DOMAINFINDER_WEB_PROXY", "")
    monkeypatch.delenv("DOMAINFINDER_CACHE")
    assert Settings.from_env(load_dotenv_file=False).use_cache is True
    monkeypatch.setenv("DOMAINFINDER_CACHE", "")  # as in .env.example: the default
    assert Settings.from_env(load_dotenv_file=False).use_cache is True


async def test_a_back_off_reads_the_shared_caches_stored_answer_only():
    asked = []

    def answer(r):
        asked.append(r.headers.get("cache-control"))
        return httpx.Response(200, json={"objectClassName": "domain"},
                              headers={"X-Source-Cache": "STALE", "Age": "1800000"})

    http, seen = wired(answer)
    r = await http.peek_shared("https://rdap.registrar.example/domain/zyntara.com")
    assert r is not None and r.stale_age > 0 and asked == ["only-if-cached"]
    http2, _ = wired(lambda r: httpx.Response(504, headers={"X-Source-Cache": "NOT-CACHED"}))
    assert await http2.peek_shared("https://rdap.registrar.example/domain/zyntara.com") is None


async def test_fresh_runs_ask_the_cache_for_answers_newer_than_their_start(monkeypatch):
    import asyncio
    import struct

    from domainfinder.http import Http

    http = Http(source_proxy="http://127.0.0.1:3128", web_proxy="http://127.0.0.1:3129", fresh_after=1700000000.5)
    assert http._source.headers[source_proxy.FRESH_HEADER] == "1700000000.500"
    assert http._web.headers[source_proxy.FRESH_HEADER] == "1700000000.500"
    plain = Http(source_proxy="http://127.0.0.1:3128")
    assert source_proxy.FRESH_HEADER not in plain._source.headers
    t = source_proxy.FRESH_AFTER.set(1700000000.5)
    try:
        opt = source_proxy.fresh_option()
        assert opt.otype == 65432 and struct.unpack("!Q", opt.data)[0] == 1700000000500
        written = []

        class W:
            def write(self, b):
                written.append(b)

            async def drain(self):
                pass

            def close(self):
                pass

        class R:
            async def readuntil(self, sep):
                return b"HTTP/1.1 200 OK\r\n\r\n"

        async def fake_open(host, port):
            return R(), W()

        monkeypatch.setattr(asyncio, "open_connection", fake_open)
        tc = source_proxy.CURRENT.set("http://127.0.0.1:3128")
        try:
            await source_proxy.open_whois("whois.example")
        finally:
            source_proxy.CURRENT.reset(tc)
        assert b"X-Source-Cache-Fresh-After: 1700000000.500" in written[0]
    finally:
        source_proxy.FRESH_AFTER.reset(t)
    assert source_proxy.fresh_option() is None
    for h in (http, plain):
        await h.aclose()


def test_a_source_cache_on_this_machine_is_found_and_used(monkeypatch, tmp_path):
    import io
    import json
    import urllib.request

    from domainfinder import config

    found = {"proxy": "http://127.0.0.1:3128", "web": "http://127.0.0.1:3129", "dns": ["127.0.0.2:53"],
             "ca_pem": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"}
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout: io.BytesIO(json.dumps(found).encode()))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    for n in config.PROXY_SETTINGS + ("DOMAINFINDER_SOURCE_CA",):
        monkeypatch.delenv(n, raising=False)
    monkeypatch.setenv("DOMAINFINDER_SOURCE_CACHE", "off")
    assert config.discover_source_cache() is False  # opted out
    monkeypatch.delenv("DOMAINFINDER_SOURCE_CACHE")
    s = config.Settings.from_env(load_dotenv_file=False)
    assert s.source_proxy == "http://127.0.0.1:3128" and s.web_proxy == "http://127.0.0.1:3129"
    assert s.dns_server == "127.0.0.2:53" and s.nameserver_proxy == "127.0.0.2:53"
    assert open(s.source_ca).read() == found["ca_pem"] and s.use_cache is False
    monkeypatch.setenv("DOMAINFINDER_SOURCE_PROXY", "http://10.0.0.9:3128")  # given by hand: wins
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("asked")))
    assert config.discover_source_cache() is False


def test_nothing_at_the_discovery_address_means_direct(monkeypatch):
    import urllib.request

    from domainfinder import config

    def refuse(url, timeout):
        raise OSError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    for n in config.PROXY_SETTINGS:
        monkeypatch.delenv(n, raising=False)
    monkeypatch.delenv("DOMAINFINDER_SOURCE_CACHE")
    assert config.discover_source_cache() is False
    assert config.Settings.from_env(load_dotenv_file=False).source_proxy == ""


async def test_a_company_search_past_the_limit_is_asked_again_by_expiry_year(monkeypatch):
    from domainfinder.sources import crtsh

    asked = []

    async def fake(http, params, timeout):
        asked.append(params)
        if "not_after_from" not in params and "not_after_to" not in params:
            return crtsh.CtRows([{"id": 1, "result_count": 50_000}], "database", 50_000)
        full = params.get("not_after_from") == "2020-01-01" and params.get("not_after_to") == "2021-01-01"
        return crtsh.CtRows([{"id": len(asked), "result_count": 50_000 if full else 1}], "database", 50_000)

    monkeypatch.setattr(crtsh, "crtsh_json", fake)
    windows, cut = await crtsh.windowed_search(None, {"O": "Zyntara Corp"}, 60)
    tried = [(p.get("not_after_from", ""), p.get("not_after_to", "")) for p in asked]
    assert ("", "2014-01-01") in tried and tried[0][1] == ""  # every base window, newest first, open at both ends
    assert ("2020-01-01", "2020-07-01") in tried and ("2020-07-01", "2021-01-01") in tried  # a full year split
    assert cut == 0 and len(windows) == len(asked)


def test_expiry_windows_for_current_certificates_start_this_year():
    from datetime import date

    from domainfinder.sources.crtsh import expiry_windows

    w = expiry_windows(True, date(2026, 6, 1))
    assert w[0] == ("2026-01-01", "2027-01-01") and w[1] == ("2027-01-01", "2027-04-01") and w[-1] == ("2030-01-01", "")
    full = expiry_windows(False, date(2026, 6, 1))
    assert full[0] == ("", "2014-01-01") and len(full) == 27  # crt.sh's partitions



async def test_a_windowed_search_never_falls_back_to_the_web_api(monkeypatch):
    from domainfinder.sources import crtsh, crtsh_db

    async def no_answer(http, params, db):
        return None

    async def web(*a, **k):
        raise AssertionError("asked the web API")

    monkeypatch.setattr(crtsh, "_crtsh_via_source_cache", no_answer)
    monkeypatch.setattr(crtsh, "_crtsh_web", web)
    db = crtsh_db.CrtshDb(limit=50_000, search_timeout=300)
    t1, t2 = crtsh_db.CURRENT.set(db), source_proxy.CURRENT.set("http://127.0.0.1:3128")
    try:
        http, _ = wired(lambda r: httpx.Response(504))
        assert await crtsh.crtsh_json(http, {"O": "Zyntara Corp", "not_after_from": "2027-01-01"}, 60) is None
    finally:
        crtsh_db.CURRENT.reset(t1)
        source_proxy.CURRENT.reset(t2)


async def test_the_window_budget_never_leaves_out_the_newest_base_windows(monkeypatch):
    from domainfinder.sources import crtsh

    asked = []

    async def fake(http, params, timeout):  # every window full, each with a domain of its own
        asked.append((params.get("not_after_from", ""), params.get("not_after_to", "")))
        return crtsh.CtRows([{"id": len(asked), "result_count": 50_000, "name_value": f"d{len(asked)}.example"}],
                            "database", 50_000)

    monkeypatch.setattr(crtsh, "crtsh_json", fake)
    unasked = []
    windows, cut = await crtsh.windowed_search(None, {"O": "Zyntara Corp"}, 60, [], unasked)
    base = crtsh.expiry_windows(False)
    assert all(w in asked for w in base)  # all 27 base windows asked, whatever the splitting
    assert len(asked) <= crtsh.MAX_WINDOWS and unasked  # the budget ran out: what was left is reported


async def test_a_lost_window_is_asked_again_then_in_halves(monkeypatch):
    from domainfinder.sources import crtsh

    asked = []

    async def fake(http, params, timeout):
        w = (params.get("not_after_from", ""), params.get("not_after_to", ""))
        asked.append(w)
        if w in (("2021-01-01", "2022-01-01"), ("2022-01-01", "2023-01-01")):
            return None  # lost: 2021 answers on the second try, 2022 only in halves
        if w == ("2021-01-01", "2022-01-01") and asked.count(w) > 1:
            return crtsh.CtRows([{"id": 7}], "database", 50_000)
        return crtsh.CtRows([{"id": len(asked)}], "database", 50_000)

    calls = {"n": 0}

    async def flaky(http, params, timeout):
        w = (params.get("not_after_from", ""), params.get("not_after_to", ""))
        if w == ("2021-01-01", "2022-01-01"):
            calls["n"] += 1
            if calls["n"] == 2:
                return crtsh.CtRows([{"id": 7}], "database", 50_000)
        return await fake(http, params, timeout)

    monkeypatch.setattr(crtsh, "crtsh_json", flaky)
    failed: list[str] = []
    windows, cut = await crtsh.windowed_search(None, {"O": "Zyntara Corp"}, 60, failed)
    assert asked.count(("2022-01-01", "2023-01-01")) == 2  # asked twice
    assert ("2022-01-01", "2022-07-01") in asked and ("2022-07-01", "2023-01-01") in asked  # then in halves
    assert calls["n"] == 2 and failed == []  # 2021 answered on the retry, 2022's halves answered
