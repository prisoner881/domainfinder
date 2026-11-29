"""1.7.3: one cache lifetime (default 30 days) for every answer except DNS,
which follows the records' own TTL; a source's own lifetime is a minimum on
top of the setting."""

import time

import httpx
import respx

from domainfinder.cache import Cache
from domainfinder.config import Settings
from domainfinder.dns import DEFAULT_TTL, Resolver
from domainfinder.http import Http

DAY = 86400


def aged(tmp_path, ttl, age, **kw):
    c = Cache(tmp_path / "c.sqlite", ttl, **kw)
    c.set("k", {"v": 1})
    c._db.execute("UPDATE kv SET t = ?", (time.time() - age,))
    return c


def test_default_lifetime_is_30_days(monkeypatch):
    monkeypatch.delenv("DOMAINFINDER_CACHE_TTL_HOURS", raising=False)
    assert Settings().cache_ttl_hours == 720
    assert Settings.from_env(load_dotenv_file=False).cache_ttl_hours == 720


def test_a_short_source_ttl_no_longer_expires_an_answer_inside_the_lifetime(tmp_path):
    c = aged(tmp_path, 30 * DAY, 10 * DAY)
    assert c.get("k", 6 * 3600) == {"v": 1}  # e.g. DNS asked for 6 hours
    assert c.get("k") == {"v": 1}


def test_the_lifetime_still_expires_answers_and_source_minimums_still_hold(tmp_path):
    c = aged(tmp_path, 30 * DAY, 31 * DAY)
    assert c.get("k") is None and c.get("k", 3 * DAY) is None
    short = aged(tmp_path / "s", 3600, 3 * DAY)
    assert short.get("k") is None
    assert short.get("k", 7 * DAY) == {"v": 1}  # a quota-limited source keeps its 7 days
    assert short.get("k", 0) == {"v": 1}  # 0 still means any age


def test_fresh_answers_are_never_pruned(tmp_path):
    c = Cache(tmp_path / "c.sqlite", 90 * DAY, max_stale=30 * DAY)
    assert c.max_stale == 90 * DAY


# --- DNS answers follow their own TTL, not the 30-day lifetime ---------------------------------


def doh(answers: dict):
    def handler(request):
        return httpx.Response(200, json=answers[(request.url.params["name"], request.url.params["type"])])
    return handler


SOA_AUTH = [{"name": "zdp.com.", "type": 6, "TTL": 900,
             "data": "ns1.zdp.com. hostmaster.zdp.com. 2026112901 7200 900 1209600 300"}]


@respx.mock
async def test_dns_answers_carry_the_record_and_negative_ttls(tmp_path):
    respx.get(url__startswith="https://dns.google/resolve").mock(side_effect=doh({
        ("zdp.com", "MX"): {"Status": 0, "Answer": [{"name": "zdp.com.", "type": 15, "TTL": 3600,
                                                     "data": "10 mx.zdp.com."}]},
        ("www.zdp.com", "A"): {"Status": 0, "Answer": [
            {"name": "www.zdp.com.", "type": 5, "TTL": 600, "data": "zdp.edgekey.net."},
            {"name": "zdp.edgekey.net.", "type": 1, "TTL": 20, "data": "192.0.2.1"}]},
        ("gone.zdp.com", "A"): {"Status": 3, "Authority": SOA_AUTH},
        ("zdp.com", "AAAA"): {"Status": 0, "Authority": SOA_AUTH},
    }))
    http = Http(cache=Cache(tmp_path / "c.sqlite", 30 * DAY))
    res = Resolver(http, cache=http.cache, mode="doh")
    assert (await res.query("zdp.com", "MX")).ttl == 3600
    assert (await res.query("www.zdp.com", "A")).ttl == 20  # shortest in the chain
    nx = await res.query("gone.zdp.com", "A")
    assert nx.status == "nxdomain" and nx.ttl == 300  # min(SOA TTL 900, minimum 300)
    assert (await res.query("zdp.com", "AAAA")).ttl == 300
    await http.aclose()


@respx.mock
async def test_dns_cache_expires_with_the_record_ttl_despite_the_30_day_lifetime(tmp_path, monkeypatch):
    route = respx.get(url__startswith="https://dns.google/resolve").mock(side_effect=doh({
        ("zdp.com", "NS"): {"Status": 0, "Answer": [{"name": "zdp.com.", "type": 2, "TTL": 120,
                                                     "data": "ns1.zdp.com."}]}}))
    cache = Cache(tmp_path / "c.sqlite", 30 * DAY)
    http = Http(cache=cache)
    res = Resolver(http, cache=cache, mode="doh")
    await res.query("zdp.com", "NS")
    await res.query("zdp.com", "NS")
    assert route.call_count == 1  # second answer from the cache
    import domainfinder.dns as dnsmod

    real = time.time
    monkeypatch.setattr(dnsmod.time, "time", lambda: real() + 121)
    await res.query("zdp.com", "NS")
    assert route.call_count == 2  # expired after the record's 120 s, not 30 days
    await http.aclose()


def test_old_dns_cache_entries_without_expiry_are_refetched(tmp_path):
    cache = Cache(tmp_path / "c.sqlite", 30 * DAY)
    cache.set("dns zdp.com NS", {"status": "ok", "records": ["ns1.zdp.com"], "error": ""})
    assert Resolver(Http(cache=cache), cache=cache)._cached("dns zdp.com NS") is None


def test_unknown_ttl_uses_a_short_default(tmp_path):
    from domainfinder.dns import DnsAnswer

    cache = Cache(tmp_path / "c.sqlite", 30 * DAY)
    res = Resolver(Http(cache=cache), cache=cache)
    res._store("dns zdp.com A", DnsAnswer("ok", ["192.0.2.1"]))
    exp = cache.get("dns zdp.com A", 0)["exp"]
    assert abs(exp - time.time() - DEFAULT_TTL) < 5
