"""1.9.22: fixes from the NAICS expansion (on 1.9.21).

* H1: one nameserver host's HackerTarget error (an input it refuses, or no
  cached answer in a cache-only run) no longer ends reverse NS for the others.
"""

import httpx
import respx
from helpers import seed_fp
from test_sources import ctx_for

from domainfinder.http import Http
from domainfinder.sources.reverse_ns import HackerTargetSource, hackertarget_quota, reverse_ns
from domainfinder.config import Settings


def answer_by_host(table):
    def respond(req):
        return httpx.Response(200, text=table[req.url.params["q"]])
    return respond


@respx.mock
async def test_one_hosts_error_does_not_stop_the_others():
    respx.get("https://api.hackertarget.com/findshareddns/").mock(side_effect=answer_by_host({
        "dns6-dmz.zdpco.com": "error check your search parameter",
        "ns1.zdp.com": "zdp.com\nzdpgas.com\nzdpheat.com",
    }))
    seed = seed_fp()
    seed.ns = ["dns6-dmz.zdpco.com", "ns1.zdp.com", "ns2.zdp.com"]
    http = Http()
    ctx = ctx_for(seed=seed, http=http)
    out = await HackerTargetSource(Settings()).candidates(ctx)
    assert sorted(c.domain for c in out) == ["zdpgas.com", "zdpheat.com"]
    assert any("check your search parameter" in n for n in ctx.notes)
    await http.aclose()


@respx.mock
async def test_the_quota_still_stops_everything():
    route = respx.get("https://api.hackertarget.com/findshareddns/").mock(side_effect=answer_by_host({
        "ns1.zdpco.com": "API count exceeded - Increase Quota with Membership",
        "ns1.zdp.com": "zdp.com\nzdpgas.com",
    }))
    http = Http()
    notes: list[str] = []
    assert await reverse_ns(http, ["ns1.zdpco.com", "ns1.zdp.com"], notes) == {}
    assert route.call_count == 1
    await http.aclose()


def test_quota_answers():
    assert hackertarget_quota("API count exceeded - Increase Quota with Membership")
    assert not hackertarget_quota("error check your search parameter")
    assert not hackertarget_quota("cache only: no cached answer")


# N1: an organization name from SEC EDGAR for a seed that names none itself.
from domainfinder.sources.edgar import registrant_for_domain  # noqa: E402

TICKERS = {
    "0": {"cik_str": 1, "ticker": "ZDP", "title": "ZYNTARA DATA PROCESSING INC"},
    "1": {"cik_str": 2, "ticker": "ZYNT", "title": "Zyntara Holdings Corp"},
    "2": {"cik_str": 3, "ticker": "QX", "title": "QUILLAN EXPRESS CO"},
    "3": {"cik_str": 4, "ticker": "TASK", "title": "TASKHIVE GROUP, INC."},
}


def test_registrant_whose_name_is_the_label():
    assert registrant_for_domain(TICKERS, "zyntaradataprocessing.com") == "ZYNTARA DATA PROCESSING INC"
    assert registrant_for_domain(TICKERS, "taskhivegroup.com") == "TASKHIVE GROUP, INC."


def test_registrant_whose_ticker_is_the_label_and_name_starts_with_it():
    assert registrant_for_domain(TICKERS, "zynt.com") == "Zyntara Holdings Corp"


def test_a_ticker_alone_or_a_short_label_is_not_enough():
    assert registrant_for_domain(TICKERS, "zdp.com") == ""  # ticker ZDP, but the name does not start with "zdp"
    assert registrant_for_domain(TICKERS, "qx.com") == ""   # two letters
    assert registrant_for_domain(TICKERS, "zyntaradata.com") == ""  # a partial name


def test_two_registrants_matching_is_no_answer():
    t = dict(TICKERS, **{"4": {"cik_str": 5, "ticker": "TG", "title": "Taskhive Group Ltd"}})
    assert registrant_for_domain(t, "taskhivegroup.com") == ""
