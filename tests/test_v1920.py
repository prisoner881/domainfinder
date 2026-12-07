"""1.9.20: fixes from the NAICS expansion (on 1.9.19).

* A lame zone (delegated to the organization's nameservers, which don't
  serve it) gives no NS answer: the registry's delegation is read for it too.
* HackerTarget can be answered from the cache only (re-runs that must not
  spend the daily quota).
"""

import asyncio

from helpers import cand, fp, seed_fp
from test_v1916 import _Collectors, _Resolver

from domainfinder.cache import Cache
from domainfinder.http import Http, Response
from domainfinder.pipeline import complete_delegations
from domainfinder.sources.base import CtOrgHit
from domainfinder.verify import Scorer, SeedProfile, score_all

ORG = "Zyntara Data Processing, Inc."


def test_lame_zone_gets_its_registry_delegation():
    ct = {"zdp.com.gt": CtOrgHit(org=ORG, count=1, latest_not_after="2011-09-02", current=False)}
    s = Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]), 70, 40, ct_org_domains=ct)
    lame = fp("zdp.com.gt")  # registered, but the resolver gave no NS
    gone = fp("zdp-gone.com", registered=False)
    held = fp("zdp-held.com", not_in_dns=True)
    items = [(lame, cand("zdp.com.gt")), (gone, cand("zdp-gone.com")), (held, cand("zdp-held.com"))]
    results = score_all(s, items)
    res = _Resolver({"zdp.com.gt": ["ns10.zdp.com", "ns20.zdp.com"]})
    out = {r.domain: r for r in asyncio.run(complete_delegations(_Collectors(res), s, items, results))}
    assert lame.delegation_ns == ["ns10.zdp.com", "ns20.zdp.com"]
    ns = next(e for e in out["zdp.com.gt"].evidence if e.kind == "namespace")
    assert "gave no NS answer" in ns.detail
    # Unregistered names and names missing from DNS have no delegation to read.
    assert [d for d, _ in res.asked] == ["zdp.com.gt"]


def test_cache_only_answers_from_the_cache_and_never_asks(tmp_path):
    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    url = "https://api.hackertarget.com/findshareddns/"
    key = "GET " + url + "?q=ns1.zdp.com"
    http.cache.set(key, Response(status=200, url=url, text="zdp.com\nzdp.net").to_cache())
    http.cache_only = ("https://api.hackertarget.com/",)

    async def boom(*a, **k):
        raise AssertionError("no request in cache-only mode")

    http._request = boom
    hit = asyncio.run(http.get(url, params={"q": "ns1.zdp.com"}, ttl=1))
    assert hit.ok and "zdp.net" in hit.text
    miss = asyncio.run(http.get(url, params={"q": "ns2.zdp.com"}))
    assert not miss.ok and miss.text.startswith("cache only")
