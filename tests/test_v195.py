"""1.9.5: fixes from the research-based audit of sector 31.

* The seed's own nameservers (a.ns.<seed>) are never shared DNS
  infrastructure, however many domains they serve.
* HTML-escaped names ("Zyntara &amp; Quillon") are decoded before comparison.
* Subsidiaries listed in the seed's SEC Exhibit 21 count as the organization's
  own names when scoring (a registrant naming one is not another company).
* A "localhost.<domain>" MX is a placeholder, not mail run by the seed.
"""

import httpx
import respx
from helpers import cand, fp, rdap, seed_fp
from test_sources import ctx_for

from domainfinder.config import Settings
from domainfinder.http import Http
from domainfinder.orgnames import normalize, same_org
from domainfinder.sources.reverse_ns import SHARED_NS_COUNT, HackerTargetSource
from domainfinder.verify import Scorer, SeedProfile


@respx.mock
async def test_seeds_own_nameservers_serving_many_domains_are_not_shared():
    many = "\n".join(["zdp.com"] + [f"zdp-brand{i}.com" for i in range(SHARED_NS_COUNT + 10)])
    respx.get("https://api.hackertarget.com/findshareddns/").respond(text=many)
    seed = seed_fp()
    seed.ns = ["a.ns.zdp.com", "b.ns.zdp.com"]
    http = Http()
    ctx = ctx_for(seed=seed, http=http)
    out = await HackerTargetSource(Settings()).candidates(ctx)
    assert len(out) == SHARED_NS_COUNT + 10
    assert "zdp.com" not in ctx.shared_ns_domains
    await http.aclose()


def test_html_escaped_names_are_decoded():
    assert normalize("The Zyntara &amp; Quillon Company") == normalize("The Zyntara & Quillon Company")
    assert same_org("The Zyntara &amp; Quillon Company", "The Zyntara & Quillon Co")


def test_registrant_named_after_an_sec_subsidiary_is_the_organizations():
    # The pipeline adds Exhibit 21 names to the scoring names; with it, a
    # subsidiary registrant matches instead of costing 40 points.
    names = ["Zyntara Data Processing, Inc.", "Northwind Turbines Incorporated"]
    s = Scorer(SeedProfile.build(seed_fp(), names, ["zdp"]), 70, 40)
    d = fp("northwind-gas.com", rdap=rdap(org="Northwind Turbines Incorporated"))
    kinds = {e.kind for e in s.score(d, cand("northwind-gas.com"), set()).evidence}
    assert "rdap_org" in kinds and "different_org_rdap" not in kinds


def test_localhost_mx_is_not_mail_under_the_seed():
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    d = fp("zdp-films.com", mx=["localhost.zdp.com"])
    kinds = {e.kind for e in s.score(d, cand("zdp-films.com"), set()).evidence}
    assert "namespace_mx" not in kinds
