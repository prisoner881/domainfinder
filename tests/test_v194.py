"""1.9.4: fixes from the research-based audit of sectors 22-62.

* Merged (capped) reverse-NS lists keep only domains whose zone names the
  seed's administrator (SOA contact): managed-DNS pools hand one nameserver set
  to many unrelated customers.
* The GLEIF parent check compares current legal names first (a subsidiary's
  former name may be the parent's), and two-letter labels fit exact initials.
* "Public limited company" is a legal form.
* "© Copyright 2026 Name" yields the name.
* A domain in the .ai registry's expiry auction is for sale.
"""

import httpx
import respx
from helpers import seed_fp
from test_sources import ctx_for
from test_v170 import family_routes, rec, search
from test_v183 import capped_list

from domainfinder import pipeline
from domainfinder.collectors.web import extract_copyright
from domainfinder.config import Settings
from domainfinder.data import load as load_data
from domainfinder.dns import DnsAnswer
from domainfinder.http import Http
from domainfinder.orgnames import normalize
from domainfinder.sources.reverse_ns import HackerTargetSource
from helpers import ZDP_NS

SEED_NS = sorted(ZDP_NS)


class SoaResolver:
    def __init__(self, ns_of, admin_of):
        self.ns_of, self.admin_of = ns_of, admin_of

    async def query(self, name, rtype):
        if rtype == "SOA":
            a = self.admin_of.get(name)
            return DnsAnswer("ok", [f"a1-1.akam.net. {a} 1 3600 600 604800 300"]) if a else DnsAnswer("nodata")
        ns = self.ns_of.get(name)
        return DnsAnswer("ok", list(ns)) if ns else DnsAnswer("nxdomain")


@respx.mock
async def test_capped_lists_keep_only_zones_run_by_the_seeds_administrator():
    answers = iter([capped_list("a", ["alpha-zdp.com", "0001spam.top"]),
                    capped_list("b", ["beta-zdp.com"]),
                    capped_list("c", ["gamma-other.com"])])
    respx.get("https://api.hackertarget.com/findshareddns/").mock(
        side_effect=lambda req: httpx.Response(200, text=next(answers)))
    seed = seed_fp()
    seed.soa_rname = "hostmaster.zdp.com"
    resolver = SoaResolver(
        {"alpha-zdp.com": SEED_NS, "beta-zdp.com": SEED_NS, "0001spam.top": SEED_NS, "gamma-other.com": SEED_NS},
        {"alpha-zdp.com": "dns\\.admin.zdp.com.", "beta-zdp.com": "hostmaster.zdp.com.",
         "0001spam.top": "dnsadmin.spamhost.com.", "gamma-other.com": "domainadmin.other.de."})
    http = Http()
    ctx = ctx_for(seed=seed, http=http, resolver=resolver)
    out = await HackerTargetSource(Settings()).candidates(ctx)
    assert sorted(c.domain for c in out) == ["alpha-zdp.com", "beta-zdp.com"]
    await http.aclose()


async def run_seed(monkeypatch, tmp_path, domain, org):
    async def fake_fp(d, collectors, **kw):
        s = seed_fp()
        s.domain, s.brand_label = d, d.split(".")[0]
        s.cert.subject_org = org
        return s

    async def no_org(*a, **kw):
        return []

    monkeypatch.setattr(pipeline, "fingerprint", fake_fp)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", no_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", [])
    return await pipeline.run(domain, Settings(cache_dir=tmp_path, use_cache=False))


@respx.mock
async def test_parent_adopted_when_its_legal_name_fits_better_despite_former_names(monkeypatch, tmp_path):
    # The subsidiary's former name is the parent's: other names tie, legal names don't.
    search("Zyntara Data Carolinas, LLC", rec("S1", "ZYNTARA DATA CAROLINAS, LLC"))
    family_routes("S1", parent=rec("P1", "ZYNTARA DATA CORPORATION"))
    family_routes("P1", children=[rec("S1", "ZYNTARA DATA CAROLINAS, LLC")])
    import domainfinder.collectors.gleif as g
    orig = g._entity

    def with_former_name(d):
        e = orig(d)
        if e and e.lei == "S1" and "Zyntara Data Corporation" not in e.other_names:
            e.other_names.append("Zyntara Data Corporation")
        return e

    monkeypatch.setattr(g, "_entity", with_former_name)
    rep = await run_seed(monkeypatch, tmp_path, "zyntara-data.com", "Zyntara Data Carolinas, LLC")
    assert rep.gleif["entity"]["lei"] == "P1"


@respx.mock
async def test_two_letter_label_adopts_the_parent_with_those_initials(monkeypatch, tmp_path):
    search("Zyntara Data Railroad Company", rec("S1", "ZYNTARA DATA RAILROAD COMPANY"))
    family_routes("S1", parent=rec("P1", "ZYNTARA DATA CORPORATION"))
    family_routes("P1", children=[rec("S1", "ZYNTARA DATA RAILROAD COMPANY")])
    rep = await run_seed(monkeypatch, tmp_path, "zd.com", "Zyntara Data Railroad Company")
    assert rep.gleif["entity"]["lei"] == "P1"


def test_public_limited_company_is_a_legal_form():
    assert normalize("ZYNTARA PUBLIC LIMITED COMPANY") == "zyntara"


def test_copyright_word_after_the_symbol():
    assert extract_copyright("<p>© Copyright 2026 Zyntara Holdings L.P. All rights reserved</p>") == \
        ["Zyntara Holdings L.P"]


def test_ai_registry_auction_is_for_sale():
    assert load_data().is_parking_host("auction.whois.ai")
