"""1.8.3: HackerTarget's free tier caps each reverse-NS list at 500 domains,
alphabetically. Capped lists are no longer intersected (which kept only the
shortest list's stretch of the alphabet): every listed domain whose own NS set
matches the seed's is kept, and the report warns about the truncation. Also,
GoDaddy Corporate Domains' client DNS counts as a brand-protection registrar's
DNS."""

import httpx
import respx
from helpers import ZDP_NS, cand, fp, rdap, web
from test_sources import ctx_for

from domainfinder.config import Settings
from domainfinder.dns import DnsAnswer
from domainfinder.http import Http
from domainfinder.models import Classification as C
from domainfinder.sources.reverse_ns import HT_CAP, HackerTargetSource
from domainfinder.verify import Scorer, SeedProfile
from helpers import seed_fp

SEED_NS = sorted(ZDP_NS)


class NsResolver:
    def __init__(self, ns_of):
        self.ns_of = ns_of

    async def query(self, name, rtype):
        ns = self.ns_of.get(name)
        if rtype == "SOA":  # since 1.9.4 merged domains must name the seed's administrator
            return DnsAnswer("ok", ["a1-1.akam.net. hostmaster.zdp.com. 1 3600 600 604800 300"]) if ns \
                else DnsAnswer("nxdomain")
        return DnsAnswer("ok", list(ns)) if ns else DnsAnswer("nxdomain")


def capped_list(prefix, own):
    """A full (capped) answer: `own` plus filler of other tenants, sorted."""
    filler = [f"{prefix}{i:04d}.com" for i in range(HT_CAP - len(own))]
    return "\n".join(sorted(filler + own))


@respx.mock
async def test_capped_lists_are_merged_and_checked_by_dns():
    # Each host's list covers another stretch of the alphabet: the seed's
    # domains in the later stretches were lost by intersecting.
    answers = iter([capped_list("a", ["alpha-zdp.com"]),
                    capped_list("b", ["alpha-zdp.com", "beta-zdp.com"]),
                    capped_list("c", ["alpha-zdp.com", "gamma-zdp.com"])])
    respx.get("https://api.hackertarget.com/findshareddns/").mock(
        side_effect=lambda req: httpx.Response(200, text=next(answers)))
    resolver = NsResolver({"alpha-zdp.com": SEED_NS, "beta-zdp.com": SEED_NS, "gamma-zdp.com": SEED_NS,
                           "a0001.com": ["ns1.other.net", "ns2.other.net"]})
    http = Http()
    ctx = ctx_for(http=http, resolver=resolver)
    out = await HackerTargetSource(Settings()).candidates(ctx)
    assert sorted(c.domain for c in out) == ["alpha-zdp.com", "beta-zdp.com", "gamma-zdp.com"]
    assert any("WARNING" in n and "at most 500" in n for n in ctx.notes)
    await http.aclose()


@respx.mock
async def test_uncapped_lists_are_still_intersected():
    answers = iter(["zdp.com\nstaffnow.com\nother.com", "staffnow.com\nzdp.com", "staffnow.com"])
    respx.get("https://api.hackertarget.com/findshareddns/").mock(
        side_effect=lambda req: httpx.Response(200, text=next(answers)))
    http = Http()
    ctx = ctx_for(http=http, resolver=NsResolver({}))
    out = await HackerTargetSource(Settings()).candidates(ctx)
    assert [c.domain for c in out] == ["staffnow.com"]
    assert not any("WARNING" in n for n in ctx.notes)
    await http.aclose()


GCD_NS = ["ns03.gcd-dns.com", "ns04.gcd-dns.com"]


def gcd_seed_scorer():
    s = seed_fp()
    s.rdap = rdap(registrar="GoDaddy Corporate Domains, LLC", region="", country="", iana="3786")
    return Scorer(SeedProfile.build(s, ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def test_redirect_on_godaddy_corporate_dns_is_owned():
    d = fp("zdp.cl", ns=GCD_NS, a=["99.83.188.150"], rdap=rdap(registrar="", region="", country=""),
           web=web("https://zdp.cl/", "https://www.zdp.com/"))
    r = gcd_seed_scorer().score(d, cand("zdp.cl"), set())
    assert "registrar_dns" in {e.kind for e in r.evidence}
    assert r.classification is C.OWNED


def test_csc_holding_page_is_held_not_live():
    from domainfinder.data import load as load_data

    d = load_data()
    assert d.is_held(["165.160.13.20", "165.160.15.20"], [], ["custmx.cscdns.net"], ["dns1.cscdns.net"])
    assert d.holding_registrar(["165.160.15.20"], []) == "csc"


def test_eu_and_asia_are_tried():
    from domainfinder.data import load as load_data

    d = load_data()
    assert "eu" in d.cctlds and "asia" in d.gtlds


def test_godaddy_corporate_dns_alone_is_not_enough():
    d = fp("zdp-shop.cl", ns=GCD_NS, a=["99.83.188.150"], rdap=rdap(registrar="", region="", country=""),
           web=web("https://zdp-shop.cl/"))
    assert gcd_seed_scorer().score(d, cand("zdp-shop.cl"), set()).classification is not C.OWNED
