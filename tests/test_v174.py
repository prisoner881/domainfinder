"""1.7.4: a brand-protection registrar's nameservers don't make a live domain
"held" (a live domain on the seed's registrar's client-only DNS gets credit for
that instead); a privacy proxy is named as such in the header; a domain named
after the GLEIF entity's parent belongs to the parent."""

import respx
from helpers import cand, fp, rdap, seed_fp, web
from test_v170 import family_routes, rec, search

from domainfinder import pipeline
from domainfinder.config import Settings
from domainfinder.models import Classification as C
from domainfinder.models import RdapInfo
from domainfinder.rootcheck import check_root
from domainfinder.verify import Scorer, SeedProfile

MM_NS = ["ns1.markmonitor.com", "ns2.markmonitor.com", "ns3.markmonitor.com"]


def scorer():
    return Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def kinds(r):
    return {e.kind for e in r.evidence}


def test_a_live_seed_on_registrar_dns_is_not_a_holding_page():
    live = fp("zdp.com", ns=MM_NS, a=["151.101.1.1"],
              web=web("https://zdp.com/", "https://www.zdp.com/"))
    rc = check_root("zdp.com", live)
    assert not any("holding page" in r for r in rc.reasons)


def test_a_domain_on_registrar_dns_with_nothing_published_is_still_held():
    idle = fp("zdp.com", ns=MM_NS)
    assert any("holding page" in r for r in check_root("zdp.com", idle).reasons)


def test_a_redirector_on_the_seeds_registrar_dns_is_owned_and_not_called_held():
    d = fp("zdp.at", ns=MM_NS, a=["64.124.14.1"], rdap=RdapInfo(),
           web=web("http://zdp.at/", "https://zdp.com/"))
    r = scorer().score(d, cand("zdp.at"), set())
    assert r.classification is C.OWNED
    assert "registrar_dns" in kinds(r) and not kinds(r) & {"held", "held_brand", "held_brand_registrar"}


def test_registrar_dns_alone_is_not_enough():
    d = fp("zdp-shop.com", ns=MM_NS, a=["64.124.14.1"], rdap=rdap(region="TX"),
           web=web("https://zdp-shop.com/"))
    r = scorer().score(d, cand("zdp-shop.com"), set())
    assert r.classification is not C.OWNED and "registrar_dns" in kinds(r)


def test_registrar_dns_only_counts_for_the_seeds_own_registrar():
    d = fp("zdp.at", ns=["ns1.cscdns.net", "ns2.cscdns.net"], a=["64.124.14.1"], rdap=RdapInfo(),
           web=web("http://zdp.at/", "https://zdp.com/"))
    assert "registrar_dns" not in kinds(scorer().score(d, cand("zdp.at"), set()))


def test_the_header_names_a_privacy_proxy_instead_of_its_region():
    from rich.console import Console

    from domainfinder import report
    from domainfinder.pipeline import RunReport

    s = seed_fp()
    s.rdap = rdap(registrar="Network Solutions, LLC", region="FL", org="PERFECT PRIVACY, LLC")
    rep = RunReport(seed="zdp.com", seed_fingerprint=s, org_names=[], brand_labels=["zdp"], sources_used=[],
                    sources_disabled={}, notes=[], results=[], candidates_total=0, candidates_verified=0)
    con = Console(record=True, width=200)
    report.print_table(rep, con)
    text = con.export_text()
    assert "privacy proxy (PERFECT PRIVACY, LLC)" in text and "registrant region: FL" not in text


# --- GLEIF: a domain named after the entity's parent belongs to the parent ----------------------


SUBSID = "Monte Fresh Produce N.A., Inc."
PARENT = "Fresh Monte Produce Inc."


async def run_seed(monkeypatch, tmp_path, org):
    async def fake_fp(domain, collectors, **kw):
        s = seed_fp()
        s.domain, s.brand_label = domain, domain.split(".")[0]
        s.cert.subject_org = org
        return s

    async def no_org(*a, **kw):
        return []

    monkeypatch.setattr(pipeline, "fingerprint", fake_fp)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", no_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", [])
    return await pipeline.run(
        "freshmonte.com" if org == SUBSID else "zdp.co.uk", Settings(cache_dir=tmp_path, use_cache=False))


@respx.mock
async def test_a_domain_named_after_the_parent_is_the_parents(monkeypatch, tmp_path):
    search(SUBSID, rec("S1", "MONTE FRESH PRODUCE N.A., INC."))
    family_routes("S1", parent=rec("P1", "FRESH MONTE PRODUCE INC.", "KY"))
    family_routes("P1", children=[rec("S1", "MONTE FRESH PRODUCE N.A., INC."), rec("S2", "Monte Fresh Produce (HK) Ltd")])
    rep = await run_seed(monkeypatch, tmp_path, SUBSID)
    assert rep.parent_warning() == ""
    assert rep.gleif["entity"]["lei"] == "P1"
    note = next(n for n in rep.notes if n.startswith("gleif:"))
    assert "named after FRESH MONTE PRODUCE INC., so it is taken as the seed's organization" in note


@respx.mock
async def test_a_subsidiary_named_like_the_domain_keeps_the_warning(monkeypatch, tmp_path):
    search("ZDP Ltd", rec("U1", "ZDP LTD", "GB"))
    family_routes("U1", parent=rec("P2", "Zyntara Data Processing, Inc."))
    rep = await run_seed(monkeypatch, tmp_path, "ZDP Ltd")
    assert "is a subsidiary of Zyntara Data Processing, Inc." in rep.parent_warning()
