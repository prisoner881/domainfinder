"""1.9.17: seeds that are themselves cloud, CDN, DNS or hosting providers.

Their own service domains are on the lists that keep other seeds' candidates
clean, so those lists must not drop them; and every customer of the service
carries the provider's networks and its DNS service's default SOA contact, so
those signals alone must not make a customer the provider's own domain."""

from dataclasses import replace

from helpers import AKAMAI, CORENET, cand, fp, seed_fp, web

from domainfinder.data import load as load_data
from domainfinder.models import Classification as C
from domainfinder.models import Fingerprint
from domainfinder.provider import CURRENT, ProviderSeed, detect, infra_domains
from domainfinder.sources.base import make_candidates
from domainfinder.verify import Scorer, SeedProfile

PROVIDER = "Akamai Technologies, Inc."
EDGE_NS = ["a1-1.akam.net", "a2-2.akam.net"]


def provider_seed() -> Fingerprint:
    s = seed_fp()
    s.ns = list(EDGE_NS)
    s.mx = ["mx.zdp.com"]
    s.spf_includes = ["_spf.zdp.com"]
    return s


def provider_scorer():
    return Scorer(SeedProfile.build(seed_fp(), [PROVIDER], ["zdp"]), 70, 40)


def zdp_scorer():
    return Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def kinds(r):
    return {e.kind for e in r.evidence}


def customer(domain="some-customer.com", **kw):
    kw.setdefault("netblocks", [AKAMAI])
    kw.setdefault("ns", EDGE_NS)
    kw.setdefault("soa_rname", "hostmaster.zdp.com")
    return fp(domain, **kw)


# ---------------------------------------------------------------- trigger
def test_provider_seed_by_organization_name():
    p = detect(provider_seed(), [PROVIDER])
    assert p.active and "akamai" in p.keywords and "zdp" in p.keywords
    assert "shared-hosting" in p.reasons[0]
    assert "provider seed" in p.note()


def test_ordinary_seed_is_not_a_provider():
    p = detect(seed_fp(), ["Zyntara Data Processing, Inc."])
    assert not p.active and not p.keywords and not p.note()


def test_provider_seed_by_listed_domain():
    data = replace(load_data(), common_third_party=frozenset({"zdp.com"}))
    p = detect(seed_fp(), ["Zyntara Data Processing, Inc."], data)
    assert p.active and p.keywords == ["zdp"]


# --------------------------------------------------------------- discovery
def test_provider_keeps_its_own_listed_domains_only():
    p = detect(provider_seed(), [PROVIDER])
    assert p.keeps("akamaihd.net")  # named for the provider
    assert not p.keeps("edgekey.net")  # listed, not named for it, not referenced
    assert ProviderSeed(active=True, refs={"edgekey.net"}).keeps("edgekey.net")


def test_listed_domain_kept_for_provider_dropped_for_others():
    doms = ["cdn.akamaihd.net", "edgekey.net", "zdp-shop.com"]
    token = CURRENT.set(detect(provider_seed(), [PROVIDER]))
    try:
        kept = {c.domain for c in make_candidates(doms, "test", "zdp.com")}
    finally:
        CURRENT.reset(token)
    assert kept == {"akamaihd.net", "zdp-shop.com"}
    assert {c.domain for c in make_candidates(doms, "test", "zdp.com")} == {"zdp-shop.com"}


def test_provider_infra_lists_own_service_domains():
    assert infra_domains(provider_seed()) == ["akam.net"]
    assert set(infra_domains(seed_fp())) == {"nsone.net", "akam.net", "pphosted.com"}


# ----------------------------------------------------------------- scoring
def test_customer_on_provider_network_and_dns_is_rejected():
    r = provider_scorer().score(customer(), cand("some-customer.com"), set())
    assert "netblock" not in kinds(r) and "soa_rname" not in kinds(r)
    assert {"netblock_provider", "soa_provider", "provider_customer"} <= kinds(r)
    assert r.classification is C.REJECTED


def test_provider_signals_count_but_are_not_control():
    r = provider_scorer().score(customer(soa_rname=""), cand("some-customer.com"), set())
    e = next(e for e in r.evidence if e.kind == "netblock_provider")
    assert e.points == 50
    assert r.classification is C.REJECTED


def test_customer_signals_plus_own_control_evidence_is_owned():
    d = customer("zdp-cdn.com", verification_tokens=["MS=ms12345678"])
    r = provider_scorer().score(d, cand("zdp-cdn.com"), set())
    assert r.classification is C.OWNED
    assert "provider_customer" not in kinds(r)


def test_customer_signals_plus_weak_hint_is_review():
    # DMARC reports to the seed, but no brand in the name: review, not owned.
    d = customer("edge-shop.com", dmarc_addresses=["reports@zdp.com"])
    r = provider_scorer().score(d, cand("edge-shop.com"), set())
    assert "dmarc_to_seed" in kinds(r) and "provider_combo" not in kinds(r)
    assert r.classification is C.REVIEW


def test_dmarc_brand_and_provider_service_together_are_control():
    d = customer("zdp-cdn.com", dmarc_addresses=["reports@zdp.com"])
    r = provider_scorer().score(d, cand("zdp-cdn.com"), set())
    assert "provider_combo" in kinds(r)
    assert r.classification is C.OWNED


def test_brand_and_provider_service_without_dmarc_is_not_owned():
    r = provider_scorer().score(customer("zdp-cdn.com"), cand("zdp-cdn.com"), set())
    assert "provider_combo" not in kinds(r)
    assert r.classification is C.REJECTED


def test_dmarc_and_brand_without_provider_service_is_not_the_combination():
    d = fp("zdp-cdn.com", dmarc_addresses=["reports@zdp.com"])
    r = provider_scorer().score(d, cand("zdp-cdn.com"), set())
    assert "provider_combo" not in kinds(r) and r.classification is not C.OWNED


def test_combination_not_used_for_ordinary_seed():
    d = customer("zdp-cdn.com", dmarc_addresses=["reports@zdp.com"])
    r = zdp_scorer().score(d, cand("zdp-cdn.com"), set())
    assert "provider_combo" not in kinds(r) and r.classification is not C.OWNED


def test_pointing_at_provider_service_hosts_is_not_control():
    # Once the provider's service domain (its managed DNS) is verified, every
    # customer whose nameservers, MX, www CNAME or SPF point into it would
    # otherwise look like the organization's own.
    s = provider_scorer()
    d = fp("some-customer.com", ns=EDGE_NS, mx=["mx1.akam.net"], www_cname=["edge.akam.net"],
           spf_includes=["_spf.akam.net"])
    r = s.score(d, cand("some-customer.com"), {"akam.net"})
    assert not kinds(r) & {"namespace", "namespace_mx", "namespace_www", "spf_seed"}
    assert {"namespace_provider", "mx_provider", "www_provider"} <= kinds(r)
    assert r.classification is C.REJECTED
    # The seed's own domain is never a service host.
    own = fp("some-customer.com", mx=["mx.zdp.com"])
    assert "namespace_mx" in kinds(s.score(own, cand("some-customer.com"), set()))


def test_provider_own_domain_with_redirect_and_mail_stays_owned():
    own = customer("zdp-cloud.com", mx=["mx.zdp.com"], web=web("http://zdp-cloud.com/", "https://www.zdp.com/"))
    r = provider_scorer().score(own, cand("zdp-cloud.com"), set())
    assert r.classification is C.OWNED


def test_soa_at_seed_on_seed_own_nameservers_still_counts_for_provider():
    d = customer(ns=["ns1.zdp.com", "ns2.zdp.com"], netblocks=[])
    r = provider_scorer().score(d, cand("some-customer.com"), set())
    assert "soa_rname" in kinds(r) and "soa_provider" not in kinds(r)


def test_pipeline_flag_overrides_names():
    s = provider_scorer()
    s.provider_seed = False
    r = s.score(customer(netblocks=[]), cand("some-customer.com"), set())
    assert "soa_rname" in kinds(r) and "provider_customer" not in kinds(r)


def test_non_provider_seed_unchanged():
    s = zdp_scorer()
    on_corenet = fp("zdp-site.com", netblocks=[CORENET])
    assert "netblock" in kinds(s.score(on_corenet, cand("zdp-site.com"), set()))
    # A company on a managed DNS service that set its own SOA contact.
    on_shared_dns = fp("zdp-other.com", ns=EDGE_NS, soa_rname="hostmaster.zdp.com")
    r = s.score(on_shared_dns, cand("zdp-other.com"), set())
    assert "soa_rname" in kinds(r) and not kinds(r) & {"soa_provider", "provider_customer"}
    # A customer on a provider's network is still not evidence for a non-provider seed.
    assert not kinds(s.score(customer(soa_rname=""), cand("some-customer.com"), set())) & {
        "netblock", "netblock_provider"}


def test_provider_signals_plus_only_a_weak_hint_are_still_a_customer():
    # One trusted CSP source on the customer's site is not something the
    # organization set up: still a customer.
    d = customer("edge-shop.com", web=web("http://edge-shop.com/", csp_domains=["zdp.com"]))
    s = provider_scorer()
    s.seed.fp.web.csp_domains = []
    r = s.score(d, cand("edge-shop.com"), set())
    assert r.classification is C.REJECTED and "provider_customer" in kinds(r)


def test_provider_customer_naming_another_organization_is_rejected():
    from helpers import rdap

    d = customer("edge-shop.com", rdap=rdap(registrar="Other Registrar", org="Edge Shop Holdings, LLC", region="TX"),
                 spf_includes=["_spf.zdp.com"])
    r = provider_scorer().score(d, cand("edge-shop.com"), set())
    assert r.classification is C.REJECTED and "provider_customer" in kinds(r)


def test_provider_customer_redirecting_to_another_organization_is_rejected():
    # Registration hints alone (the seed's brand-protection registrar's DNS)
    # do not outweigh a site that redirects to an unrelated organization.
    d = customer("edge-shop.com", soa_rname="", web=web("http://edge-shop.com/", "https://www.unrelated-corp.com/"))
    r = provider_scorer().score(d, cand("edge-shop.com"), set())
    assert "foreign_redirect" in kinds(r) and "provider_customer" in kinds(r)
    assert r.classification is C.REJECTED
