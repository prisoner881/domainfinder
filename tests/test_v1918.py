"""1.9.18: a redirect plus the exact name of a subsidiary in the organization's
own SEC Exhibit 21 is owned when the domain was registered years ago."""

from helpers import cand, fp, rdap, seed_fp, web

from domainfinder.models import Classification as C
from domainfinder.verify import Scorer, SeedProfile

ORG = "Zyntara Data Processing, Inc."
REDIRECT = web("http://zdpcanada.com/", "https://www.zdp.com/")


def scorer(subs=None):
    return Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]), 70, 40, {}, subs or {})


def kinds(r):
    return {e.kind for e in r.evidence}


def aged(created):
    info = rdap(registrar="NameCheap, Inc.", iana="1068", region="DELAWARE", org="")
    info.created = created
    return fp("zdpcanada.com", web=REDIRECT, rdap=info)


def test_old_subsidiary_name_redirecting_to_the_seed_is_owned():
    r = scorer({"zdpcanada.com": "ZDP Canada Co."}).score(aged("2009-04-22"), cand("zdpcanada.com"), set())
    assert r.classification is C.OWNED and "redirect_only" not in kinds(r)


def test_recent_subsidiary_name_redirecting_to_the_seed_stays_in_review():
    import datetime
    recent = (datetime.date.today() - datetime.timedelta(days=240)).isoformat()
    r = scorer({"zdpcanada.com": "ZDP Canada Co."}).score(aged(recent), cand("zdpcanada.com"), set())
    assert r.classification is C.REVIEW and "redirect_only" in kinds(r)


def test_unknown_registration_date_stays_in_review():
    r = scorer({"zdpcanada.com": "ZDP Canada Co."}).score(aged(""), cand("zdpcanada.com"), set())
    assert r.classification is C.REVIEW and "redirect_only" in kinds(r)


def test_old_domain_without_subsidiary_name_stays_in_review():
    r = scorer().score(aged("2009-04-22"), cand("zdpcanada.com"), set())
    assert r.classification is C.REVIEW


def test_provider_default_zone_administrator():
    from types import SimpleNamespace

    from domainfinder.sources.reverse_ns import provider_admin

    def ctx(rname, ns, domain="zdp.com"):
        return SimpleNamespace(seed=SimpleNamespace(soa_rname=rname, ns=ns, domain=domain))

    pool = ["dns1.p04.nsone.net", "dns2.p04.nsone.net", "dns3.p04.nsone.net", "dns4.p04.nsone.net"]
    assert provider_admin(ctx("hostmaster.nsone.net", pool))
    assert not provider_admin(ctx("hostmaster.zdp.com", pool))
    assert not provider_admin(ctx("dnsadmins.zdp-group.com", ["a1-1.akam.net", "a2-2.akam.net"]))
    assert not provider_admin(ctx("", pool))


def test_pooled_ns_set_is_not_evidence():
    from helpers import ZDP_NS  # noqa: F401  (the seed's own set)

    seed = seed_fp()
    seed.ns = ["dns1.p04.nsone.net", "dns2.p04.nsone.net", "dns3.p04.nsone.net", "dns4.p04.nsone.net"]
    other = fp("tenant-shop.com")
    other.ns = list(seed.ns)
    profile = SeedProfile.build(seed, [ORG], ["zdp"])
    assert "ns_set" in kinds(Scorer(profile, 70, 40, {}, {}).score(other, cand("tenant-shop.com"), set()))
    profile.ns_shared_override = True
    r = Scorer(profile, 70, 40, {}, {}).score(other, cand("tenant-shop.com"), set())
    assert "ns_set" not in kinds(r) and r.classification is C.REJECTED


def test_sec_title_tag_is_dropped():
    from domainfinder.orgnames import same_org
    from domainfinder.sources.edgar import sec_title

    assert sec_title("ZYNTARA DATA PROCESSING INC /DE/") == "ZYNTARA DATA PROCESSING INC"
    assert sec_title("ZYNTARA CORP/MN") == "ZYNTARA CORP"
    assert sec_title("ZYNTARA CORP /NEW/") == "ZYNTARA CORP"
    assert sec_title("ZYNTARA HOLDINGS SA/NV") == "ZYNTARA HOLDINGS SA"
    assert sec_title("ZYNTARA INC.") == "ZYNTARA INC."
    assert same_org(sec_title("ZYNTARA DATA PROCESSING INC /DE/"), ORG)


def test_held_at_seed_registrar_but_registered_to_another_organization():
    # Same corporate registrar and region, parked, and the name is also an
    # organization name of the seed's (an Exhibit 21 entity), but the
    # registration names someone else: that registrar's other client.
    from helpers import web as mkweb

    other = rdap(registrar="Markmonitor Inc.", iana="292", region="OH", org="Blue Heron Airlines")
    f = fp("friendlyheron.com", rdap=other, web=mkweb("http://friendlyheron.com/", "https://friendlyheron.com/"))
    f.web.parking_marker = ""
    f.ns = ["ns1.markmonitor.com", "ns2.markmonitor.com"]
    s = Scorer(SeedProfile.build(seed_fp(), [ORG, "Friendly Heron, Inc."], ["zdp"]), 70, 40, {}, {})
    r = s.score(f, cand("friendlyheron.com"), set())
    assert "held_brand" not in kinds(r)
    assert r.classification is C.REJECTED


def test_subsidiary_name_on_the_organizations_mail_tenant_is_owned():
    from helpers import ZDP_MX

    d = fp("zdpwest.com", mx=list(ZDP_MX), mail_tenants=["proofpoint:0099aa01"])
    r = scorer({"zdpwest.com": "ZDP West, LLC"}).score(d, cand("zdpwest.com"), set())
    assert r.classification is C.OWNED and "subsidiary_infra" in kinds(r)
    r = scorer().score(fp("zdpwest.com", mx=list(ZDP_MX), mail_tenants=["proofpoint:0099aa01"]),
                       cand("zdpwest.com"), set())
    assert r.classification is C.REVIEW


def test_another_organizations_domain_with_only_certificate_history_is_rejected():
    from domainfinder.models import CertInfo
    from domainfinder.sources.base import CtOrgHit

    other = "Kestrel Health Plan, Inc."
    ct = {"kestrel.org": CtOrgHit(org=ORG, count=1, latest_not_after="2026-04-14T00:00:00", current=True)}
    s = Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]), 70, 40, ct, {})
    d = fp("kestrel.org", rdap=rdap(registrar="Network Solutions, LLC", iana="2", org=other),
           cert=CertInfo(fetched=True, subject_org=other))
    r = s.score(d, cand("kestrel.org"), set())
    assert r.classification is C.REJECTED and "other_org_domain" in kinds(r)
    # Only the registrant names another organization: a person decides.
    d = fp("kestrel.org", rdap=rdap(registrar="Network Solutions, LLC", iana="2", org=other))
    assert s.score(d, cand("kestrel.org"), set()).classification is C.REVIEW


def test_inhouse_dns_alone_needs_a_second_tie():
    s = scorer()
    s.inhouse_ns = {"zdp-dns.com"}
    hosts = ["ns1.zdp-dns.com", "ns2.zdp-dns.com"]
    r = s.score(fp("clientshop.com", ns=list(hosts)), cand("clientshop.com"), {"zdp-dns.com"})
    assert r.classification is not C.OWNED and "inhouse_ns_only" in kinds(r)
    d = fp("zdpgolf.com", ns=list(hosts), rdap=rdap(org=ORG))
    assert s.score(d, cand("zdpgolf.com"), {"zdp-dns.com"}).classification is C.OWNED
    # Not in-house (an ordinary owned nameserver domain): delegation is control as before.
    s.inhouse_ns = set()
    r = s.score(fp("zdpgolf.com", ns=list(hosts), soa_rname="hostmaster.zdp.com"), cand("zdpgolf.com"), {"zdp-dns.com"})
    assert "inhouse_ns_only" not in kinds(r)


def test_organization_certificate_at_the_seeds_brand_registrar_is_owned():
    from domainfinder.models import CertInfo

    d = fp("zdpsnacks.com", rdap=rdap(region="", country=""), cert=CertInfo(fetched=True, subject_org=ORG),
           web=web("https://zdpsnacks.com/"))
    r = scorer().score(d, cand("zdpsnacks.com"), set())
    assert r.classification is C.OWNED and "cert_registrar" in kinds(r)
    # At a mass-market registrar: the certificate alone stays in review.
    d = fp("zdpsnacks.com", rdap=rdap(registrar="NameCheap, Inc.", iana="1068", region="", country=""),
           cert=CertInfo(fetched=True, subject_org=ORG), web=web("https://zdpsnacks.com/"))
    assert scorer().score(d, cand("zdpsnacks.com"), set()).classification is C.REVIEW


def test_in_use_sec_subsidiary_name_gets_its_registrar_lookup():
    from domainfinder.models import Evidence, Result, Strength
    from domainfinder.pipeline import needs_registrar

    def res(status, *ev):
        return Result(domain="zdppipeline.com", score=12, classification=C.REJECTED, status=status, sources={"edgar": ""},
                      evidence=list(ev))

    sub = Evidence("subsidiary", Strength.WEAK, 10, "matches SEC subsidiary ZDP Pipeline Company")
    name = Evidence("brand_label", Strength.WEAK, 2, "named after the organization")
    assert needs_registrar(res("active (HTTP 200)", name, sub))
    assert needs_registrar(res("mail only", sub))
    assert not needs_registrar(res("registered, no web/mail", name, sub))
    assert not needs_registrar(res("active (HTTP 200)", name))


def test_sign_in_to_the_organizations_entra_tenant():
    from domainfinder.entra import tenant_in_url
    from domainfinder.sources.base import CtOrgHit

    ours, theirs = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", "11111111-2222-3333-4444-555555555555"
    assert tenant_in_url(f"https://login.microsoftonline.com/{ours}/oauth2/v2.0/authorize?x=1") == ours
    assert tenant_in_url("https://login.microsoftonline.com/common/oauth2/authorize") == ""
    assert tenant_in_url(f"https://example.com/{ours}/") == ""
    ct = {"zdpshare.com": CtOrgHit(org=ORG, count=1, latest_not_after="2027-04-14T00:00:00", current=True)}
    s = Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]), 70, 40, ct, {})
    s.seed_tenants = {ours}

    def site(tenant):
        return fp("zdpshare.com", web=web("https://zdpshare.com/",
                                          f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"))

    r = s.score(site(ours), cand("zdpshare.com"), set())
    assert r.classification is C.OWNED and "sso_tenant" in kinds(r) and "foreign_redirect" not in kinds(r)
    r = s.score(site(theirs), cand("zdpshare.com"), set())
    assert r.classification is not C.OWNED and "sso_tenant" not in kinds(r)
    # The tenant alone is control evidence, not ownership on its own score.
    s.ct = {}
    r = scorer().score(site(ours), cand("zdpshare.com"), set())
    assert "sso_tenant" not in kinds(r)


def test_redacted_seed_registrant_counts_as_unpublished_region():
    # The seed's own registrant is redacted (privacy proxy, region still
    # shown): a registrant naming the organization at the same
    # brand-protection registrar gets the same-registrar credit.
    seed = seed_fp()
    seed.rdap = rdap(org="REDACTED FOR PRIVACY", region="OH")
    s = Scorer(SeedProfile.build(seed, [ORG], ["zdp"]), 70, 40, {}, {})
    d = fp("zdp.pl", rdap=rdap(org=ORG, region="OH"))
    r = s.score(d, cand("zdp.pl"), set())
    assert "registrar_brand" in kinds(r) and r.classification is C.OWNED


def test_registrant_at_a_mass_market_registrar_stays_in_review():
    seed = seed_fp()
    seed.rdap = rdap(org="REDACTED FOR PRIVACY", region="OH")
    s = Scorer(SeedProfile.build(seed, [ORG], ["zdp"]), 70, 40, {}, {})
    d = fp("zdp.pl", rdap=rdap(registrar="NameCheap, Inc.", iana="1068", org=ORG, region="OH"))
    assert s.score(d, cand("zdp.pl"), set()).classification is C.REVIEW


def test_own_dns_alone_at_a_retail_registrar_needs_a_second_tie():
    # The seed is at a brand-protection registrar (Markmonitor in the helper);
    # a zone on its DNS registered at a retail registrar may be a hosted
    # third party's.
    s = scorer()
    hosts = ["ns1.zdp-dns.com", "ns2.zdp-dns.com"]
    retail = rdap(registrar="NameCheap, Inc.", iana="1068", region="", country="")
    r = s.score(fp("clientshop.org", ns=list(hosts), soa_rname="hostmaster.zdp.com", rdap=retail),
                cand("clientshop.org"), {"zdp-dns.com"})
    assert r.classification is C.REVIEW and "inhouse_ns_only" in kinds(r)
    # Same registrar as the seed, or no registrar published: as before.
    for info in (rdap(region="", country=""), None):
        kw = {"rdap": info} if info else {}
        r = s.score(fp("zdpgolf.com", ns=list(hosts), soa_rname="hostmaster.zdp.com", **kw),
                    cand("zdpgolf.com"), {"zdp-dns.com"})
        assert r.classification is C.OWNED, r.evidence


def test_cctld_on_own_dns_at_a_local_registrar_is_not_held_back():
    s = scorer()
    hosts = ["ns1.zdp-dns.com", "ns2.zdp-dns.com"]
    local = rdap(registrar="nicar", iana="", region="", country="")
    r = s.score(fp("zdp.ar", ns=list(hosts), soa_rname="hostmaster.zdp.com", rdap=local),
                cand("zdp.ar"), {"zdp-dns.com"})
    assert r.classification is C.OWNED and "inhouse_ns_only" not in kinds(r)


def test_carrier_reassigned_network_of_the_organization_is_used_for_reverse_ip():
    from domainfinder.models import Netblock
    from domainfinder.sources.reverse_ns import own_addresses

    nb = Netblock(cidr="198.18.200.0/24", name="ZAYO-IDIA-370326-198-18-200-0-24", org=ORG)
    d = fp("zdpwest.com", a=["198.18.200.10"], netblocks=[nb])
    assert own_addresses(d, orgs=[ORG]) == ["198.18.200.10"]
    assert own_addresses(d) == []  # without the organization's names: the carrier's
    other = Netblock(cidr="198.18.200.0/24", name="ZAYO-IDIA-370326-198-18-200-0-24", org="Kestrel Health Plan, Inc.")
    assert own_addresses(fp("x.com", a=["198.18.200.10"], netblocks=[other]), orgs=[ORG]) == []


def test_zone_at_the_registrar_of_its_nameservers_domain_is_not_held_back():
    # An acquired business keeps its own (retail) registrar for its domains
    # and its nameserver domain alike.
    s = scorer()
    s.registrar_of = {"zdp-dns.com": "Network Solutions, LLC"}
    hosts = ["ns1.zdp-dns.com", "ns2.zdp-dns.com"]
    netsol = rdap(registrar="Network Solutions, LLC", iana="2", region="", country="")
    r = s.score(fp("zdpcard.com", ns=list(hosts), soa_rname="hostmaster.zdp-dns.com", rdap=netsol),
                cand("zdpcard.com"), {"zdp-dns.com"})
    assert r.classification is C.OWNED and "inhouse_ns_only" not in kinds(r)


def test_hosting_business_nameservers_need_a_second_tie():
    """G3: an owned domain's nameservers that mostly serve zones registered to
    other organizations are a hosting service (an acquired hosting business)."""
    from domainfinder.pipeline import hosting_ns_domains

    s = scorer()
    hosts = ["ns1.zdp-hosting.net", "ns2.zdp-hosting.net"]
    owned = {"zdp-hosting.net"}
    served = {}
    results = []
    for i, org in enumerate(["Brasserie Lumen SARL", "Office du Tourisme", "Studio Pellerin", ORG]):
        d = f"client{i}.fr"
        served[d] = "zdp-hosting.net"
        results.append(s.score(fp(d, ns=list(hosts), rdap=rdap(org=org)), cand(d), owned))
    for i in range(4):  # zones with no registrant published
        d = f"quiet{i}.fr"
        served[d] = "zdp-hosting.net"
        results.append(s.score(fp(d, ns=list(hosts), soa_rname="hostmaster.zdp-hosting.net"), cand(d), owned))
    assert hosting_ns_domains(results, served) == {"zdp-hosting.net"}
    s.hosting_ns = {"zdp-hosting.net"}
    r = s.score(fp("quiet0.fr", ns=list(hosts), soa_rname="hostmaster.zdp-hosting.net"), cand("quiet0.fr"), owned)
    assert r.classification is C.REVIEW and "inhouse_ns_only" in kinds(r)
    # A zone registered to the organization keeps its second tie.
    r = s.score(fp("client3.fr", ns=list(hosts), rdap=rdap(org=ORG)), cand("client3.fr"), owned)
    assert r.classification is C.OWNED


def test_own_dns_with_a_few_other_registrants_is_not_a_hosting_service():
    from domainfinder.pipeline import hosting_ns_domains

    s = scorer()
    hosts = ["ns1.zdp.com", "ns2.zdp.com"]
    served, results = {}, []
    orgs = [ORG] * 6 + ["Joint Venture Partner LLC", "Former Unit Inc."]
    for i, org in enumerate(orgs):
        d = f"zdpbrand{i}.com"
        served[d] = "zdp.com"
        results.append(s.score(fp(d, ns=list(hosts), rdap=rdap(org=org)), cand(d), {"zdp.com"}))
    assert hosting_ns_domains(results, served) == set()


def test_certificate_for_other_names_says_nothing_about_the_owner():
    """O7: a server presenting another organization's certificate that is not
    valid for the domain (a recycled cloud address, a self-signed default) is
    not evidence that the domain is that organization's."""
    from domainfinder.models import CertInfo
    from domainfinder.verify import cert_covers

    elsewhere = CertInfo(fetched=True, subject_org="Quillon Games Inc.", subject_cn="devkit.quillon.example",
                         sans=["devkit.quillon.example"])
    assert not cert_covers(elsewhere, "zdpbrand.com")
    s = scorer()
    d = fp("zdpbrand.com", rdap=rdap(org=ORG), soa_rname="hostmaster.zdp.com")
    d.cert = elsewhere
    r = s.score(d, cand("zdpbrand.com"), set())
    assert "cert_elsewhere" in kinds(r) and "different_org_cert" not in kinds(r)
    # A certificate that does cover the domain still names its operator.
    covering = CertInfo(fetched=True, subject_org="Quillon Games Inc.", subject_cn="zdpbrand.com",
                        sans=["zdpbrand.com", "*.zdpbrand.com"])
    assert cert_covers(covering, "zdpbrand.com") and cert_covers(covering, "ZDPBRAND.COM.")
    d.cert = covering
    r = s.score(d, cand("zdpbrand.com"), set())
    assert "different_org_cert" in kinds(r) and r.classification is not C.OWNED


def test_failed_lookups_are_not_counted_as_answers():
    """F1 robustness: the pool check counts the domains that answered, so a
    burst of lookup failures does not read as "few domains share the set"."""
    import asyncio

    from helpers import ZDP_NS
    from test_sources import ctx_for

    from domainfinder.dns import DnsAnswer
    from domainfinder.sources.reverse_ns import same_ns_set

    class HalfDown:
        async def query(self, name, rtype):
            if name.startswith("down"):
                return DnsAnswer("error", error="timeout")
            if rtype == "SOA":
                return DnsAnswer("ok", ["a1-1.akam.net. hostmaster.zdp.com. 1 3600 600 604800 300"])
            return DnsAnswer("ok", sorted(ZDP_NS))

    stats: dict = {}
    names = [f"up{i}.com" for i in range(5)] + [f"down{i}.com" for i in range(5)]
    got = asyncio.run(same_ns_set(ctx_for(resolver=HalfDown()), names, pause=0, stats=stats))
    assert len(got) == 5 and stats["answered"] == 5
