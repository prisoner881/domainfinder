"""1.9.30 changes."""


def test_ns_match_kept_when_its_soa_gets_no_answer():
    """A domain on the seed's NS set whose SOA lookup fails is kept as a
    candidate (a failed lookup is not another administrator)."""
    import asyncio

    from helpers import ZDP_NS
    from test_sources import ctx_for

    from domainfinder.dns import DnsAnswer
    from domainfinder.sources.reverse_ns import same_ns_set

    class SoaDown:
        async def query(self, name, rtype):
            if rtype == "SOA":
                if name.startswith("down"):
                    return DnsAnswer("error", error="timeout")
                if name.startswith("other"):
                    return DnsAnswer("ok", ["a1-1.akam.net. hostmaster.quillon.com. 1 3600 600 604800 300"])
                return DnsAnswer("ok", ["a1-1.akam.net. hostmaster.zdp.com. 1 3600 600 604800 300"])
            return DnsAnswer("ok", sorted(ZDP_NS))

    stats: dict = {}
    got = asyncio.run(same_ns_set(ctx_for(resolver=SoaDown()), ["upz.com", "down.com", "other.com"],
                                  pause=0, stats=stats))
    assert got == {"upz.com", "down.com"} and stats["soa_unanswered"] == 1


def test_footer_far_before_the_end_of_a_large_page_is_read():
    from domainfinder.collectors.web import extract_copyright
    page = ("<html><body><div>Zyntara stadium</div><footer>© 2026 Board of Regents of the University of Zyntara"
            "</footer><script>" + "x" * 1_200_000 + "</script></body></html>")
    assert extract_copyright(page) == ["Board of Regents of the University of Zyntara"]


def test_a_governing_board_names_the_body_it_governs():
    from domainfinder.orgnames import same_org
    assert same_org("Board of Regents of the University of Zyntara", "University of Zyntara")
    assert same_org("The Trustees of Quillon College", "Quillon College")
    assert same_org("President and Fellows of Zyntara College", "Zyntara College")
    assert not same_org("Board of Regents of the University of Quillon", "University of Zyntara")


def _af1_run(f):
    from helpers import cand, seed_fp

    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    return score_all(s, [(f, cand(f.domain))])[0]


def _af1_site(domain, holder, **kw):
    from domainfinder.models import WebInfo
    return WebInfo(fetched=True, chain=[f"https://{domain}/"], final_url=f"https://{domain}/", status=200,
                   copyright_orgs=[holder], **kw)


def _af1_common():
    from helpers import seed_fp
    seed = seed_fp()
    return dict(ns=list(seed.ns), mx=list(seed.mx), mail_tenants=list(seed.mail_tenants))


def _read_rdap(**kw):
    """A registration whose registrar was asked: blank registrant, another registrar."""
    from domainfinder.models import RdapInfo
    d = dict(available=True, registrar="Example Registrar, Inc.", registrar_iana_id="9999",
             sources=["rdap.example-registry.test", "rdap.example-registrar.test"])
    d.update(kw)
    return RdapInfo(**d)


def test_af1_practice_site_goes_to_review_once_its_registrar_was_read():
    from helpers import fp

    from domainfinder.models import Classification
    f = fp("smithfamilydental.com", web=_af1_site("smithfamilydental.com", "Smith Family Dental, PLLC"),
           rdap=_read_rdap(), **_af1_common())
    r = _af1_run(f)
    assert r.classification is Classification.REVIEW and any(e.kind == "independent_business" for e in r.evidence)


def test_af1_waits_for_the_registrar():
    from helpers import fp

    from domainfinder.models import Classification, RdapInfo
    f = fp("smithfamilydental.com", web=_af1_site("smithfamilydental.com", "Smith Family Dental, PLLC"),
           rdap=RdapInfo(available=True, registrar="Example Registrar, Inc.", sources=["rdap.example-registry.test"]),
           **_af1_common())
    r = _af1_run(f)
    assert r.classification is Classification.OWNED and any(e.kind == "registrar_not_asked" for e in r.evidence)


def test_af1_leaves_vendors_subsidiaries_and_bound_sites_alone():
    from helpers import fp

    from domainfinder.models import Classification, WebInfo
    common = _af1_common()
    # a vendor's notice without a practice/property word
    f = fp("zdpstore.com", web=_af1_site("zdpstore.com", "Bensussen Example & Associates, LLC"), rdap=_read_rdap(),
           **common)
    assert _af1_run(f).classification is Classification.OWNED
    # registered to the organization
    f = fp("zdpdental.com", web=_af1_site("zdpdental.com", "Quillon Dental Express, S.A."),
           rdap=_read_rdap(registrant_org="Zyntara Data Processing, Inc."), **common)
    assert _af1_run(f).classification is Classification.OWNED
    # certificate shared with a brand domain AND the page trusts it: bound into the organization's sites
    f = fp("quillondental.es", web=_af1_site("quillondental.es", "Quillon Dental Express, S.A.",
                                             csp_domains=["zdp.es"]), rdap=_read_rdap(), **common)
    f.cert.sans = ["quillondental.es", "zdp.es", "zdp-medical.pt"]
    assert _af1_run(f).classification is Classification.OWNED


def test_why_notes_are_printed_in_the_csv():
    from domainfinder.models import WHY_NOTES
    for k in ("independent_business", "registrar_not_asked", "public_body_zone", "name_only"):
        assert k in WHY_NOTES


def test_second_look_registrars_budget_and_skips():
    from helpers import fp

    from domainfinder.models import Classification, Evidence, RdapInfo, Result, Strength
    from domainfinder.pipeline import SECOND_LOOK_SMALL, second_look_registrars

    class R:
        def __init__(self, names):
            self.names = set(names)

        def deferred(self):
            return self.names

    def row(d, registrar, kind="namespace"):
        f = fp(d, rdap=RdapInfo(available=True, registrar=registrar))
        return Result(domain=d, score=100, classification=Classification.OWNED, status="active",
                      evidence=[Evidence(kind, Strength.STRONG, 50, "x")], sources={}, fingerprint=f)

    rows = [row(f"a{i}.com", "CSC Corporate Domains, Inc.") for i in range(3)]
    rows += [row(f"g{i}.com", "GoDaddy.com, LLC") for i in range(5)] + [row("b.com", "Brandsight, Inc.")]
    rows += [row("k.com", "Key-Systems GmbH"), row("r.com", "CSC Corporate Domains, Inc.", kind="redirect")]
    got = second_look_registrars(rows, R([r.domain for r in rows]))
    assert {"a0.com", "a1.com", "a2.com"} <= got
    assert sum(d.startswith("g") or d == "b.com" for d in got) == SECOND_LOOK_SMALL["godaddy"]  # one for both
    assert "k.com" not in got and "r.com" not in got


def test_wikidata_subsidiary_names_are_kept_and_ended_links_left_out():
    from domainfinder.sources.wikidata import build_query
    q = build_query("zdp.com")
    assert "OPTIONAL { ?st pq:P582 ?end }" in q and "OPTIONAL { ?sub wdt:P856 ?site }" in q


def test_wikidata_subsidiary_registrant_is_neutral_and_blocks_af1():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import Classification
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    s.wikidata_subs = ["Quillon Oncology Network"]
    f = fp("alliancequillon.com", web=_af1_site("alliancequillon.com", "Alliance Cancer Specialists"),
           rdap=_read_rdap(registrant_org="Quillon Oncology Network"), **_af1_common())
    r = score_all(s, [(f, cand(f.domain))])[0]
    kinds = {e.kind for e in r.evidence}
    assert "wikidata_sub_org" in kinds and "different_org_rdap" not in kinds and "independent_business" not in kinds
    assert r.classification is Classification.OWNED


def test_sec_ticker_match_for_a_name_written_run_together(monkeypatch):
    import asyncio

    from test_sources import ctx_for

    from domainfinder.sources import edgar
    cls = next(v for k, v in vars(edgar).items() if isinstance(v, type) and k.endswith("Source") and k != "Source")
    class R:
        ok, status = True, 200

        def json(self):
            return {"0": {"cik_str": 4242, "ticker": "ZQ", "title": "ZYNTARA QUILLON CORP"}}

    async def get(url, **kw):
        return R()

    ctx = ctx_for(http=type("H", (), {"get": staticmethod(get)})())
    ctx.org_names = ["ZyntaraQuillon"]
    seen = {}

    async def last(self, ctx, hdr, cik):
        seen["cik"] = cik
        return None

    async def former(self, ctx, hdr):
        return None

    monkeypatch.setattr(cls, "_last_10k", last)
    monkeypatch.setattr(cls, "_former_registrant", former)
    src = cls.__new__(cls)
    src.settings = type("S", (), {"sec_user_agent": "x"})()
    asyncio.run(src.candidates(ctx))
    assert seen["cik"] == 4242


def test_a_site_four_owned_domains_redirect_to_is_reviewed_not_rejected():
    from helpers import fp, web

    from domainfinder.models import Classification, Evidence, Result, Strength
    from domainfinder.pipeline import redirect_convergence

    def res(d, cls, final=None):
        f = fp(d, web=web(f"https://{d}/", final) if final else web(f"https://{d}/"))
        return Result(domain=d, score=100 if cls is Classification.OWNED else 0, classification=cls, status="x",
                      evidence=[Evidence("redirect", Strength.STRONG, 60, "x")], sources={}, fingerprint=f)

    owned = [res(f"zdp{i}.com", Classification.OWNED, "https://www.zdpmedicine.org/") for i in range(4)]
    target = res("zdpmedicine.org", Classification.REJECTED)
    few = res("other.org", Classification.REJECTED)
    notes: list[str] = []
    redirect_convergence(owned + [target, few], "zdp.com", 40, notes)
    assert target.classification is Classification.REVIEW and target.score == 40
    assert few.classification is Classification.REJECTED and notes


def test_an_ns_domain_registered_to_the_organization_is_its_own_dns():
    import asyncio

    from test_sources import ctx_for

    from domainfinder.models import RdapInfo
    from domainfinder.sources.reverse_ns import ns_registered_to_org

    class Rdap:
        def __init__(self, org):
            self.info = RdapInfo(available=True)
            self.org = org

        async def domain(self, d):
            return self.info

        def deferred(self):
            return {"zdpdns.net"}

        async def fetch_deferred(self, ds, spacing=0.25):
            self.info.registrant_org = self.org

    ctx = ctx_for()
    ctx.collectors.rdap = Rdap("Zyntara Data Processing, Inc.")
    assert asyncio.run(ns_registered_to_org(ctx, "zdpdns.net"))
    ctx.collectors.rdap = Rdap("Quillon Hosting LLC")
    assert not asyncio.run(ns_registered_to_org(ctx, "zdpdns.net"))


def test_sending_names():
    from domainfinder.verify import SENDING_NAME
    for lab in ("quillon-email", "email-quillon", "quillonemail", "quillon-enews", "quillon-service", "e-quillon",
                "pages-quillon", "quillon-communications"):
        assert SENDING_NAME.search(lab), lab
    for lab in ("quillon", "zdpcloud", "emailage", "servicenow"):
        assert not SENDING_NAME.search(lab), lab


def test_partly_matching_ns_set_reads_the_other_side():
    """The resolver holds the registry's 2-host delegation; the zone itself
    publishes the seed's full set: the domain matches."""
    import asyncio

    from helpers import ZDP_NS
    from test_sources import ctx_for

    from domainfinder.dns import DnsAnswer
    from domainfinder.sources.reverse_ns import same_ns_set
    full = sorted(ZDP_NS)

    class Split:
        async def query(self, name, rtype):
            if rtype == "SOA":
                return DnsAnswer("ok", ["a1-1.akam.net. hostmaster.zdp.com. 1 3600 600 604800 300"])
            return DnsAnswer("ok", full[:1] + ["other1.example.net", "other2.example.net"])

        async def authoritative_ns(self, d, ns):
            return DnsAnswer("ok", full if d == "split.com" else ns)

        async def delegation_ns(self, d, parent):
            return DnsAnswer("error", error="x")

    stats: dict = {}
    got = asyncio.run(same_ns_set(ctx_for(resolver=Split()), ["split.com", "stranger.com"], pause=0, stats=stats))
    assert got == {"split.com"} and stats["reread"] == 2


def test_reverse_ns_moves_on_past_a_host_that_errors():
    import asyncio

    from domainfinder.sources.reverse_ns import reverse_ns

    asked = []

    class R:
        def __init__(self, text):
            self.text, self.ok, self.status = text, True, 200

    class H:
        async def get(self, url, params=None, **kw):
            asked.append(params["q"])
            return R("error check your search parameter" if params["q"] == "bad.zdp.com" else "a.com\nb.com")

    hosts = ["bad.zdp.com", "ns1.zdp.com", "ns2.zdp.com", "ns1.zdpdns.com", "ns1.zdpnet.com"]
    got = asyncio.run(reverse_ns(H(), hosts, [], max_ok=2))
    # The next host of zdp.com after the one that errored; then not ns2.zdp.com
    # (zdp.com already answered), but the next nameserver domain.
    assert asked == ["bad.zdp.com", "ns1.zdp.com", "ns1.zdpdns.com"] and set(got) == {"a.com", "b.com"}


def test_scorer_takes_the_registry_set_when_the_zone_lists_others():
    from helpers import ZDP_NS, cand, fp, seed_fp

    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    f = fp("zdpiis.com", ns=["dns1.p02.example-dns.net", "dns2.p02.example-dns.net"],
           delegation_ns=sorted(ZDP_NS))
    r = score_all(s, [(f, cand(f.domain))])[0]
    assert any(e.kind in ("ns_set", "namespace") and e.points > 0 for e in r.evidence)


def test_an_old_certificate_does_not_take_away_the_brand_zone_rule():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import Classification
    from domainfinder.verify import Scorer, SeedProfile, score_all
    from domainfinder.sources.base import CtOrgHit
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40,
               {"zdp.ph": CtOrgHit(org="Zyntara Data Processing, Inc.", latest_not_after="2022-02-04", current=False)})
    f = fp("zdp.ph", soa_rname="hostmaster.zdp.com")
    r = score_all(s, [(f, cand(f.domain))])[0]
    assert r.classification is Classification.OWNED and any(e.kind == "brand_zone" for e in r.evidence)


def test_soa_contact_with_the_zone_name_appended():
    from domainfinder.collectors.dnsinfo import rname_domain
    assert rname_domain("nadmin.zdp.com.quillon.com", "quillon.com") == "zdp.com"
    assert rname_domain("nadmin.zdp.com", "zdp.design") == "zdp.com"
    assert rname_domain("dns\\.manager.us.zdp.com", "zdpfood.be") == "zdp.com"  # escaped dot, .us-like label
    assert rname_domain("dns\\.manager.us.zdp.com", "zdp.com") == "zdp.com"
    assert rname_domain("dns.manager.us.zdp.com", "zdpfood.be") == "zdp.com"
    assert rname_domain("hostmaster.zdp.com") == "zdp.com"
    assert rname_domain("dns.admin.zdp.com") == "zdp.com"
    assert rname_domain("nadmin.zdp.com.quillon.com") == "quillon.com"  # no zone given: as before


def test_soa_of_dns_service():
    from helpers import fp

    from domainfinder.verify import soa_of_dns_service
    # hostmaster at the DNS service that hosts the zone: its default contact
    assert soa_of_dns_service(fp("quillon-email.com", ns=["ns1.zdpmail-dns.com", "ns2.zdpmail-dns.com"],
                                 soa_rname="hostmaster.zdpmail-dns.com"))
    # the organization's own domain as contact on the service's nameservers: not the default
    assert not soa_of_dns_service(fp("quillon-email.com", ns=["ns1.zdpmail-dns.com"], soa_rname="dns.zdp.com"))
    # an organization's own DNS domain: true here too, but only provider seeds use the answer
    assert soa_of_dns_service(fp("zdpinsure.com", ns=["ns01.zdpdns.com"], soa_rname="hostmaster.zdpdns.com"))
    assert not soa_of_dns_service(fp("zdp.org", ns=[], soa_rname="hostmaster.zdp.com"))


def test_review_rows_on_own_nameservers_get_their_address_from_each_server():
    import asyncio

    from helpers import CORENET, cand, fp, seed_fp

    from domainfinder.models import Classification
    from domainfinder.pipeline import complete_own_ns_addresses
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    f = fp("teamzdp.org", ns=["ns1.zdp.com", "ns2.zdp.com"])
    items = [(f, cand(f.domain))]
    results = score_all(s, items)

    class Res:
        async def authoritative_a(self, d, ns):
            return ["198.18.93.57"]

    class Rdap:
        async def ip(self, ip):
            return CORENET

    class C:
        resolver, rdap = Res(), Rdap()

    if results[0].classification is Classification.REVIEW:
        out = asyncio.run(complete_own_ns_addresses(C(), s, items, results, "zdp.com"))
        assert f.a == ["198.18.93.57"] and any(e.kind == "netblock" for e in out[0].evidence)


def test_every_dmarc_record_counts():
    import asyncio

    from helpers import fp

    from domainfinder.collectors.dnsinfo import collect_dmarc
    from domainfinder.dns import DnsAnswer

    class Res:
        async def query(self, name, rtype):
            if name == "_dmarc.zdpvalve.com":
                return DnsAnswer("ok", ["v=DMARC1; p=none; rua=mailto:dmarc_rua@example-host.net",
                                        "v=DMARC1; p=reject; rua=mailto:dmarc@zdp.com"])
            return DnsAnswer("nxdomain")

    f = fp("zdpvalve.com")
    asyncio.run(collect_dmarc(f, Res()))
    assert set(f.dmarc_addresses) == {"dmarc_rua@example-host.net", "dmarc@zdp.com"}


def test_ended_wikidata_relation_gives_a_candidate_but_no_name():
    import asyncio

    from test_sources import ctx_for

    from domainfinder.sources.wikidata import WikidataSource

    class R:
        ok, status = True, 200

        def json(self):
            return {"results": {"bindings": [
                {"subLabel": {"value": "Quillon Mills"}, "site": {"value": "https://quillonmills.com/"},
                 "end": {"value": "2019-01-01T00:00:00Z"}},
                {"subLabel": {"value": "Zyntara Health"}, "site": {"value": "https://zdphealth.com/"}}]}}

    async def get(url, **kw):
        return R()

    ctx = ctx_for(http=type("H", (), {"get": staticmethod(get)})())
    src = WikidataSource.__new__(WikidataSource)
    src.settings = type("S", (), {"contact": "", "wikidata": True})()
    cands = asyncio.run(src.candidates(ctx))
    assert {c.domain for c in cands} == {"quillonmills.com", "zdphealth.com"}
    assert ctx.wikidata_subsidiaries == ["Zyntara Health"]


def test_a_provider_seeds_registered_dns_domain_is_not_its_own_dns():
    import asyncio

    from test_sources import ctx_for

    from domainfinder.models import RdapInfo
    from domainfinder.provider import CURRENT, ProviderSeed
    from domainfinder.sources.reverse_ns import ns_registered_to_org

    class Rdap:
        async def domain(self, d):
            return RdapInfo(available=True, registrant_org="Zyntara Data Processing, Inc.")

        def deferred(self):
            return set()

    ctx = ctx_for()
    ctx.collectors.rdap = Rdap()
    tok = CURRENT.set(ProviderSeed(active=True))
    try:
        assert not asyncio.run(ns_registered_to_org(ctx, "zdpcloud-dns.net"))
    finally:
        CURRENT.reset(tok)
    assert asyncio.run(ns_registered_to_org(ctx, "zdpcloud-dns.net"))


def test_sec_registrant_with_its_legal_form_written_out_in_the_label():
    from domainfinder.sources.edgar import registrant_for_domain
    t = {"0": {"cik_str": 1, "ticker": "ZQ", "title": "ZYNTARA CORP"},
         "1": {"cik_str": 2, "ticker": "QX", "title": "QUILLON MEDIA INC"}}
    assert registrant_for_domain(t, "zyntaracorporation.com") == "ZYNTARA CORP".title() or \
        registrant_for_domain(t, "zyntaracorporation.com")
    assert registrant_for_domain(t, "quillonmediaincorporated.com")



def test_zone_side_ns_set_is_read_when_the_resolver_gave_the_registrys():
    import asyncio

    from helpers import cand, fp, seed_fp

    from domainfinder.dns import DnsAnswer
    from domainfinder.pipeline import complete_delegations
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    cdn = ["a1-1.cdn-dns.example", "a2-2.cdn-dns.example"]
    f = fp("zdphotels.com", ns=cdn, mx=["mx1.zdp.com"])
    items = [(f, cand(f.domain))]
    results = score_all(s, items)

    class Res:
        async def delegation_ns(self, d, parent):
            return DnsAnswer("ok", cdn)

        async def authoritative_ns(self, d, ns):
            return DnsAnswer("ok", ["ns2.zdp.com", "ns3.zdp.com"])

    class C:
        resolver = Res()

    out = asyncio.run(complete_delegations(C(), s, items, results))
    assert f.delegation_ns == ["ns2.zdp.com", "ns3.zdp.com"]
    assert any(e.kind == "namespace" for e in out[0].evidence)


def test_crtsh_org_searches_the_entitys_former_names_too(monkeypatch):
    import asyncio

    from test_sources import ctx_for

    from domainfinder.sources import crtsh
    asked = []

    async def fake(http, params, timeout):
        asked.append(params.get("O"))
        if params.get("O") == "Zyntara Broadcasting Corporation":
            return crtsh.CtRows([{"common_name": "zdpnews.com", "name_value": "Zyntara Broadcasting Corporation",
                                  "not_after": "2099-01-01T00:00:00"}], "database", 50_000)
        return crtsh.CtRows([], "database", 50_000)

    monkeypatch.setattr(crtsh, "crtsh_json", fake)
    ctx = ctx_for()
    ctx.former_names = ["Zyntara Broadcasting Corporation"]
    src = crtsh.CrtshOrgSource.__new__(crtsh.CrtshOrgSource)
    src.settings = type("S", (), {"crtsh_timeout": 5})()
    cands = asyncio.run(src.candidates(ctx))
    assert "Zyntara Broadcasting Corporation" in asked and "zdpnews.com" in {c.domain for c in cands}


def test_ns_match_kept_when_its_soa_answer_has_no_record():
    import asyncio

    from helpers import ZDP_NS
    from test_sources import ctx_for

    from domainfinder.dns import DnsAnswer
    from domainfinder.sources.reverse_ns import same_ns_set

    class Empty:
        async def query(self, name, rtype):
            if rtype == "SOA":
                return DnsAnswer("nodata") if name.startswith("empty") else DnsAnswer(
                    "ok", ["a1-1.akam.net. hostmaster.quillon.com. 1 3600 600 604800 300"])
            return DnsAnswer("ok", sorted(ZDP_NS))

    got = asyncio.run(same_ns_set(ctx_for(resolver=Empty()), ["empty.com", "other.com"], pause=0, stats={}))
    assert got == {"empty.com"}


def test_a_redirect_to_a_hosted_sign_in_service_is_not_unrelated():
    from helpers import cand, fp, seed_fp, web

    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    f = fp("zdppatients.com", ns=list(seed_fp().ns),
           web=web("https://zdppatients.com/", "https://zdp-login.auth.us-east-1.amazoncognito.com/login"))
    r = score_all(s, [(f, cand(f.domain))])[0]
    kinds = {e.kind for e in r.evidence}
    assert "foreign_redirect" not in kinds and "redirect_signin" in kinds


def test_ct_san_reads_current_ct_certificates_of_owned_domains(monkeypatch):
    import asyncio

    from helpers import fp

    from domainfinder.models import CertInfo, Classification, Evidence, Result, Strength
    from domainfinder.pipeline import ct_san_candidates
    from domainfinder.sources import crtsh

    async def fake(http, params, timeout):
        assert params["q"] == "zdpair.com" and params["exclude"] == "expired"
        return crtsh.CtRows([{"name_value": "zdpair.com\nzdpaircargo.com\nzdpair.co.jp"},
                             {"name_value": "cdn1.example\nzdpair.com\n" + "\n".join(f"c{i}.example" for i in range(60))}],
                            "database", 50_000)

    monkeypatch.setattr(crtsh, "crtsh_json", fake)
    f = fp("zdpair.com", cert=CertInfo(fetched=True, sans=["zdpair.com", "www.zdpair.com"]))
    r = Result(domain="zdpair.com", score=100, classification=Classification.OWNED, status="active",
               evidence=[Evidence("cert_org", Strength.STRONG, 50, "x")], sources={}, fingerprint=f)
    notes: list[str] = []
    got = asyncio.run(ct_san_candidates(None, [r], {"zdpair.com"}, "zdp.com", 5, notes))
    assert {c.domain for c in got} == {"zdpaircargo.com", "zdpair.co.jp"} and notes


def test_affiliates_and_franchise_rule_moves_a_dealers_own_site_not_the_makers():
    from helpers import fp

    from domainfinder.models import Classification, RdapInfo
    common = _af1_common()
    thick = RdapInfo(available=True, sources=["rdap.registry-thick.test"])  # a .de-like registry: no registrant
    f = fp("zdp-kauderer.de", web=_af1_site("zdp-kauderer.de", "Autohaus Kauderer GmbH"), rdap=thick, **common)
    r = _af1_run(f)
    assert r.classification is Classification.REVIEW and any(e.kind == "independent_business" for e in r.evidence)
    own = fp("zdp-bank.de", web=_af1_site("zdp-bank.de", "ZDP Bank GmbH"), rdap=thick, **common)
    assert _af1_run(own).classification is Classification.OWNED


def test_a_dealer_site_on_a_dealer_website_service_goes_to_review():
    from helpers import fp

    from domainfinder.models import Classification, RdapInfo
    thick = RdapInfo(available=True, sources=["rdap.registry-thick.test"])
    common = _af1_common()
    f = fp("zdp-mueller-ulm.de", www_cname=["zdp-mueller-ulm.geronimoweb.com"], rdap=thick, **common)
    r = _af1_run(f)
    assert r.classification is Classification.REVIEW and any(e.kind == "independent_business" for e in r.evidence)
    near = fp("zdpdealer.de", www_cname=["shop.zdpcatdealer.com"], rdap=thick, **common)  # not a whole match
    assert _af1_run(near).classification is Classification.OWNED


def test_an_owned_site_redirecting_to_a_dealers_site_follows_it():
    from helpers import fp, web

    from domainfinder.models import Classification, Evidence, Result, Strength
    from domainfinder.pipeline import follow_independent_targets

    def res(d, cls, ev, final=None):
        f = fp(d, web=web(f"https://{d}/", final) if final else web(f"https://{d}/"))
        return Result(domain=d, score=100 if cls is Classification.OWNED else 69, classification=cls, status="x",
                      evidence=ev, sources={}, fingerprint=f)

    dealer = res("zdp-bernds.de", Classification.REVIEW, [Evidence("independent_business", Strength.INFO, 0, "x")])
    town = res("zdp-bernds-ulm.de", Classification.OWNED, [Evidence("namespace", Strength.STRONG, 50, "x")],
               "https://www.zdp-bernds.de/")
    regd = res("zdp-bernds-hq.de", Classification.OWNED, [Evidence("rdap_org", Strength.STRONG, 60, "x")],
               "https://www.zdp-bernds.de/")
    follow_independent_targets([dealer, town, regd], "zdp.com", 70, [])
    assert town.classification is Classification.REVIEW and regd.classification is Classification.OWNED


def test_a_seed_whose_zone_lists_part_of_the_registrys_set_matches_on_that_part():
    import asyncio

    from helpers import cand, fp, seed_fp

    from domainfinder.dns import DnsAnswer
    from domainfinder.pipeline import refresh_ns
    from domainfinder.verify import Scorer, SeedProfile, score_all
    four = ["ns1.p201.dns.example-cloud.net", "ns2.p201.dns.example-cloud.net",
            "ns3.p201.dns.example-cloud.net", "ns4.p201.dns.example-cloud.net"]
    seed = seed_fp()
    seed.ns = sorted(four + ["ns1.d-zone.example", "ns2.d-zone.example"])

    class Res:
        async def authoritative_ns(self, d, ns):
            return DnsAnswer("ok", four)

    asyncio.run(refresh_ns(seed, Res()))
    assert len(seed.ns) == 6 and seed.delegation_ns == sorted(four)
    s = Scorer(SeedProfile.build(seed, ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    f = fp("zdpinsured.com", ns=sorted(four))
    r = score_all(s, [(f, cand(f.domain))])[0]
    assert any(e.kind == "ns_set" and "4/4" in e.detail for e in r.evidence), [e.detail for e in r.evidence]


def test_registrar_lookups_that_failed_twice_get_a_last_try():
    import asyncio

    from domainfinder.collectors import rdap as R
    from domainfinder.models import RdapInfo

    c = R.RdapClient.__new__(R.RdapClient)
    c._late, c._cool = [("https://rdap.slow-registrar.test/domain/zdpinfra.com", RdapInfo(), "zdpinfra.com")], {}
    from collections import Counter
    c.registrar_failures = Counter({"rdap.slow-registrar.test": 1})

    async def reg(href, info, first=True):
        info.registrant_org = "Zyntara Data Processing, Inc."
        return True

    c._registrar = reg
    c._cooling = lambda host: False
    assert asyncio.run(c.retry_late()) == 1 and "rdap.slow-registrar.test" not in c.registrar_failures


def test_a_domain_naming_a_different_listed_company_goes_to_review():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import CertInfo, Classification
    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, score_all

    def run(listed):
        s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
        s.other_companies = {normalize(n) for n in listed}
        s.own_group = ["Zyntara Data Processing, Inc."]  # the seed's own listed company is known
        f = fp("zdpvacations.com", web=_af1_site("zdpvacations.com", "ZDP Vacations Inc."),
               cert=CertInfo(subject_org="ZDP Vacations Inc."), **_af1_common())
        return score_all(s, [(f, cand(f.domain))])[0]

    r = run(["ZDP Vacations Inc.", "Zyntara Data Processing, Inc."])
    assert r.classification is Classification.REVIEW and "other_listed_company" in {e.kind for e in r.evidence}
    assert "brand_org" in {e.kind for e in r.evidence}  # a name carrying the brand is no tie
    # The organization's own listed name never counts against it.
    r = run(["Zyntara Data Processing, Inc."])
    assert "other_listed_company" not in {e.kind for e in r.evidence}


def test_wikidata_buildings_give_a_candidate_but_no_name():
    import asyncio

    from test_sources import ctx_for

    from domainfinder.sources.wikidata import WikidataSource, build_query
    assert "FILTER NOT EXISTS" not in build_query("zdp.com") and "?thing" in build_query("zdp.com")

    class R:
        ok, status = True, 200

        def json(self):
            return {"results": {"bindings": [
                {"subLabel": {"value": "Quillon Mills"}, "site": {"value": "https://quillonmills.com/"},
                 "thing": {"value": "true"}},
                {"subLabel": {"value": "Zyntara Health"}, "site": {"value": "https://zdphealth.com/"},
                 "thing": {"value": "false"}}]}}

    async def get(url, **kw):
        return R()

    ctx = ctx_for(http=type("H", (), {"get": staticmethod(get)})())
    src = WikidataSource.__new__(WikidataSource)
    src.settings = type("S", (), {"contact": "", "wikidata": True})()
    cands = asyncio.run(src.candidates(ctx))
    assert {c.domain for c in cands} == {"quillonmills.com", "zdphealth.com"}
    assert ctx.wikidata_subsidiaries == ["Zyntara Health"]


def test_a_shared_address_does_not_take_a_reverse_ip_slot():
    import asyncio

    from domainfinder.sources.reverse_ns import SHARED_IP_COUNT, reverse_ip
    asked = []

    class R:
        ok, status = True, 200

        def __init__(self, text):
            self.text = text

    async def get(url, params=None, **kw):
        asked.append(params["q"])
        if params["q"].endswith(".1"):
            return R("\n".join(f"site{i}.com" for i in range(SHARED_IP_COUNT + 5)))
        return R(f"zdp-{params['q'].split('.')[-1]}.com")

    http = type("H", (), {"get": staticmethod(get)})()
    out = asyncio.run(reverse_ip(http, ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"], [], useful=2))
    assert asked == ["192.0.2.1", "192.0.2.2", "192.0.2.3"] and set(out) == {"zdp-2.com", "zdp-3.com"}


def test_a_live_certificate_naming_another_company_is_neutral_beside_a_current_one_in_the_orgs_name():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import CertInfo
    from domainfinder.sources.base import CtOrgHit
    from domainfinder.verify import Scorer, SeedProfile
    ct = {"quillonair.com": CtOrgHit(org="Zyntara Data Processing, Inc.", count=2,
                                     latest_not_after="2099-05-07", current=True)}
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40, ct)
    r = s.score(fp("quillonair.com", cert=CertInfo(subject_org="Quillon Airlines, Inc")), cand("quillonair.com"), set())
    assert any(e.kind == "ct_org_current" and e.points > 0 for e in r.evidence)
    d = next(e for e in r.evidence if e.kind == "different_org_cert")
    assert d.points == 0 and "not counted" in d.detail


def test_a_one_word_listed_name_is_too_ambiguous_for_the_other_company_rule():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import CertInfo
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    s.other_companies = {"quillon"}
    f = fp("quillon.com", web=_af1_site("quillon.com", "Quillon Corp"), cert=CertInfo(subject_org="Quillon Corp"),
           **_af1_common())
    r = score_all(s, [(f, cand(f.domain))])[0]
    assert "other_listed_company" not in {e.kind for e in r.evidence}


def test_sec_former_names_newest_first_and_spelled_as_certificates_write_them():
    import asyncio

    from domainfinder.sources import edgar

    class R:
        ok, status, text = True, 200, ""

        def __init__(self, data):
            self.data = data

        def json(self):
            return self.data

    async def get(url, **kw):
        if url == edgar.TICKERS:
            return R({"0": {"cik_str": 4242, "ticker": "ZDP", "title": "Zyntara Global Inc."}})
        return R({"formerNames": [{"name": "QUILLON INC", "from": "1994", "to": "2006"},
                                  {"name": "ZDP CORP", "from": "2006", "to": "2019"}]})

    http = type("H", (), {"get": staticmethod(get)})()
    out = asyncio.run(edgar.sec_former_names(http, "test agent", ["Zyntara Global Inc."]))
    assert out == ["ZDP Corporation", "QUILLON Inc."]


def test_a_cdn_certificate_for_other_names_is_not_another_company():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import CertInfo
    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    s.other_companies = {normalize("Quillon Edge Networks, Inc.")}
    f = fp("zdp.com.mx", cert=CertInfo(subject_org="Quillon Edge Networks, Inc.", sans=["a248.e.quillonedge.net"]),
           **_af1_common())
    r = score_all(s, [(f, cand(f.domain))])[0]
    assert "other_listed_company" not in {e.kind for e in r.evidence}


def test_a_dealer_site_in_a_tld_without_rdap_service_goes_to_review():
    from helpers import fp

    from domainfinder.collectors.rdap import NO_RDAP_SERVICE
    from domainfinder.models import Classification, RdapInfo
    none = RdapInfo(available=False, error=NO_RDAP_SERVICE)
    common = _af1_common()
    r = _af1_run(fp("zdp-mueller-ulm.de", www_cname=["zdp-mueller-ulm.geronimoweb.com"], rdap=none, **common))
    assert r.classification is Classification.REVIEW
    e = next(e for e in r.evidence if e.kind == "independent_business")
    assert e.detail.startswith("its website runs on geronimoweb.com")
    # A registry that does publish registrants, but was not read: kept owned.
    r = _af1_run(fp("zdp-mueller.at", www_cname=["zdp-mueller.geronimoweb.com"], rdap=none, **common))
    assert r.classification is Classification.OWNED
    # A failed lookup is not "no service".
    failed = RdapInfo(available=False, error="RDAP unavailable (HTTP 503)")
    r = _af1_run(fp("zdp-weber.de", www_cname=["zdp-weber.geronimoweb.com"], rdap=failed, **common))
    assert r.classification is Classification.OWNED


def test_a_wikidata_subsidiary_listed_separately_with_sec_is_not_a_subsidiary():
    from domainfinder.orgnames import normalize
    from domainfinder.pipeline import listed_separately
    listed = {normalize("Zyntara Vacations Inc."), normalize("Quillon Systems Inc.")}
    subs = ["Zyntara Vacations Inc.", "Quillon Systems Inc.", "Zyntara Health LLC"]
    # Quillon Systems is in the Exhibit 21: still a subsidiary.
    assert listed_separately(subs, listed, ["Quillon Systems, Inc."]) == ["Zyntara Vacations Inc."]


def test_reverse_ns_uses_a_busy_host_under_the_seeds_own_domain():
    import asyncio

    from domainfinder.sources import reverse_ns as R

    class Resp:
        ok, status = True, 200

        def __init__(self, text):
            self.text = text

    async def ht_get(http, host, pause=10.0):
        return Resp("\n".join(f"zdpsite{i}.com" for i in range(R.OWN_NS_MAX + 5)))

    orig = R.ht_get
    R.ht_get = ht_get
    try:
        notes = []
        own = asyncio.run(R.reverse_ns(None, ["ns1.zdp.com"], notes, own_domain="zdp.com"))
        other = asyncio.run(R.reverse_ns(None, ["ns1.quillondns.com"], notes, own_domain="zdp.com"))
    finally:
        R.ht_get = orig
    assert len(own) > R.OWN_NS_MAX and other == {}


def test_reverse_ns_uses_a_busy_host_under_the_domain_the_seed_delegates_to():
    import asyncio

    from domainfinder.sources import reverse_ns as R

    class Resp:
        ok, status = True, 200

        def __init__(self, text):
            self.text = text

    async def ht_get(http, host, pause=10.0):
        return Resp("\n".join(f"zdpsite{i}.com" for i in range(R.OWN_NS_MAX + 5)))

    orig = R.ht_get
    R.ht_get = ht_get
    try:
        got = asyncio.run(R.reverse_ns(None, ["ns1e.zdphome.com"], [], own_domain="zdpcorp.com",
                                       own_ns_domains={"zdphome.com"}))
    finally:
        R.ht_get = orig
    assert len(got) > R.OWN_NS_MAX


def test_the_seeds_own_listed_parent_is_not_another_company():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import CertInfo
    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Services LLC"], ["zdp"]), 70, 40)
    s.other_companies = {normalize("Zyntara Communications, Inc.")}
    f = fp("zdprewards.com", web=_af1_site("zdprewards.com", "Zyntara Communications, Inc."),
           cert=CertInfo(subject_org="Zyntara Communications, Inc."), **_af1_common())
    assert "other_listed_company" in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}
    s.own_group = ["ZYNTARA COMMUNICATIONS INC"]
    assert "other_listed_company" not in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}


def test_in_house_hosts_come_from_the_zone_side_when_the_registry_lists_only_the_seeds():
    from helpers import fp

    from domainfinder.models import Classification, Result
    from domainfinder.pipeline import own_ns_host_counts
    seed_ns = {"ns.zdphome.com", "ns2.zdphome.com"}
    f = fp("zdpfresh.com", ns=["ns.zdphome.com", "ns2.zdphome.com"])  # the registry's side
    r = Result(domain=f.domain, classification=Classification.OWNED, score=100, evidence=[], sources={}, status="")
    fps = {f.domain: f}
    owned = {"zdpfresh.com", "zdphome.com", "zdpcorp.com"}
    assert not own_ns_host_counts([r], fps, {}, seed_ns, owned, {"zdphome.com"})
    zone = {"zdpfresh.com": {"ns1e.zdphome.com", "ns3e.zdphome.com"}}
    got = own_ns_host_counts([r], fps, zone, seed_ns, owned, {"zdphome.com"})
    assert set(got) == {"ns1e.zdphome.com", "ns3e.zdphome.com"}


def test_a_former_name_on_many_times_more_domains_is_its_customers(monkeypatch):
    import asyncio

    from test_sources import ctx_for

    from domainfinder.sources import crtsh

    def rows(names, org):
        return crtsh.CtRows([{"common_name": n, "name_value": org, "not_after": "2099-01-01T00:00:00"}
                             for n in names], "database", 50_000)

    def run(n_former):
        async def fake(http, params, timeout):
            if params.get("O") == "Zyntara Systems Incorporated":
                return rows([f"customer{i}.com" for i in range(n_former)], "Zyntara Systems Incorporated")
            return rows(["zdpcloud.com", "zdpdocs.com"], "Zyntara Data Processing, Inc.")

        monkeypatch.setattr(crtsh, "crtsh_json", fake)
        ctx = ctx_for()
        ctx.former_names = ["Zyntara Systems Incorporated"]
        src = crtsh.CrtshOrgSource.__new__(crtsh.CrtshOrgSource)
        src.settings = type("S", (), {"crtsh_timeout": 5})()
        return {c.domain for c in asyncio.run(src.candidates(ctx))}, ctx.notes

    got, notes = run(crtsh.FORMER_FLOOD_MIN + 10)
    assert got == {"zdpcloud.com", "zdpdocs.com"} and any("customers'" in n for n in notes)
    got, _ = run(15)  # a renamed company's own older certificates: kept
    assert len(got) == 17


def test_sec_state_suffixes_are_not_part_of_a_former_name():
    from domainfinder.sources.edgar import spelled
    assert spelled("QUILLON HOMES INC/MI/") == "QUILLON HOMES Inc."
    assert spelled("ZYNTARA CORP /DE/") == "ZYNTARA Corporation"
    assert spelled("ZDP ENERGY CORP/FL") == "ZDP ENERGY Corporation"


def test_a_provider_seeds_row_tied_only_by_customer_services_goes_to_review():
    from helpers import fp

    from domainfinder.models import Classification, Evidence, Result, Strength
    from domainfinder.pipeline import HOSTING_MIN, provider_service_only

    def row(domain, cname, evidence):
        f = fp(domain, www_cname=[cname])
        return Result(domain=domain, classification=Classification.OWNED, score=100, evidence=evidence,
                      sources={}, status="", fingerprint=f)

    service = [Evidence("namespace_www", Strength.STRONG, 50, "www CNAME to zdpsites.com"),
               Evidence("spf_seed", Strength.MEDIUM, 35, "SPF includes _spf.zdp.com")]
    others = [row(f"shop{i}.com", "shop.zdpsites.com", []) for i in range(HOSTING_MIN)]
    customer = row("quillonfinance.com", "quillonfinance.zdpsites.com", list(service))
    own = row("zdpanalytics.com", "zdpanalytics.zdpsites.com",
              service + [Evidence("mail_tenant", Strength.STRONG, 50, "same mail tenant")])
    out = provider_service_only([*others, customer, own], "zdp.com", 70, [])
    assert customer.classification is Classification.REVIEW
    assert own.classification is Classification.OWNED


def test_a_listed_company_whose_former_name_is_the_seeds_parent_is_its_group():
    import asyncio

    from domainfinder.sources import edgar

    class R:
        ok, status = True, 200

        def __init__(self, data):
            self.data = data

        def json(self):
            return self.data

    async def get(url, **kw):
        if url == edgar.TICKERS:
            return R({"0": {"cik_str": 77, "ticker": "ZPRK", "title": "Zyntara Parks & Resorts Inc."},
                      "1": {"cik_str": 78, "ticker": "QVAC", "title": "Quillon Vacations Inc."}})
        if "0000000077" in url:
            return R({"formerNames": [{"name": "ZDP ENTERTAINMENT, INC."}]})
        return R({"formerNames": []})

    http = type("H", (), {"get": staticmethod(get)})()
    got = asyncio.run(edgar.renamed_into_group(http, "test agent",
                                               ["Zyntara Parks & Resorts Inc.", "Quillon Vacations Inc."],
                                               ["ZDP ENTERTAINMENT, INC."]))
    assert got == ["Zyntara Parks & Resorts Inc."]


def test_a_web_stand_in_for_a_failed_database_search_is_asked_by_windows(monkeypatch):
    import asyncio

    from test_sources import ctx_for

    from domainfinder.sources import crtsh

    async def fake(http, params, timeout):
        return crtsh.CtRows([{"common_name": "zdpcard.com", "name_value": "Zyntara Data Processing, Inc.",
                              "not_after": "2099-01-01T00:00:00"}], "web", crtsh.WEB_CAP)

    windowed = []

    async def windows(http, params, timeout, lost, skipped):
        windowed.append(params.get("O"))
        return [crtsh.CtRows([{"common_name": "zdpscience.com", "name_value": "Zyntara Data Processing, Inc.",
                               "not_after": "2099-01-01T00:00:00"}], "database", 50_000)], 0

    monkeypatch.setattr(crtsh, "crtsh_json", fake)
    monkeypatch.setattr(crtsh, "windowed_search", windows)
    token = crtsh.SOURCE_PROXY.set("http://127.0.0.1:3128")
    try:
        ctx = ctx_for()
        src = crtsh.CrtshOrgSource.__new__(crtsh.CrtshOrgSource)
        src.settings = type("S", (), {"crtsh_timeout": 5})()
        got = {c.domain for c in asyncio.run(src.candidates(ctx))}
    finally:
        crtsh.SOURCE_PROXY.reset(token)
    assert windowed and "zdpscience.com" in got and any("web API stood in" in n for n in ctx.notes)


def test_a_former_name_another_listed_company_holds_today_is_not_the_group():
    import asyncio

    from domainfinder.sources import edgar

    class R:
        ok, status = True, 200

        def __init__(self, data):
            self.data = data

        def json(self):
            return self.data

    async def get(url, **kw):
        if url == edgar.TICKERS:
            return R({"0": {"cik_str": 90, "ticker": "ZNWS", "title": "ZDP News Corp"},
                      "1": {"cik_str": 91, "ticker": "QFOX", "title": "Quillon Fox Corp"}})
        if "0000000091" in url:  # once called ZDP News Corp; that name now belongs to the seed's own company
            return R({"formerNames": [{"name": "ZDP NEWS CORP"}]})
        return R({"formerNames": []})

    http = type("H", (), {"get": staticmethod(get)})()
    got = asyncio.run(edgar.renamed_into_group(http, "test agent", ["Quillon Fox Corp"], ["ZDP News Corp"]))
    assert got == []


def test_an_owned_row_whose_redirect_ends_at_a_rejected_site_goes_to_review():
    from helpers import fp

    from domainfinder.models import Classification, Evidence, Result, Strength, WebInfo
    from domainfinder.pipeline import redirect_to_rejected

    def row(domain, cls, final="", evidence=()):
        f = fp(domain, web=WebInfo(fetched=True, final_url=final, chain=[f"https://{domain}/", final] if final else []))
        return Result(domain=domain, classification=cls, score=100, evidence=list(evidence), sources={}, status="",
                      fingerprint=f)

    red = Evidence("redirect", Strength.STRONG, 60, "redirects to zdp.com")
    old = Evidence("ct_org_historic", Strength.WEAK, 15, "CT: only expired certificates O=Zyntara")
    buyer = row("quillonparks.com", Classification.REJECTED)
    sold = row("zdplodge.com", Classification.OWNED, "https://lodge.quillonparks.com/", [red, old])
    kept = row("zdpcard.com", Classification.OWNED, "https://card.quillonparks.com/",
               [red, Evidence("rdap_org", Strength.STRONG, 60, "RDAP registrant Zyntara")])
    redirect_to_rejected([buyer, sold, kept], "zdp.com", 70, [])
    assert sold.classification is Classification.REVIEW and kept.classification is Classification.OWNED


def test_own_page_naming_another_listed_company_outweighs_a_shared_registrant():
    from helpers import cand, fp, seed_fp

    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, core_name, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Sports & Entertainment, LLC"], ["zdp"]), 70, 40)
    s.other_companies = {normalize("Quillon Entertainment Co.")}
    s.other_cores = {core_name("Quillon Entertainment Co.")}

    def run(holder):
        f = fp("thequillon.com", web=_af1_site("thequillon.com", holder),
               rdap=_read_rdap(registrant_org="Zyntara Sports & Entertainment, LLC"), **_af1_common())
        return score_all(s, [(f, cand(f.domain))])[0]

    r = run("Quillon Entertainment Group, LLC")
    assert "other_listed_company" in {e.kind for e in r.evidence} and r.classification.value != "owned"
    s.sec_subs = ["Quillon Entertainment Group, LLC"]  # a subsidiary in the Exhibit 21: stays the group's
    assert "other_listed_company" not in {e.kind for e in run("Quillon Entertainment Group, LLC").evidence}


def test_a_redirect_to_another_listed_companys_site_follows_it_when_both_share_the_registrant():
    from helpers import fp

    from domainfinder.models import Classification, Evidence, Result, RdapInfo, Strength, WebInfo
    from domainfinder.pipeline import follow_independent_targets

    def row(domain, cls, final, evidence):
        f = fp(domain, web=WebInfo(fetched=True, final_url=final, chain=[f"https://{domain}/", final]),
               rdap=RdapInfo(available=True, registrant_org="Zyntara Sports & Entertainment, LLC"))
        return Result(domain=domain, classification=cls, score=100, evidence=list(evidence), sources={}, status="",
                      fingerprint=f)

    reg = Evidence("rdap_org", Strength.STRONG, 60, "RDAP registrant Zyntara Sports & Entertainment, LLC")
    target = row("thequillon.com", Classification.REVIEW, "https://thequillon.com/",
                 [reg, Evidence("other_listed_company", Strength.INFO, 0, "it names Quillon Entertainment Group")])
    vegas = row("thequillonvegas.com", Classification.OWNED, "https://thequillon.com/", [reg])
    follow_independent_targets([target, vegas], "zdp.com", 70, [])
    assert vegas.classification is Classification.REVIEW


def test_a_listed_domain_on_the_seeds_own_nameservers_is_a_candidate():
    import asyncio

    from test_sources import ctx_for

    from domainfinder.dns import DnsAnswer
    from domainfinder.sources.reverse_ns import same_ns_set

    class R:
        async def query(self, name, rtype):
            if rtype == "NS":
                return DnsAnswer("ok", ["ns1.zdp.com", "ns2.zdp.com"])
            return DnsAnswer("ok", [])

    ctx = ctx_for(resolver=R())
    ctx.seed.ns = ["a1-27.akam.net", "a16-67.akam.net"]
    got = asyncio.run(same_ns_set(ctx, ["zdpparts.com"]))
    assert "zdpparts.com" in got


def test_a_listed_company_carrying_the_seeds_brand_is_held_back_when_the_seeds_own_is_unknown():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import CertInfo
    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["ZDP Sports & Entertainment, LLC"], ["zdp"]), 70, 40)
    s.other_companies = {normalize("ZDP Knickerbockers Corp.")}
    f = fp("zdpknicks.com", web=_af1_site("zdpknicks.com", "ZDP Knickerbockers Corp."),
           cert=CertInfo(subject_org="ZDP Knickerbockers Corp."), **_af1_common())
    assert "other_listed_company" not in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}
    s.own_group = ["ZDP Holdings Inc."]  # the seed's own listed company is known: the rule applies again
    assert "other_listed_company" in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}


def test_an_empty_nameserver_list_does_not_take_a_place():
    import asyncio

    from domainfinder.sources import reverse_ns as R

    class Resp:
        ok, status = True, 200

        def __init__(self, text):
            self.text = text

    async def ht_get(http, host, pause=10.0):
        return Resp("No DNS server records found" if host == "ns7.quillon.com" else f"{host.split('.')[1]}site.com")

    orig = R.ht_get
    R.ht_get = ht_get
    try:
        got = asyncio.run(R.reverse_ns(None, ["ns7.quillon.com", "ns1.zdpa.com", "ns1.zdpb.com", "ns1.zdpc.com"], [],
                                       max_ok=3))
    finally:
        R.ht_get = orig
    assert set(got) == {"zdpasite.com", "zdpbsite.com", "zdpcsite.com"}


def test_a_large_block_of_the_seeds_own_is_not_reused_for_another_address():
    from domainfinder.collectors import rdap as R
    from domainfinder.models import Netblock

    c = R.RdapClient.__new__(R.RdapClient)
    big = Netblock(name="ZDP-INET-8", org="Zyntara Data Processing, LLC", start="63.144.0.0", end="63.151.255.255",
                   cidr="63.144.0.0/13", rir="ARIN")
    c._nets = [big]
    c.seed_orgs = ["Zyntara Data Processing, LLC"]
    orig = R._hosting_net
    R._hosting_net = lambda n: True  # the seed is a provider: its block counts as hosting
    try:
        assert c._known_net("63.149.153.7") is None  # asked again: a customer's /27 may sit inside
        c.seed_orgs = ["Quillon Ltd"]
        assert c._known_net("63.149.153.7") is big
    finally:
        R._hosting_net = orig


def test_registered_to_the_known_group_outranks_a_client_name_on_the_page():
    from helpers import cand, fp, seed_fp

    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, core_name, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Group Inc."], ["zdp"]), 70, 40)
    s.other_companies = {normalize("Quillon Oncology, Inc.")}
    s.other_cores = {core_name("Quillon Oncology, Inc.")}
    f = fp("quillonfacts.com", web=_af1_site("quillonfacts.com", "Quillon Oncology, Inc."),
           rdap=_read_rdap(registrant_org="Zyntara Group Inc."), **_af1_common())
    # The seed's registered group unknown: a shared registrant proves nothing, the page decides.
    assert "other_listed_company" in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}
    s.own_group = ["Zyntara Group Inc."]  # known, and the registrant is that company: owned
    assert "other_listed_company" not in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}


def test_a_shared_holding_registrant_does_not_release_a_sister_companys_site():
    from helpers import cand, fp, seed_fp

    from domainfinder.orgnames import normalize
    from domainfinder.verify import Scorer, SeedProfile, core_name, score_all
    s = Scorer(SeedProfile.build(seed_fp(), ["ZDP Sports & Entertainment, LLC"], ["zdp"]), 70, 40)
    s.other_companies = {normalize("ZDP Rangers Corp."), normalize("ZDP Knickerbockers Corp.")}
    s.other_cores = {core_name("ZDP Rangers Corp.")}
    s.own_group = ["ZDP Knickerbockers Corp."]  # known through the seed's own page
    f = fp("zdprangers.com", web=_af1_site("zdprangers.com", "ZDP Rangers Corp."),
           rdap=_read_rdap(registrant_org="ZDP Sports & Entertainment, LLC"), **_af1_common())
    assert "other_listed_company" in {e.kind for e in score_all(s, [(f, cand(f.domain))])[0].evidence}


def test_a_row_about_to_follow_a_redirect_gets_its_registrant_read_first():
    import asyncio

    from helpers import cand, fp, seed_fp

    from domainfinder.models import Classification, Evidence, Result, Strength, WebInfo
    from domainfinder.pipeline import registrant_before_moving
    from domainfinder.verify import Scorer, SeedProfile, score_all

    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    common = _af1_common()
    target = Result(domain="quillonclinic.com", classification=Classification.REVIEW, score=69, status="",
                    sources={}, evidence=[Evidence("independent_business", Strength.INFO, 0, "x")])
    f = fp("zdpkidney.com", web=WebInfo(fetched=True, final_url="https://quillonclinic.com/",
                                       chain=["https://zdpkidney.com/", "https://quillonclinic.com/"]), **common)
    row = score_all(s, [(f, cand(f.domain))])[0]
    assert row.classification is Classification.OWNED and not s._registration_consulted(f)

    class Rdap:
        async def fetch_deferred(self, domains):
            f.rdap.available, f.rdap.registrant_org = True, "Zyntara Data Processing, Inc."
            f.rdap.sources = ["rdap.registry.test", "rdap.registrar.test"]
            return len(domains)

        async def whois_topup(self):
            return 0

    collectors = type("C", (), {"rdap": Rdap()})()
    out = asyncio.run(registrant_before_moving(collectors, s, [(f, cand(f.domain))], [target, row], []))
    new = next(r for r in out if r.domain == "zdpkidney.com")
    assert s._registration_consulted(f) and any(e.kind == "rdap_org" and e.points > 0 for e in new.evidence)


def test_a_failed_registry_lookup_gets_one_retry_at_the_end():
    import asyncio

    from domainfinder.collectors import rdap as R
    from domainfinder.models import RdapInfo

    c = R.RdapClient.__new__(R.RdapClient)
    c._deferred = {}
    calls = []

    async def once(d):
        calls.append(d)
        info = RdapInfo()
        if len(calls) == 1:
            info.error = "RDAP unavailable (HTTP 504)"
        else:
            info.available, info.registrant_org = True, "Zyntara Data Processing, Inc."
        return info

    c._domain_once = once
    first = asyncio.run(c.domain("zdpsignin.com"))
    assert first.error and len(c._registry_failed) == 1
    asked, got = asyncio.run(c.retry_registry())
    assert asked == 1 and got == ["zdpsignin.com"] and first.registrant_org == "Zyntara Data Processing, Inc."
