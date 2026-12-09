"""1.9.21: fixes from the NAICS expansion (on 1.9.20).

* R12: an NXDOMAIN for a name its registry delegates is checked over DoH.
* S1: exactly the brand, in a zone the organization administers, is owned.
* G1: a government-only name linked by certificates alone is not for review.
"""

import asyncio

from helpers import cand, fp, rdap, seed_fp

from domainfinder.dns import DnsAnswer, Resolver
from domainfinder.fingerprint import Collectors, fingerprint
from domainfinder.models import Classification
from domainfinder.sources.base import CtOrgHit
from domainfinder.verify import Scorer, SeedProfile, score_all

ORG = "Zyntara Data Processing, Inc."


def run(f, **kw):
    s = Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]), 70, 40, **kw)
    return score_all(s, [(f, cand(f.domain))])[0]


def test_brand_in_a_zone_the_organization_administers():
    assert run(fp("zdp.app", soa_rname="hostmaster.zdp.com")).classification is Classification.OWNED
    # Someone else's administrator, or only part of the name: unchanged.
    assert run(fp("zdp.app", soa_rname="hostmaster.example.net")).classification is Classification.REJECTED
    assert run(fp("zdp-deals.app", soa_rname="hostmaster.zdp.com")).classification is Classification.REJECTED


def test_brand_zone_yields_to_another_registrant():
    r = run(fp("zdp.app", soa_rname="hostmaster.zdp.com", rdap=rdap(org="Quillon Widgets GmbH")))
    assert r.classification is not Classification.OWNED


def test_brand_reporting_to_the_organizations_dmarc_account():
    own, shared = "fw0jgd6z@ag.dmarcian.com", "rua@dmarcian.com"
    for d, addr, want in (("zdp.app", own, Classification.OWNED), ("zdp-deals.app", own, Classification.REJECTED),
                          ("zdp.app", shared, Classification.REJECTED)):
        seed = seed_fp()
        seed.dmarc_addresses = [addr]
        f = fp(d, dmarc_addresses=[addr])
        s = Scorer(SeedProfile.build(seed, [ORG], ["zdp"]), 70, 40)
        r = score_all(s, [(f, cand(d))])[0]
        assert r.classification is want, (d, addr, r.evidence)


def test_government_name_with_only_a_contractors_certificate():
    for d, want in (("fraudline.gov", Classification.REJECTED), ("depot.mil", Classification.REJECTED),
                    ("fraudline.org", Classification.REVIEW)):
        ct = {d: CtOrgHit(org=ORG, count=1, latest_not_after="2099-01-01", current=True)}
        assert run(fp(d), ct_org_domains=ct).classification is want, d


class _Lying(Resolver):
    """The system resolver denies the name; its registry delegates it."""

    def __init__(self, delegated):
        self.delegated = delegated
        super().__init__(http=None, mode="system")

    async def _system(self, name, rtype):
        return DnsAnswer("nxdomain")

    async def _doh(self, name, rtype):
        return DnsAnswer("ok", ["ns1.zdp.com"]) if rtype == "NS" else DnsAnswer("nodata")

    async def delegation_ns(self, domain, parent, max_servers=3):
        return DnsAnswer("ok", ["ns1.zdp.com"]) if self.delegated else DnsAnswer("error")


def test_wrong_nxdomain_is_checked_with_the_registry():
    for delegated in (True, False):
        c = Collectors(http=None, resolver=_Lying(delegated), rdap=None)
        f = asyncio.run(fingerprint("zdp.co.ma", c, web=False, rdap=False))
        assert f.registered is delegated
        assert f.ns == (["ns1.zdp.com"] if delegated else [])


def test_a_long_reverse_ip_list_counts_on_the_organizations_own_network():
    from helpers import AKAMAI, CORENET

    from domainfinder.http import Response
    from domainfinder.models import Netblock
    from domainfinder.sources.reverse_ns import SHARED_IP_COUNT, organization_addresses, reverse_ip

    other = Netblock(handle="X", name="QUILLON", start="203.0.113.0", end="203.0.113.255", cidr="203.0.113.0/24",
                     org="Quillon Widgets GmbH", rir="ripe")
    f = fp("zdp-promo.com", a=["198.18.5.5", "203.0.113.7", "23.1.1.1"], netblocks=[CORENET, other, AKAMAI])
    own = organization_addresses(f, [ORG])
    assert own == {"198.18.5.5"}  # not another company's network, not a CDN's

    class Http:
        async def get(self, url, params=None, **kw):
            n = params["q"].rsplit(".", 1)[-1]
            return Response(status=200, url=url, text="\n".join(f"site{i}-{n}.com" for i in range(SHARED_IP_COUNT)))

    notes = []
    out = asyncio.run(reverse_ip(Http(), ["198.18.5.5", "203.0.113.7"], notes, own=own))
    assert len(out) == SHARED_IP_COUNT and set(out.values()) == {"198.18.5.5"}


def test_site_on_www_while_the_bare_domain_answers_with_an_error():
    from types import SimpleNamespace as NS

    from domainfinder.collectors.web import collect_web

    class Http:
        def __init__(self, www):
            self.www = www

        async def fetch_page(self, url, seen=None):
            if "//www." in url:
                return [NS(url=url)], NS(status=self.www, text='<a href="https://zdp-brand.com/">x</a>', headers={}, error="")
            return [NS(url=url)], NS(status=404, text="", headers={}, error="")

    w = asyncio.run(collect_web("zdp.com", Http(200)))
    assert w.status == 200 and "zdp-brand.com" in w.linked_domains
    assert asyncio.run(collect_web("zdp.com", Http(404))).final_url == "http://zdp.com/"


def test_the_seeds_cloudflare_pair_is_account_evidence():
    pair = ["kip.ns.cloudflare.com", "selah.ns.cloudflare.com"]
    s = seed_fp()
    s.ns = list(pair)
    old = CtOrgHit(org=ORG, count=1, latest_not_after="2021-01-01", current=False)

    def cls(ns, ct):
        sc = Scorer(SeedProfile.build(s, [ORG], ["zdp"]), 70, 40, ct_org_domains={"quillonnuts.com": old} if ct else {})
        f = fp("quillonnuts.com", ns=ns, rdap=rdap())  # at the seed's registrar
        f2 = f if ct else fp("quillonnuts.com", ns=ns)
        return score_all(sc, [(f2, cand("quillonnuts.com"))])[0].classification

    assert cls(pair, ct=True) is Classification.OWNED  # the pair + an old certificate in the organization's name
    assert cls(pair, ct=False) is Classification.REJECTED  # the pair alone: other accounts can have it
    assert cls(["kip.ns.cloudflare.com", "uma.ns.cloudflare.com"], ct=True) is Classification.REVIEW


def test_the_pair_does_not_outweigh_another_registrant():
    """A client whose site the organization runs in its own Cloudflare
    account: one real infrastructure match plus the pair is not two."""
    pair = ["kip.ns.cloudflare.com", "selah.ns.cloudflare.com"]
    s = seed_fp()
    s.ns = list(pair)
    f = fp("quillon.edu", ns=pair, verification_tokens=list(s.verification_tokens),
           rdap=rdap(org="Quillon University", registrar="Educause", iana="1"))
    r = score_all(Scorer(SeedProfile.build(s, [ORG], ["zdp"]), 70, 40), [(f, cand(f.domain))])[0]
    assert r.classification is Classification.REVIEW


def _exhibit(rows):
    return "<table>" + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>"


def test_exhibit21_names_without_numbers_descriptions_and_notes():
    from domainfinder.sources.edgar import guesses, subsidiary_names
    doc = _exhibit([["1.", "Northwind Energy, Inc., a Delaware corporation"],
                    ["2.", "Contoso Power LLC (South Carolina)"],
                    ["3.", "Fabrikam Holdings, Inc. (a)(b)"],
                    ["4.", "Tailspin (Barbados) Limited 2,3"]])
    names = subsidiary_names(doc)
    assert names == ["Northwind Energy, Inc.", "Contoso Power LLC", "Fabrikam Holdings, Inc.",
                     "Tailspin (Barbados) Limited"]
    assert guesses(names[0]) == ["northwindenergy.com"]


def test_exhibit21_numbered_list_without_a_table():
    from domainfinder.sources.edgar import subsidiary_names
    doc = ("<p>As of October 31</p><p>1. Northwind Corp., a Delaware corporation.</p>"
           "<p>2. Contoso, L.P., an Oklahoma limited partnership</p><p>Delaware</p>")
    assert subsidiary_names(doc) == ["Northwind Corp.", "Contoso, L.P."]


def test_exhibit21_brackets_inside_a_name_stay():
    from domainfinder.sources.edgar import subsidiary_names
    assert subsidiary_names(_exhibit([["Simple Trust (Illinois)", "Illinois"]])) == ["Simple Trust (Illinois)"]


def test_the_organizations_full_name_as_a_domain():
    from domainfinder.sources.cctld import name_guesses
    assert name_guesses([ORG], "zdp.com") == ["zyntaradataprocessing.com", "zyntara-data-processing.com"]
    assert name_guesses(["Quill & Widget Co."], "x.com") == [
        "quillandwidget.com", "quill-and-widget.com", "quillwidget.com", "quill-widget.com"]
    assert name_guesses(["Zyntara Inc."], "zdp.com") == []


def test_valid_logged_certificate_at_the_seeds_brand_registrar():
    import datetime
    old = (datetime.date.today() - datetime.timedelta(days=60)).isoformat()
    for until, info, want in (("2099-01-01", rdap(region="", country=""), Classification.OWNED),
                              (old, rdap(region="", country=""), Classification.REVIEW),
                              ("2099-01-01", rdap(registrar="NameCheap, Inc.", iana="1068", region="", country=""),
                               Classification.REVIEW)):
        ct = {"quillsnacks.com": CtOrgHit(org=ORG, count=1, latest_not_after=until, current=True)}
        r = run(fp("quillsnacks.com", rdap=info), ct_org_domains=ct)
        assert r.classification is want, (until, r.evidence)


def test_valid_logged_certificate_on_a_filed_subsidiarys_name():
    import datetime
    old = (datetime.date.today() - datetime.timedelta(days=60)).isoformat()
    retail = rdap(registrar="NameCheap, Inc.", iana="1068", region="", country="")
    for until, subs, want in (("2099-01-01", {"quillsnacks.com": "Quill Snacks Limited"}, Classification.OWNED),
                              (old, {"quillsnacks.com": "Quill Snacks Limited"}, Classification.REVIEW),
                              ("2099-01-01", {}, Classification.REVIEW)):
        ct = {"quillsnacks.com": CtOrgHit(org=ORG, count=1, latest_not_after=until, current=True)}
        r = run(fp("quillsnacks.com", rdap=retail), ct_org_domains=ct, subsidiary_names=subs)
        assert r.classification is want, (until, subs, r.evidence)


def test_brandshelter_is_key_systems_corporate_dns():
    from domainfinder.data import load
    data = load()
    ns = ["ns1.brandshelter.com", "ns2.brandshelter.de", "ns3.brandshelter.info", "ns4.brandshelter.net",
          "ns5.brandshelter.us"]
    assert data.holding_registrar([], ns) == "key"
    assert data.is_held([], [], [], ns) and not data.is_held(["192.0.2.1"], [], [], ns)
    key = dict(registrar="Key-Systems GmbH", iana="269", region="", country="")
    ct = {"quillsnacks.com": CtOrgHit(org=ORG, count=1, latest_not_after="2022-08-17", current=False)}
    for names, want in ((ns, True), (["ns1.rrpproxy.net", "ns2.rrpproxy.net"], False)):
        c = fp("quillsnacks.com", rdap=rdap(**key), ns=names, mx=["mx.other.example"])
        seed = fp("zdp.com", rdap=rdap(**key))
        s = Scorer(SeedProfile.build(seed, [ORG], ["zdp"]), 70, 40, ct_org_domains=ct)
        r = score_all(s, [(c, cand(c.domain))])[0]
        assert any(e.kind == "registrar_dns" for e in r.evidence) is want, r.evidence


def test_past_certificate_at_the_seeds_brand_registrar_needs_review():
    corp, retail = rdap(region="", country=""), rdap(registrar="NameCheap, Inc.", iana="1068", region="", country="")
    for info, acquired, want in ((corp, "", Classification.REVIEW), (retail, "", Classification.REJECTED),
                                 (corp, "other.example", Classification.REJECTED)):
        ct = {"quillsnacks.com": CtOrgHit(org=ORG, count=1, latest_not_after="2022-08-17", current=False,
                                          acquired=acquired)}
        r = run(fp("quillsnacks.com", rdap=info), ct_org_domains=ct)
        assert r.classification is want, (acquired, r.evidence)


def test_the_seeds_nameserver_set_at_its_brand_registrar():
    ns = [f"a{i}-{i + 60}.akam.net" for i in range(1, 7)]
    corp, retail = rdap(region="", country=""), rdap(registrar="NameCheap, Inc.", iana="1068", region="", country="")
    old = {"quillsnacks.com": CtOrgHit(org="Former Parent Corp.", count=1, latest_not_after="2020-08-12", current=False,
                                       acquired="zdp.example")}
    for info, ct, want in ((corp, {}, Classification.OWNED), (retail, {}, Classification.REVIEW),
                           (corp, old, Classification.REVIEW)):
        seed = seed_fp()
        seed.ns = list(ns)
        s = Scorer(SeedProfile.build(seed, [ORG], ["zdp"]), 70, 40, ct_org_domains=ct)
        r = score_all(s, [(fp("quillsnacks.com", rdap=info, ns=list(ns)), cand("quillsnacks.com"))])[0]
        assert r.classification is want, (info.registrar, r.evidence)


def test_the_organizations_own_nameservers_at_its_brand_registrar():
    corp, retail = rdap(region="", country=""), rdap(registrar="NameCheap, Inc.", iana="1068", region="", country="")
    for info, hosting, want in ((corp, set(), Classification.OWNED), (retail, set(), Classification.REVIEW),
                                (corp, {"zdp.com"}, Classification.REVIEW)):
        s = Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]), 70, 40)
        s.hosting_ns = hosting
        c = fp("quillsnacks.com", rdap=info, ns=["ns1.zdp.com", "ns3.zdp.com"])
        r = score_all(s, [(c, cand(c.domain))])[0]
        assert r.classification is want, (info.registrar, hosting, r.evidence)


def test_a_namesake_with_the_name_in_registration_and_footer_needs_review():
    for registrar, want in ((dict(registrar="Local Registrar sp. z o.o.", iana="", region="", country="PL"),
                             Classification.REVIEW), ({}, Classification.OWNED)):
        c = fp("zdp.pl", rdap=rdap(org="Zyntara Data Processing Club s.c.", **registrar))
        c.web.fetched, c.web.final_url, c.web.chain = True, "http://zdp.pl/", ["http://zdp.pl/"]
        c.web.status, c.web.copyright_orgs = 200, ["Zyntara Data Processing s.c."]
        r = run(c)
        assert r.classification is want, r.evidence


def test_the_organizations_own_certificate_is_not_a_shared_one():
    from domainfinder import pipeline
    from domainfinder.models import CertInfo, Evidence, Result, Strength
    sans = ["quillcity.com", *(f"quillfilm{i}.com" for i in range(6))]
    f = fp("quillcity.com", cert=CertInfo(fetched=True, sans=sans, has_scts=True, subject_org=ORG))
    ours = [Evidence("cert_org", Strength.STRONG, 50, "")]
    for cls, ev, org_certs, want in ((Classification.OWNED, ours, True, 6), (Classification.OWNED, [], True, 0),
                                     (Classification.REVIEW, ours, True, 0), (Classification.OWNED, ours, False, 0)):
        r = Result(f.domain, 90, cls, "", ev, {}, f)
        assert len(pipeline.hop_candidates([r], set(), "zdp.com", org_certs=org_certs)) == want


async def test_older_database_answer_beats_a_truncated_web_answer(tmp_path, monkeypatch):
    import json
    import types

    from domainfinder.cache import Cache
    from domainfinder.http import Http
    from domainfinder.sources import crtsh, crtsh_db

    async def no_database(params, timeout):
        return None

    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    db = types.SimpleNamespace(disabled_reason="", limit=50000, search=no_database)
    params = {"O": ORG}
    token = crtsh_db.CURRENT.set(db)
    monkeypatch.setattr(http.cache, "get", lambda *a, **k: None)  # past its lifetime
    http.cache.set("CTDB 50000 " + json.dumps(params, sort_keys=True), [{"id": 1}, {"id": 2}])
    try:
        for n, want in ((crtsh.WEB_CAP, ("database", crtsh.WEB_CAP + 1)), (5, ("web", 5))):
            async def web(*a, n=n):
                return [{"id": i} for i in range(2, n + 2)]
            monkeypatch.setattr(crtsh, "_crtsh_web", web)
            rows = await crtsh.crtsh_json(http, params, 5)
            assert (rows.backend, len(rows)) == want
    finally:
        crtsh_db.CURRENT.reset(token)
        await http.aclose()


def test_privacy_services_are_not_another_registrant():
    from domainfinder.data import load
    data = load()
    for name in ("Privacy Hero Inc.", "Private by Design, LLC", "NameBrightPrivacy.com", "Shield Whois"):
        assert data.is_privacy_proxy(name), name
    assert not data.is_privacy_proxy("Quillon Widgets GmbH")


async def test_a_recent_page_stands_in_for_a_refused_connection(tmp_path):
    import sqlite3
    import time

    import httpx
    import respx

    from domainfinder.cache import CACHE_FILE, Cache
    from domainfinder.http import Http

    p, url = tmp_path / CACHE_FILE, "http://zdp.example/"
    with respx.mock:
        http = Http(cache=Cache(p, 3600))
        respx.get(url).respond(301, headers={"location": "https://zdp.com/"})
        respx.get("https://zdp.com/").respond(200, text="ZDP")
        await http.fetch_page(url)
        respx.get(url).mock(side_effect=httpx.ConnectError("reset"))
        for days, want in ((3, 301), (9, 0)):
            db = sqlite3.connect(p)
            db.execute("UPDATE kv SET t = ?", (time.time() - days * 86400,))
            db.commit()
            db.close()
            hops, _ = await http.fetch_page(url)
            assert hops[0].status == want, days
        assert http.stale_hosts == {"web pages": 1}
        await http.aclose()


# --- R16: a site that runs out of time keeps the redirect it did answer ---


def _slow_target_http(tmp_path, answers):
    """Http whose hosts answer from `answers`; any other URL never answers."""
    from domainfinder.cache import Cache
    from domainfinder.http import Http, Response

    http = Http(Cache(tmp_path / "c.sqlite", 3600))

    async def request(url, **kw):
        if url in answers:
            status, loc = answers[url]
            return Response(status=status, url=url, text="<title>x</title>", headers={"location": loc} if loc else {})
        await asyncio.sleep(60)

    http._request = request
    return http


def test_redirect_survives_a_target_that_never_answers(tmp_path):
    from domainfinder.collectors.web import chain_domains, collect_web

    async def go():
        http = _slow_target_http(tmp_path, {"http://zyntara.es/": (301, "https://www.zyntara.com/")})
        try:
            return await collect_web("zyntara.es", http, budget=0.2)
        finally:
            await http.aclose()

    info = asyncio.run(go())
    assert info.fetched and info.final_url == "https://www.zyntara.com/"
    assert chain_domains(info) == ["zyntara.es", "zyntara.com"]


def test_no_answer_in_time_uses_a_recent_page_or_nothing(tmp_path):
    from domainfinder.collectors.web import collect_web

    async def go():
        http = _slow_target_http(tmp_path, {})
        try:
            nothing = await collect_web("zyntara.es", http, budget=0.2)
            http.cache.set("PAGE http://zyntara.es/", {
                "hops": [{"url": "http://zyntara.es/", "status": 301, "location": "https://zyntara.com/"},
                         {"url": "https://zyntara.com/", "status": 200, "location": ""}],
                "resp": {"status": 200, "url": "https://zyntara.com/", "text": "", "headers": {}}})
            http.cache.get = lambda *a, **k: None  # past its lifetime
            return nothing, await collect_web("zyntara.es", http, budget=0.2)
        finally:
            await http.aclose()

    nothing, recent = asyncio.run(go())
    assert not nothing.fetched and "within" in nothing.error
    assert recent.fetched and recent.final_url == "https://zyntara.com/"


def test_own_error_page_kept_when_www_runs_out_of_time(tmp_path):
    from domainfinder.collectors.web import collect_web

    async def go():
        http = _slow_target_http(tmp_path, {"http://zyntara.es/": (404, "")})
        try:
            return await collect_web("zyntara.es", http, budget=0.2)
        finally:
            await http.aclose()

    info = asyncio.run(go())
    assert info.fetched and info.status == 404
