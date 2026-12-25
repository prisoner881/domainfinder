"""1.9.29 candidates: crt.sh expiry windows (W2, in test_source_proxy.py), the copyright holder that fits the
domain better than the names found (N4)."""

from domainfinder.pipeline import label_fit


def test_the_label_without_its_legal_form_is_fitted_too():
    assert label_fit("Zyntara Corporation", "zyntaracorp") == 4  # 'zyntara' + 'corp'
    assert label_fit("Zyntara Business Services Company", "zyntaracorp") == 3
    assert label_fit("Quillon Widgets", "zyntaracorp") == 0
    assert label_fit("Zyntara Data", "zyntaradata") == 4


async def test_a_secondary_publishing_only_itself_does_not_shrink_the_set():
    from helpers import fp

    from domainfinder.dns import DnsAnswer
    from domainfinder.pipeline import refresh_ns

    class R:
        def __init__(self, records):
            self.records = records

        async def authoritative_ns(self, domain, ns):
            return DnsAnswer("ok", records=self.records)

    six = ["a.ns.example", "b.ns.example", "c.ns.example", "d.ns.example", "s1.dns.example", "s2.dns.example"]
    f = fp("zdp.com", ns=list(six))
    await refresh_ns(f, R(["s1.dns.example", "s2.dns.example"]))
    assert f.ns == six  # a subset: the fuller set stays
    g = fp("zdp.com", ns=["p1.registry.example", "p2.registry.example"])
    await refresh_ns(g, R(["e1.ns.example", "e2.ns.example"]))
    assert g.ns == ["e1.ns.example", "e2.ns.example"]  # a different set: the zone's own wins, as before


def test_a_zone_whose_primary_is_a_seed_nameserver_is_read_again():
    from helpers import fp

    from domainfinder.pipeline import soa_on_seed_ns

    seed = fp("zdp.com", ns=["e1.ns.example", "e2.ns.example"])
    assert soa_on_seed_ns(fp("zdp.ro", ns=["p1.registry.example"], soa_mname="e1.ns.example."), seed)
    assert not soa_on_seed_ns(fp("zdp.ro", ns=["p1.registry.example"], soa_mname="p1.registry.example"), seed)
    assert not soa_on_seed_ns(fp("zdp.ro", ns=["e1.ns.example"], soa_mname="e1.ns.example"), seed)


def test_the_brand_on_the_seeds_own_nameservers_is_owned():
    from helpers import cand, fp, seed_fp

    from domainfinder.models import Classification
    from domainfinder.verify import Scorer, SeedProfile, score_all

    def run(f):
        s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
        return score_all(s, [(f, cand(f.domain))])[0]

    r = run(fp("zdp.co.kr", ns=["ns9.zdp.com", "ns8.zdp.com"]))
    assert r.classification is Classification.OWNED and any(e.kind == "own_dns_brand" for e in r.evidence)
    # another organization's name on the seed's nameservers: not by this rule
    r = run(fp("quillon.co.kr", ns=["ns9.zdp.com", "ns8.zdp.com"]))
    assert not any(e.kind == "own_dns_brand" for e in r.evidence)


def test_a_year_after_the_copyright_holder_is_not_part_of_its_name():
    from domainfinder.collectors.web import extract_copyright

    assert extract_copyright("<footer>Copyright © Zyntara Corporation, 2026</footer>") == ["Zyntara Corporation"]
    assert extract_copyright("<footer>© Zyntara Data Inc. 2019-2026. All rights reserved.</footer>") == ["Zyntara Data Inc"]


def test_runs_sharing_the_addresses_share_the_registrars_pace(monkeypatch):
    from domainfinder.http import RDAP_LIMIT, Http

    monkeypatch.setenv("DOMAINFINDER_RATE_SHARE", "2")
    gate = Http()._gate("rdap.registrar.example")
    assert (gate.sem._value, gate.interval) == (max(1, RDAP_LIMIT[0] // 2), RDAP_LIMIT[1] * 2)


def test_past_the_cap_certificate_only_candidates_go_last_newest_first():
    from domainfinder.models import Candidate
    from domainfinder.pipeline import _cap_order

    def c(d, **src):
        x = Candidate(domain=d)
        for k, v in src.items():
            x.add_source(k.replace("_", "-"), v)
        return x

    old = c("old.example", crtsh_org="3 cert(s) O=Zyntara, latest expiry 2016-01-01")
    new = c("new.example", crtsh_org="1 cert(s) O=Zyntara, latest expiry 2027-03-01")
    cc = c("zdp.mx", cctld="brand sweep")
    order = sorted([old, cc, new], key=_cap_order)
    assert [x.domain for x in order] == ["zdp.mx", "new.example", "old.example"]



def test_rdap_html_404_is_a_failed_lookup_not_not_found():
    import asyncio
    from domainfinder.collectors import rdap as R
    from domainfinder.http import Response

    class H:
        async def get_follow(self, url, **kw):
            return Response(status=404, url=url, text="<!DOCTYPE html><html><body>404 Not Found</body></html>",
                            headers={"content-type": "text/html"})

    class B:
        async def domain_base(self, d):
            return "https://rdap.example.ng/"

    c = R.RdapClient.__new__(R.RdapClient)
    c.http, c.bootstrap = H(), B()
    info = asyncio.run(c.domain("zyntara.ng"))
    assert info.error.startswith("RDAP unavailable")
    assert R.not_rdap_page(Response(status=404, url="u", text='{"errorCode":404}', headers={"content-type": "application/rdap+json"})) is False


def test_school_district_sharing_a_place_name_is_a_separate_body():
    from domainfinder.orgnames import same_org
    assert not same_org("QUILLONVALE SCHOOL DISTRICT", "Quillonvale Corporation")
    assert not same_org("Zyntaraville Public Schools", "Zyntaraville Inc.")
    assert not same_org("Zyntaraville County", "Zyntaraville Inc.")
    assert same_org("Zyntaraville Holdings Inc.", "Zyntaraville Inc.")


def test_public_body_zone():
    from domainfinder.verify import public_body_zone
    assert public_body_zone("zyntara.hants.sch.uk") == "hants.sch.uk"
    assert public_body_zone("zisd.k12.ak.us") == "k12.ak.us"
    assert public_body_zone("zyntara.lib.tx.us") == "lib.tx.us"
    assert public_body_zone("zyntara.com") == "" and public_body_zone("zyntaraacademy.edu") == ""
