"""1.9.6: small infrastructure-list fixes from the research-based audit.

* India's registry-run bank.in / fin.in zones are public suffixes: a bank's
  domain there is <bank>.bank.in, not the zone itself.
* DNS Made Easy's network (Tiggee LLC) is shared hosting: a redirect service
  address there says nothing about who owns the domain.
* Imperva's own domains (on every customer's account certificate) are never
  candidates.
"""

from domainfinder.data import load as load_data
from domainfinder.domains import registrable
from domainfinder.sources.base import make_candidates


def test_bank_in_is_a_suffix():
    assert registrable("www.zyntara.bank.in") == "zyntara.bank.in"
    assert registrable("portal.zyntara.fin.in") == "zyntara.fin.in"
    assert registrable("zyntara.co.in") == "zyntara.co.in"


def test_dns_made_easy_network_is_shared_hosting():
    assert load_data().is_shared_hosting_org("Tiggee LLC")


def test_vercara_and_neustar_are_shared_hosting():
    d = load_data()
    assert d.is_shared_hosting_org("Vercara, LLC") and d.is_shared_hosting_org("NeuStar Security Services")


def test_parking_text_on_the_organizations_own_infrastructure_is_ignored():
    from helpers import CORENET, cand, fp, rdap, seed_fp, web

    from domainfinder.models import CertInfo
    from domainfinder.models import Classification as C
    from domainfinder.verify import Scorer, SeedProfile

    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    page = web("https://zdpmuseum.org/", parking_marker="is available for purchase")
    d = fp("zdpmuseum.org", ns=["ns1.zdp.com", "ns2.zdp.com"], a=["198.18.7.7"], netblocks=[CORENET],
           cert=CertInfo(fetched=True, subject_org="Zyntara Data Processing, Inc."), rdap=rdap(), web=page)
    r = s.score(d, cand("zdpmuseum.org"), set())
    assert "parked" not in {e.kind for e in r.evidence}
    assert r.classification is C.OWNED
    # With nothing else, the same text still marks a page parked.
    lone = fp("zdp-sale.com", web=web("https://zdp-sale.com/", parking_marker="is available for purchase"))
    assert "parked" in {e.kind for e in s.score(lone, cand("zdp-sale.com"), set()).evidence}


def test_imperva_is_never_a_candidate():
    assert [c.domain for c in make_candidates(["imperva.com", "incapsula.com", "zdp.ca"], "x", "zdp.com")] == \
        ["zdp.ca"]
