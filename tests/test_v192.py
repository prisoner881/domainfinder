"""1.9.2: a domain parked on the holding infrastructure of the seed's own
brand-protection registrar, without the brand in its name and without a
matching region, gets the credit the same registrar's live DNS gets. 1.8.3
recognized CSC's holding page, which moved such domains from "in use on the
registrar's DNS" (+25) to "held" with no credit at all."""

from helpers import cand, fp, rdap, seed_fp

from domainfinder.models import Classification as C
from domainfinder.sources.base import CtOrgHit
from domainfinder.verify import Scorer, SeedProfile

CSC_NS = ["dns1.cscdns.net", "dns2.cscdns.net"]
CSC_HOLDING = ["165.160.13.20", "165.160.15.20"]


def csc_scorer(ct=None):
    s = seed_fp()
    s.rdap = rdap(registrar="CSC Corporate Domains, Inc.", region="OK", country="US", iana="299")
    return Scorer(SeedProfile.build(s, ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40, ct or {})


def kinds(r):
    return {e.kind for e in r.evidence}


def test_unbranded_domain_held_at_the_seeds_registrar_gets_registrar_credit():
    d = fp("l48tools.net", ns=CSC_NS, a=CSC_HOLDING, mx=["custmx.cscdns.net"],
           rdap=rdap(registrar="CSC Corporate Domains, Inc.", region="", country="", iana="299"))
    r = csc_scorer().score(d, cand("l48tools.net"), set())
    assert "registrar_dns" in kinds(r)
    assert r.classification is not C.OWNED  # registration alone stays below owned


def test_with_a_current_certificate_in_the_seeds_name_it_is_owned_again():
    ct = {"l48tools.net": CtOrgHit(org="Zyntara Data Processing, Inc.", current=True)}
    d = fp("l48tools.net", ns=CSC_NS, a=CSC_HOLDING, mx=["custmx.cscdns.net"],
           rdap=rdap(registrar="CSC Corporate Domains, Inc.", region="", country="", iana="299"))
    r = csc_scorer(ct).score(d, cand("l48tools.net", "crtsh-org"), set())
    assert {"registrar_dns", "ct_org_current"} <= kinds(r)
    assert r.classification is C.OWNED


def test_held_at_another_registrar_gets_nothing():
    d = fp("l48tools.net", ns=CSC_NS, a=CSC_HOLDING,
           rdap=rdap(registrar="Example Registrar, LLC", region="", country="", iana="9999"))
    assert "registrar_dns" not in kinds(csc_scorer().score(d, cand("l48tools.net"), set()))
