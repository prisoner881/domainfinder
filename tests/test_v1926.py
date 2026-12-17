"""1.9.26 candidates: credit unions and staff bodies named after a company are not the company."""

from domainfinder.orgnames import same_org


def test_a_credit_union_named_after_the_company_is_not_the_company():
    assert not same_org("Zyntara Airlines", "Zyntara Airlines Federal Credit Union")
    assert not same_org("Zyntara Airlines, Inc.", "Zyntara Airlines FCU")
    assert not same_org("Zyntara Data", "Zyntara Data Employees Association")
    assert not same_org("Zyntara University", "Zyntara University Alumni Association")
    # the company's own longer names still match
    assert same_org("Zyntara Data", "Zyntara Data Processing Limited")
    assert same_org("Zyntara Motor", "Zyntara Motor Credit Corporation")


def test_the_sec_name_with_its_legal_form_is_the_label():
    from domainfinder.sources.edgar import registrant_for_domain

    tickers = {"0": {"cik_str": 1, "ticker": "ZYN", "title": "ZYNTARA CORP"},
               "1": {"cik_str": 2, "ticker": "QDP", "title": "QUILLON DATA PROCESSING INC"}}
    assert registrant_for_domain(tickers, "zyntaracorp.com") == "ZYNTARA CORP"
    assert registrant_for_domain(tickers, "zyntara.com") == "ZYNTARA CORP"
    assert registrant_for_domain(tickers, "quillondataprocessing.com") == "QUILLON DATA PROCESSING INC"


def test_the_brand_on_the_organizations_own_network():
    from helpers import AKAMAI, CORENET, cand, fp, seed_fp

    from domainfinder.models import Classification
    from domainfinder.verify import Scorer, SeedProfile, score_all

    def run(f):
        s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
        return score_all(s, [(f, cand(f.domain))])[0]

    r = run(fp("zdp.ch", a=["198.18.7.7"], netblocks=[CORENET]))
    assert r.classification is Classification.OWNED, r.evidence
    assert any(e.kind == "brand_network" for e in r.evidence)
    # a short brand inside a longer name, or a shared network: not by this rule
    assert not any(e.kind == "brand_network" for e in run(fp("zdpx.ch", a=["198.18.7.7"], netblocks=[CORENET])).evidence)
    assert run(fp("zdp.ch", a=["23.1.1.1"], netblocks=[AKAMAI])).classification is not Classification.OWNED



def test_a_brazilian_protection_service_is_not_a_registrant():
    from domainfinder.data import load

    assert load().is_proxy_registrant("Domain Under Protection Serviços de Internet Ltda.")
