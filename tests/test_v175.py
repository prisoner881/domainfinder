"""1.7.5: a registrant whose leading words spell the brand in another order is
the seed's own (regional) entity, not another organization; a privacy service
named only in WHOIS's "Registrant Name" is recognized as a proxy."""

from helpers import cand, fp, rdap, seed_fp, web

from domainfinder.collectors.whois import parse_icann_whois
from domainfinder.data import load as load_data
from domainfinder.models import RdapInfo
from domainfinder.verify import Scorer, SeedProfile


def monte_scorer():
    seed = seed_fp()
    return Scorer(SeedProfile.build(seed, ["Monte Fresh Produce N.A., Inc."], ["freshmonte"]), 70, 40)


def kinds(r):
    return {e.kind for e in r.evidence}


def test_reordered_leading_words_carry_the_brand():
    s = monte_scorer()
    assert s._brand_org("Monte Fresh Produce (HK) Ltd")
    assert s._brand_org("Monte Fresh Produce HK Ltd")
    assert s._brand_org("Fresh Monte Produce Ltd")             # in order, as before


def test_reordering_needs_every_leading_word_exactly_once():
    s = monte_scorer()
    assert not s._brand_org("Produce Monte Fresh Ltd")         # 'produce' is in the way
    assert not s._brand_org("Monte Freshness Ltd")             # part of a word
    assert not s._brand_org("Monte Produce Fresh Ltd")         # a word between them
    z = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    assert not z._brand_org("Groupe ZDP")                      # still another organization


def test_a_regional_sibling_registrant_is_not_a_conflict():
    d = fp("freshmonte.com.tw", rdap=rdap(registrar="Network Solutions, LLC", region="", country="HK",
                                          org="Monte Fresh Produce (HK) Ltd", iana="2"),
           web=web("http://freshmonte.com.tw/", "https://www.zdp.com/"))
    r = monte_scorer().score(d, cand("freshmonte.com.tw"), set())
    assert "brand_org" in kinds(r) and "different_org_rdap" not in kinds(r)


NETSOL_WHOIS = """\
Domain Name: ZDP-EXAMPLE.COM
Registrar: Network Solutions, LLC
Registrant Name: PERFECT PRIVACY, LLC
Registrant Organization:
Registrant Street: 5335 Gate Parkway care of Network Solutions PO Box 459
Registrant City: Jacksonville
Registrant State/Province: FL
Registrant Country: US
Registrant Email: abc123@networksolutionsprivateregistration.com
"""


def test_whois_proxy_in_the_name_field_is_recognized():
    info = RdapInfo()
    assert parse_icann_whois(NETSOL_WHOIS, info, "whois.networksolutions.com")
    assert info.registrant_org == "PERFECT PRIVACY, LLC"
    assert load_data().is_proxy_registrant(info.registrant_org, info.registrar)
    assert info.contacts == []                                 # the proxy's contacts are everyone's


def test_whois_real_registrant_name_is_not_taken_as_the_organization():
    text = NETSOL_WHOIS.replace("PERFECT PRIVACY, LLC", "Jane Example").replace(
        "Registrant Organization:", "Registrant Organization: Zyntara Data Processing, Inc.")
    info = RdapInfo()
    parse_icann_whois(text, info, "whois.example")
    assert info.registrant_org == "Zyntara Data Processing, Inc."
    assert info.registrant_name == "Jane Example"
    text = NETSOL_WHOIS.replace("PERFECT PRIVACY, LLC", "Jane Example")
    info = RdapInfo()
    parse_icann_whois(text, info, "whois.example")
    assert info.registrant_org == ""                           # a person's name is not an organization
