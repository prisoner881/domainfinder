"""1.8.2: "<Registrar> Privacy Customer NNNN" registrants are a privacy service;
their contact details (the service's own PO box and phone, shared by all its
customers) are not the owner's and never match between domains."""

from domainfinder.collectors.rdap import parse_domain
from domainfinder.data import load as load_data
from domainfinder.models import RdapInfo


def vcard(fn, street, tel):
    return ["vcard", [["version", {}, "text", "4.0"], ["kind", {}, "text", "org"], ["fn", {}, "text", fn],
                      ["org", {"type": "work"}, "text", ""],
                      ["adr", {"cc": "US"}, "text", ["", "", street, "Boise", "ID", "83719", ""]],
                      ["tel", {"type": "voice"}, "uri", tel]]]


def rdap_answer(fn):
    return {"objectClassName": "domain", "ldhName": "zdp.com", "entities": [
        {"roles": ["registrant"], "vcardArray": vcard(fn, "PO Box 190899", "tel:+1.2085550100")},
        {"roles": ["technical"], "vcardArray": vcard(fn, "PO Box 190899", "tel:+1.2085550100")},
    ]}


def test_privacy_customer_registrant_is_a_proxy():
    assert load_data().is_proxy_registrant("Brandsight Privacy Customer 459893", "GoDaddy Corporate Domains, LLC")


def test_privacy_customer_contacts_are_not_collected():
    info = RdapInfo()
    parse_domain(rdap_answer("Brandsight Privacy Customer 459893"), info, "rdap.example")
    assert info.contacts == []


def test_a_real_registrants_contacts_still_are():
    info = RdapInfo()
    parse_domain(rdap_answer("Zyntara Data Processing, Inc."), info, "rdap.example")
    assert info.contacts
