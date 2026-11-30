"""1.9.11: a person's mailbox at the seed counts as the organization's
registration when the registration also repeats the seed's own registrant
phone number and street address (staff registering for the company). With
either one missing it stays medium, as in 1.9.9."""

from helpers import cand, fp, seed_fp

from domainfinder.models import RdapInfo
from domainfinder.verify import Scorer, SeedProfile

HQ = {"phone": "+1.5550100", "street": "1 Zyntara Plaza"}


def scorer():
    s = seed_fp()
    s.rdap.contacts = [{"role": "registrant", "email": "dnsadmin@zdp.com", **HQ}]
    return Scorer(SeedProfile.build(s, ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def with_contact(**c):
    info = RdapInfo(available=True, registrar="Example Registrar", registrant_region="CO", registrant_country="US")
    info.contacts = [{"role": "registrant", **c}]
    return info


def kinds(r):
    return {e.kind for e in r.evidence}


def test_staff_mailbox_with_the_seed_phone_and_street_is_control():
    d = fp("zdp-intranet.com", rdap=with_contact(email="jdoe@zdp.com", **HQ))
    r = scorer().score(d, cand("zdp-intranet.com"), set())
    assert "whois_email" in kinds(r) and "whois_email_person" not in kinds(r)
    assert {"whois_phone", "whois_street"} <= kinds(r)


def test_staff_mailbox_with_only_the_phone_stays_medium():
    d = fp("labproject.ly", rdap=with_contact(email="jdoe@zdp.com", phone=HQ["phone"], street="9 Elm St"))
    r = scorer().score(d, cand("labproject.ly"), set())
    assert "whois_email_person" in kinds(r) and "whois_email" not in kinds(r)


def test_staff_mailbox_without_seed_details_stays_medium():
    d = fp("labproject.ly", rdap=with_contact(email="jdoe@zdp.com"))
    r = scorer().score(d, cand("labproject.ly"), set())
    assert "whois_email_person" in kinds(r)


# --- WHOIS top-up when the registrar's RDAP blanks the organization ---------

import asyncio

from domainfinder.collectors.rdap import RdapClient


class _Http:
    cache = None


def _client(whois_org):
    c = RdapClient.__new__(RdapClient)
    c.whois_fallback = True
    c.whois_topped = 0
    c._topup = []

    async def fake_whois(domain, info):
        if whois_org and not info.registrant_org:
            info.registrant_org = whois_org
        return bool(whois_org)

    c._whois = fake_whois
    return c


def test_blank_rdap_organization_is_taken_from_whois():
    c = _client("Zyntara Data Processing, Inc.")
    info = RdapInfo(available=True, registrar="Example Registrar")
    c._topup.append((info, "zdp-rentals.com"))
    assert asyncio.run(c.whois_topup()) == 1
    assert info.registrant_org == "Zyntara Data Processing, Inc." and c.whois_topped == 1


def test_topup_never_overwrites_and_respects_the_switch():
    c = _client("Someone Else LLC")
    info = RdapInfo(available=True, registrar="Example Registrar", registrant_org="Zyntara Data Processing, Inc.")
    c._topup.append((info, "zdp-rentals.com"))
    asyncio.run(c.whois_topup())
    assert info.registrant_org == "Zyntara Data Processing, Inc."
    off = _client("Zyntara Data Processing, Inc.")
    off.whois_fallback = False
    blank = RdapInfo(available=True)
    off._topup.append((blank, "zdp-rentals.com"))
    assert asyncio.run(off.whois_topup()) == 0 and not blank.registrant_org


# --- localhost.<seed> MX placeholder: medium zone evidence, never control -----

from helpers import web  # noqa: E402

from domainfinder.models import Classification as C  # noqa: E402


def test_mx_placeholder_alone_is_not_owned():
    s = scorer()
    d = fp("zdp-films.com", mx=["localhost.zdp.com"])
    r = s.score(d, cand("zdp-films.com"), set())
    assert "mx_placeholder" in kinds(r) and "namespace_mx" not in kinds(r)
    assert r.classification is not C.OWNED


def test_mx_placeholder_supports_other_control_evidence():
    from domainfinder.models import CertInfo
    s = scorer()
    d = fp("zdp-fiber.com", mx=["localhost.zdp.com"],
           cert=CertInfo(fetched=True, has_scts=True, subject_org="Zyntara Data Processing, Inc.", sans=["zdp-fiber.com"]))
    with_placeholder = s.score(d, cand("zdp-fiber.com"), set())
    d2 = fp("zdp-fiber.com", cert=CertInfo(fetched=True, has_scts=True, subject_org="Zyntara Data Processing, Inc.",
                                           sans=["zdp-fiber.com"]))
    without = s.score(d2, cand("zdp-fiber.com"), set())
    assert with_placeholder.score > without.score


def test_registrar_holding_names_are_proxies():
    from domainfinder.data import load
    d = load()
    for name in ("Domain Licenses Limited", "Registry Services, LLC"):
        assert d.is_privacy_proxy(name), name
    assert not d.is_privacy_proxy("Zyntara Data Processing, Inc.")


# --- organization names that only repeat the subsidiary name a domain was guessed from

from domainfinder.models import CertInfo  # noqa: E402


def sub_scorer():
    names = ["Zyntara Data Processing, Inc.", "Brightfield Supply Limited"]  # seed + an Exhibit 21 subsidiary
    s = Scorer(SeedProfile.build(seed_fp(), names, ["zdp"]), 70, 40,
               subsidiary_names={"brightfieldsupply.com": "Brightfield Supply Limited"})
    s.core_orgs = ["Zyntara Data Processing, Inc."]
    return s


def cert(org):
    return CertInfo(fetched=True, has_scts=True, subject_org=org, sans=["brightfieldsupply.com"])


def test_subsidiary_name_cert_on_a_guessed_domain_is_not_control():
    d = fp("brightfieldsupply.com", cert=cert("Brightfield Supply, LLC"))
    r = sub_scorer().score(d, cand("brightfieldsupply.com", "edgar"), set())
    assert "cert_org_sub" in kinds(r) and "cert_org" not in kinds(r)
    assert r.classification is not C.OWNED


def test_seed_own_name_cert_on_a_guessed_domain_is_still_control():
    d = fp("brightfieldsupply.com", cert=cert("Zyntara Data Processing, Inc."))
    r = sub_scorer().score(d, cand("brightfieldsupply.com", "edgar"), set())
    assert "cert_org" in kinds(r)


def test_subsidiary_name_cert_found_another_way_is_still_control():
    d = fp("brightfieldsupply.com", cert=cert("Brightfield Supply, LLC"))
    r = sub_scorer().score(d, cand("brightfieldsupply.com", "edgar", "crtsh-org"), set())
    assert "cert_org" in kinds(r)

