"""1.9.14: a nameserver whose address is in a network registered to the seed's
organization is the seed's own DNS, even when it is not under the seed's
domain and serves hundreds of domains (a railroad's own DNS under a sibling
domain was called shared infrastructure, and every "nameservers under" credit
for it was dropped). Provider networks (CDN, cloud, hosting) never count."""

import asyncio

from test_sources import ctx_for

from domainfinder.dns import DnsAnswer
from domainfinder.models import Netblock
from domainfinder.sources.reverse_ns import ns_on_own_network


class Resolver:
    def __init__(self, ip):
        self.ip = ip

    async def query(self, name, rtype):
        return DnsAnswer("ok", [self.ip])


class Rdap:
    def __init__(self, org, name="NET-1"):
        self.org, self.name = org, name

    async def ip(self, ip):
        return Netblock(handle="NET-1", name=self.name, org=self.org, start=ip, end=ip, cidr=f"{ip}/32")


def check(org, name="NET-1"):
    ctx = ctx_for(resolver=Resolver("198.51.100.7"))
    ctx.collectors.rdap = Rdap(org, name)
    return asyncio.run(ns_on_own_network(ctx, "dns1.zdpnet.com"))


def test_nameserver_in_the_seed_org_network_is_own():
    assert check("Zyntara Data Processing, Inc.")


def test_nameserver_on_a_provider_network_is_not_own():
    assert not check("Akamai Technologies, Inc.", "AKAMAI")
    assert not check("Some Other Company LLC")


# --- former legal names are neutral -----------------------------------------

from helpers import cand, fp, seed_fp  # noqa: E402

from domainfinder.collectors.gleif import Entity, Family, _entity  # noqa: E402
from domainfinder.models import RdapInfo  # noqa: E402
from domainfinder.verify import Scorer, SeedProfile  # noqa: E402


def test_gleif_keeps_former_names_apart():
    rec = {"attributes": {"lei": "X", "entity": {"legalName": {"name": "Zyntara Group, Inc."}, "otherNames": [
        {"name": "ZDP Holdings, Inc.", "type": "PREVIOUS_LEGAL_NAME"},
        {"name": "Zyntara", "type": "TRADING_OR_OPERATING_NAME"}]}}}
    e = _entity(rec)
    assert e.other_names == ["Zyntara"] and e.former_names == ["ZDP Holdings, Inc."]
    fam = Family(entity=e, children=[Entity(lei="Y", legal_name="Zyntara UK Limited",
                                            former_names=["ZDP UK Limited"])])
    assert fam.former_names() == ["ZDP Holdings, Inc.", "ZDP UK Limited"]
    assert "ZDP UK Limited" not in fam.names()


def test_registrant_under_a_former_name_is_neither_ours_nor_another():
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Group, Inc."], ["zdp"]), 70, 40)
    s.former_orgs = ["Brightfield Data Limited"]
    info = RdapInfo(available=True, registrar="Example Registrar", registrant_org="Brightfield Data Limited")
    r = s.score(fp("zdp.co.uk", rdap=info), cand("zdp.co.uk"), set())
    kinds = {e.kind for e in r.evidence}
    assert "former_org" in kinds and "different_org_rdap" not in kinds and "rdap_org" not in kinds


# --- an organization name with an alternate name in parentheses ------------

from domainfinder.pipeline import derive_org_names  # noqa: E402


def test_parenthesised_alternate_name_is_split():
    s = seed_fp()
    s.cert.subject_org = ""
    names = derive_org_names(s, ["Zyntara (Zyntara Data Processing Inc)"], [], "zdp")
    assert "Zyntara" in names and "Zyntara Data Processing Inc" in names
    assert "Zyntara (Zyntara Data Processing Inc)" not in names


def test_parenthesised_former_name_is_dropped():
    s = seed_fp()
    s.cert.subject_org = ""
    names = derive_org_names(s, ["Zyntara Data Processing Inc. (formerly ZDP Ltd)"], [], "zdp")
    assert names[:1] == ["Zyntara Data Processing Inc."] and not any("ZDP Ltd" in n for n in names)


def test_network_under_a_former_name_is_medium_not_control():
    from domainfinder.models import Classification as C, Netblock
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Group, Inc."], ["zdp"]), 70, 40)
    s.former_orgs = ["Brightfield Data Limited"]
    nb = Netblock(handle="BF-1", name="BF-NET", org="Brightfield Data Limited", start="203.0.113.0",
                  end="203.0.113.255", cidr="203.0.113.0/24")
    r = s.score(fp("bf-old.com", a=["203.0.113.5"], netblocks=[nb]), cand("bf-old.com"), set())
    assert "netblock_former" in {e.kind for e in r.evidence} and r.classification is not C.OWNED


# --- GLEIF: a loose match with a contradicting legal form is another company

from domainfinder.collectors.gleif import _form  # noqa: E402


def test_legal_form_kinds():
    assert _form("monro, inc") == "corp" and _form("MONRO LIMITED") == "ltd"
    assert _form("Accenture Public Limited Company") == "ltd" and _form("Accenture Global Services Limited") == "ltd"
    assert _form("Zyntara") == ""


def test_loose_gleif_match_with_other_legal_form_is_rejected(monkeypatch):
    import asyncio
    from domainfinder.collectors import gleif

    async def fake_get(http, path, params=None):
        return {"data": [{"attributes": {"lei": "L1", "entity": {"legalName": {"name": "ZYNTARA LIMITED"},
                                                               "legalAddress": {"country": "GB"}},
                                         "registration": {"status": "ISSUED"}}}]}
    monkeypatch.setattr(gleif, "_get", fake_get)
    ent, why = asyncio.run(gleif.find_entity(None, "Zyntara, Inc"))
    assert ent is None
    ent, why = asyncio.run(gleif.find_entity(None, "Zyntara, Inc", "GB"))  # the country confirms it
    assert ent is not None
    ent, why = asyncio.run(gleif.find_entity(None, "Zyntara"))  # no legal form to contradict
    assert ent is not None


def test_shared_hosting_judged_by_netblock_name_too():
    from domainfinder.data import load
    from domainfinder.models import Netblock
    d = load()
    nb = Netblock(handle="X", name="SE-EPISERVER-STOCKHOLM", org="EPMaintainer", cidr="217.114.88.0/21")
    assert d.is_shared_hosting_net(nb)
    assert not d.is_shared_hosting_net(Netblock(handle="Y", name="NETBLK-ZDP", org="Zyntara Data Processing"))


# --- .gov: the parent department is not the agency's own name ----------------

from domainfinder.models import Fingerprint  # noqa: E402
from domainfinder.pipeline import gov_parent_org  # noqa: E402


def gov_seed(domain, registrant):
    return Fingerprint(domain=domain, rdap=RdapInfo(available=True, registrar="get.gov", registrant_org=registrant))


def test_gov_department_registrant_is_the_parent():
    assert gov_parent_org(gov_seed("zdpagency.gov", "Department of Zyntara"), ["ZDPA", "Zyntara Data Agency"]) \
        == "Department of Zyntara"
    names = derive_org_names(gov_seed("zdpagency.gov", "Department of Zyntara"), ["ZDPA"], [], "zdpagency")
    assert "Department of Zyntara" not in names


def test_independent_agency_registrant_is_its_own_name():
    # Not a department: the registrant is the agency itself (spelled out).
    assert gov_parent_org(gov_seed("zdpa.gov", "Zyntara Data Agency"), ["ZDPA"]) == ""
    # A department seed itself keeps its name.
    assert gov_parent_org(gov_seed("zdp.gov", "Department of Zyntara"), ["Department of Zyntara"]) == ""
    # Not .gov: never applies.
    assert gov_parent_org(gov_seed("zdp.com", "Department of Zyntara"), ["ZDP"]) == ""


# --- government office names and other countries' government suffixes -------

from domainfinder.orgnames import same_org  # noqa: E402
from domainfinder.verify import foreign_government_suffix  # noqa: E402


def test_government_office_names_match_only_exactly():
    assert same_org("Department of Agriculture", "U.S. Department of Agriculture")
    assert not same_org("Department of Agriculture", "Department of Agriculture, Fisheries and Forestry")
    assert not same_org("Department of Health", "Department of Health and Human Services")
    assert same_org("Office Depot, Inc.", "Office Depot")  # not a government office name


def test_other_countries_government_suffixes():
    assert foreign_government_suffix("agriculture.gov.au", "usda.gov") == "gov.au"
    assert foreign_government_suffix("dardni.gov.uk", "zdp.com") == "gov.uk"
    assert foreign_government_suffix("x.gov.au", "y.gov.au") == ""
    assert foreign_government_suffix("zdp.com.au", "zdp.com") == ""
    assert foreign_government_suffix("zdp.bank.in", "zdp.com") == ""

