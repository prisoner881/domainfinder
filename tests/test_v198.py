"""1.9.8: former legal names are not the organization's names; managed
WordPress hosts are shared hosting.

* GLEIF lists former legal names as "other names". A company that renamed
  itself and spun off a new company under its old name made the spun-off
  company's domains its own.
* An address on a managed WordPress host (Pressable, WP Engine, Kinsta,
  Automattic) said "seed's netblock" for the host's other customers.
"""

from domainfinder.collectors.gleif import _entity
from domainfinder.data import load as load_data


def rec(other_names):
    return {"attributes": {"lei": "L1", "entity": {"legalName": {"name": "ZYNTARA DATA, INC."},
                                                     "otherNames": other_names, "legalAddress": {"country": "US"}},
                           "registration": {"status": "ISSUED"}}}


def test_previous_legal_names_are_left_out():
    e = _entity(rec([{"name": "Northwind Applications Corporation", "type": "PREVIOUS_LEGAL_NAME"},
                     {"name": "ZDP", "type": "TRADING_OR_OPERATING_NAME"}]))
    assert e.other_names == ["ZDP"]


def test_subsidiary_footer_counts_when_the_domain_has_control_evidence():
    # 1.9.7 dropped footer evidence on domains guessed from a subsidiary name;
    # with independent control evidence (the seed's mail tenant) it counts.
    from helpers import cand, fp, seed_fp, web

    from domainfinder.models import Classification as C
    from domainfinder.verify import Scorer, SeedProfile

    names = ["Zyntara Data Processing, Inc.", "Zyntara International GmbH"]
    s = Scorer(SeedProfile.build(seed_fp(), names, ["zdp"]), 70, 40,
               subsidiary_names={"zyntarainternational.com": "Zyntara International GmbH"})
    page = web("https://zyntarainternational.com/", copyright_orgs=["Zyntara International GmbH"])
    d = fp("zyntarainternational.com", mail_tenants=["proofpoint:0099aa01"], web=page)
    r = s.score(d, cand("zyntarainternational.com", "edgar"), set())
    assert {"mail_tenant", "copyright_org"} <= {e.kind for e in r.evidence}
    assert r.classification is C.OWNED


def test_managed_wordpress_hosts_are_shared_hosting():
    d = load_data()
    for org in ("Pressable", "Automattic, Inc.", "WP Engine, Inc.", "Kinsta Inc."):
        assert d.is_shared_hosting_org(org), org
