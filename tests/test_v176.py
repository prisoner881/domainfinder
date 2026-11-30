"""1.7.6: a GLEIF parent that bears the entity's own name (only the legal form
differs) is taken as the seed's organization, instead of warning that the
seed belongs to a subsidiary and pointing at the same domain."""

import respx
from helpers import seed_fp
from test_v170 import family_routes, rec, search

from domainfinder import pipeline
from domainfinder.config import Settings


async def run_seed(monkeypatch, tmp_path, domain, org):
    async def fake_fp(d, collectors, **kw):
        s = seed_fp()
        s.domain, s.brand_label = d, d.split(".")[0]
        s.cert.subject_org = org
        return s

    async def no_org(*a, **kw):
        return []

    monkeypatch.setattr(pipeline, "fingerprint", fake_fp)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", no_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", [])
    return await pipeline.run(domain, Settings(cache_dir=tmp_path, use_cache=False))


@respx.mock
async def test_a_parent_with_the_same_name_is_the_seeds_organization(monkeypatch, tmp_path):
    search("Zyntara Company", rec("S1", "ZYNTARA COMPANY"))
    family_routes("S1", parent=rec("P1", "ZYNTARA"))
    family_routes("P1", children=[rec("S1", "ZYNTARA COMPANY"), rec("S2", "Zyntara Alaska, Inc.")])
    rep = await run_seed(monkeypatch, tmp_path, "zyntara.com", "Zyntara Company")
    assert rep.parent_warning() == ""
    assert rep.gleif["entity"]["lei"] == "P1"


@respx.mock
async def test_a_parent_with_another_name_still_warns(monkeypatch, tmp_path):
    # Same fit is not enough: the parent must bear the entity's own name.
    # Both names start with the label (equal fit), but they are different names.
    search("Zyntara Data Company", rec("S1", "ZYNTARA DATA COMPANY"))
    family_routes("S1", parent=rec("P2", "Zyntara Holdings Group"))
    rep = await run_seed(monkeypatch, tmp_path, "zyntara.com", "Zyntara Data Company")
    assert "is a subsidiary of Zyntara Holdings Group" in rep.parent_warning()


def test_more_proxy_registrants_are_recognized():
    from domainfinder.data import load as load_data

    d = load_data()
    for name in ("Identity Protect Limited", "CSC Digital Brand Services SAS", "Digital Privacy Corporation"):
        assert d.is_proxy_registrant(name, "Some Registrar, Inc.")
    assert not d.is_proxy_registrant("Zyntara Data Processing, Inc.", "Some Registrar, Inc.")
