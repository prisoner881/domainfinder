"""1.9.3: a hyphenated domain label fits names without the hyphen. 'zyntara-
data' never fitted 'Zyntara Data Ltd' (the names are compared run together),
so for hyphenated seeds the GLEIF parent was never adopted, subdomain
certificates in the organization's name were refused, and registrants
carrying the brand counted as other organizations."""

import respx
from helpers import seed_fp
from test_v170 import family_routes, rec, search

from domainfinder import pipeline
from domainfinder.config import Settings
from domainfinder.orgnames import brand_fit, org_fits_brand
from domainfinder.verify import Scorer, SeedProfile


def test_hyphenated_label_fits_the_name():
    assert brand_fit("Zyntara Data Ltd", "zyntara-data") == 4
    assert brand_fit("Zyntara Data Carolinas, LLC", "zyntara-data") == 3
    assert org_fits_brand("Zyntara Data Processing, Inc.", "zyntara-data")
    assert not org_fits_brand("Northwind Traders Ltd", "zyntara-data")


def test_registrant_carrying_a_hyphenated_brand_is_not_a_conflict():
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Corporation"], ["zyntara-data", "zyntara"]), 70, 40)
    assert s._brand_org("Zyntara Data Florida, LLC")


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
async def test_hyphenated_seed_adopts_the_parent_named_like_it(monkeypatch, tmp_path):
    search("Zyntara Data Carolinas, LLC", rec("S1", "ZYNTARA DATA CAROLINAS, LLC"))
    family_routes("S1", parent=rec("P1", "ZYNTARA DATA CORP"))
    family_routes("P1", children=[rec("S1", "ZYNTARA DATA CAROLINAS, LLC")])
    rep = await run_seed(monkeypatch, tmp_path, "zyntara-data.com", "Zyntara Data Carolinas, LLC")
    assert rep.parent_warning() == ""
    assert rep.gleif["entity"]["lei"] == "P1"
