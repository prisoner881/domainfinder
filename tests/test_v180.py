"""1.8.0: the homepage copyright notice. The seed's organization comes from it
when no certificate or registration names one; a candidate whose own page's
notice names the seed's organization gets medium (not control) evidence."""

from helpers import cand, fp, rdap, seed_fp, web

from domainfinder import pipeline
from domainfinder.collectors.web import extract_copyright
from domainfinder.config import Settings
from domainfinder.models import Classification as C
from domainfinder.models import WebInfo
from domainfinder.pipeline import copyright_holder
from domainfinder.verify import Scorer, SeedProfile

FOOTER = """<html><head><style>/* (c) 2015 MyFonts Inc */</style>
<script>var x = "© 2020 Tracker Corp";</script></head><body>
<!-- © 2019 Old Template LLC -->
<p>Welcome</p>
<footer><p>&copy; 2026, Zyntara Data Processing, Inc. All rights reserved.</p>
<a href="/privacy">Privacy</a> | <a>Terms</a></footer></body></html>"""


def test_copyright_holder_from_visible_footer_only():
    assert extract_copyright(FOOTER) == ["Zyntara Data Processing, Inc"]


def test_copyright_formats():
    assert extract_copyright("<p>Copyright &copy; 2026. Zyntara Foods Inc.</p>") == ["Zyntara Foods Inc"]
    assert extract_copyright("<div>© 2026 ZYNTARA INC.</div>") == ["ZYNTARA INC"]
    assert extract_copyright("<p>© 2001–2026 Zyntara GmbH | Impressum</p>") == ["Zyntara GmbH"]
    assert extract_copyright("<p>Copyright 2026 by Zyntara Data Processing - Privacy</p>") == \
        ["Zyntara Data Processing"]


def test_nameless_notices_and_agency_credits_give_nothing():
    assert extract_copyright("<p>© 2026 All rights reserved.</p>") == []
    assert extract_copyright("<p>Website by © 2026 Pixel Agency LLC</p>") == []
    assert extract_copyright("<p>© 2026 Zyntara Inc.</p><p>Site designed by Pixel Agency LLC</p>") == ["Zyntara Inc"]


def seed_without_names(*holders, final="https://www.zdp.com/"):
    s = seed_fp()
    s.netblocks = []
    s.web = WebInfo(fetched=True, chain=["https://www.zdp.com/"], final_url=final, status=200,
                    copyright_orgs=list(holders))
    return s


def test_seed_holder_must_fit_the_label_or_carry_a_legal_form():
    assert copyright_holder(seed_without_names("Zyntara Data Processing"), "zdp") == "Zyntara Data Processing"
    assert copyright_holder(seed_without_names("Northwind Traders Ltd"), "zdp") == "Northwind Traders Ltd"
    assert copyright_holder(seed_without_names("Northwind Traders"), "zdp") == ""


def test_seed_holder_only_from_the_seeds_own_page():
    s = seed_without_names("Northwind Traders Ltd", final="https://www.northwind.com/")
    assert copyright_holder(s, "zdp") == ""


async def test_pipeline_takes_the_holder_when_nothing_else_names_one(monkeypatch, tmp_path):
    async def fake_fp(d, collectors, **kw):
        s = seed_without_names("Zyntara Data Processing, Inc")
        s.rdap = rdap(org="")
        return s

    async def no_org(*a, **kw):
        return []

    monkeypatch.setattr(pipeline, "fingerprint", fake_fp)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", no_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", [])
    rep = await pipeline.run("zdp.com", Settings(cache_dir=tmp_path, use_cache=False, gleif=False))
    assert rep.org_names == ["Zyntara Data Processing, Inc"]
    assert any("from the homepage copyright notice" in n for n in rep.notes)


def scorer():
    return Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def kinds(r):
    return {e.kind for e in r.evidence}


def test_candidate_naming_the_seed_reaches_review_not_owned():
    d = fp("farmfresh.com", rdap=rdap(registrar="GoDaddy.com, LLC", region="AZ"),
           web=web("https://farmfresh.com/", copyright_orgs=["Zyntara Data Processing Inc"]))
    r = scorer().score(d, cand("farmfresh.com"), set())
    assert "copyright_org" in kinds(r)
    assert r.classification is C.REVIEW


def test_candidate_copyright_on_a_redirect_target_does_not_count():
    d = fp("farmfresh.com", web=web("https://farmfresh.com/", "https://other.com/",
                                    copyright_orgs=["Zyntara Data Processing Inc"]))
    r = scorer().score(d, cand("farmfresh.com"), set())
    assert "copyright_org" not in kinds(r)


def test_candidate_naming_someone_else_gets_nothing():
    d = fp("farmfresh.com", web=web("https://farmfresh.com/", copyright_orgs=["Northwind Traders Ltd"]))
    assert "copyright_org" not in kinds(scorer().score(d, cand("farmfresh.com"), set()))
