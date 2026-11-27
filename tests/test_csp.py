"""Candidate CSP as evidence, and one-hop CSP discovery (the mdmly.com case)."""

from helpers import cand, fp, seed_fp, web

from domainfinder import pipeline
from domainfinder.config import Settings
from domainfinder.models import Classification as C
from domainfinder.models import Fingerprint, WebInfo
from domainfinder.verify import Scorer, SeedProfile

ORG = "Zyntara Data Processing, Inc."


def kinds(r):
    return {e.kind for e in r.evidence}


def scorer():
    return Scorer(SeedProfile.build(seed_fp(), [ORG], ["zdp"]))


def test_csp_trusting_the_seed_and_verified_domains_is_strong():
    w = WebInfo(fetched=True, status=200, csp_domains=["zdp.com", "taskhive.com", "intercom.io"])
    r = scorer().score(fp("zdpcloud.com", web=w), cand("zdpcloud.com"), {"taskhive.com"})
    assert "csp_trust" in kinds(r)
    assert r.classification is C.REVIEW  # one strong signal + brand: review, not owned


def test_csp_trusting_only_the_seed_depends_on_the_brand():
    w = WebInfo(fetched=True, status=200, csp_domains=["zdp.com"])
    branded = scorer().score(fp("zdpcloud.com", web=w), cand("zdpcloud.com"), set())
    assert "csp_trust_brand" in kinds(branded) and branded.classification is C.REVIEW
    other = scorer().score(fp("customer-hr.com", web=w), cand("customer-hr.com"), set())
    assert "csp_trust_one" in kinds(other) and other.classification is C.REJECTED


def test_own_domain_in_own_csp_does_not_count():
    w = WebInfo(fetched=True, status=200, csp_domains=["zdpcloud.com"])
    r = scorer().score(fp("zdpcloud.com", web=w), cand("zdpcloud.com"), {"zdpcloud.com"})
    assert not {"csp_trust", "csp_trust_brand", "csp_trust_one"} & kinds(r)


# --- pipeline: the mdmly.com shape -------------------------------------------------

MDMLY_SEED = Fingerprint(domain="mdmly.com", brand_label="mdmly", registered=True,
                        web=WebInfo(fetched=True, chain=["https://mdmly.com/"], final_url="https://mdmly.com/", status=200))
MDMLY = {
    "mdmly.com": MDMLY_SEED,
    "mdmlycloud.com": fp("mdmlycloud.com", web=WebInfo(
        fetched=True, status=200, chain=["https://www.mdmlycloud.com/"], final_url="https://www.mdmlycloud.com/",
        csp_domains=["mdmly.com", "mdmlysoftware.com", "mdmly.io", "mdmlycloud.com", "intercom.io"])),
    "mdmlysoftware.com": fp("mdmlysoftware.com", www_cname=["www.mdmly.com"],
                           web=web("http://mdmlysoftware.com/", "https://www.mdmly.com/")),
    "mdmly.io": fp("mdmly.io"),
    "intercom.io": fp("intercom.io"),
}


async def mdmly_fingerprint(domain, collectors, **kw):
    return MDMLY.get(domain) or fp(domain, registered=False)


async def no_ct_org(*a, **kw):
    return []


async def test_csp_hop_finds_and_verifies_the_named_domains(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "fingerprint", mdmly_fingerprint)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", no_ct_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", [])
    rep = await pipeline.run("mdmly.com", Settings(cache_dir=tmp_path, use_cache=False),
                             extra_candidates=["mdmlycloud.com"])
    by = {r.domain: r for r in rep.results}
    # First pass: mdmlycloud.com trusts the seed and carries the brand → review;
    # its CSP is mined: mdmlysoftware.com (redirects to mdmly.com) becomes owned;
    # second scoring: mdmlycloud.com now trusts two of ours → strong evidence.
    assert by["mdmlysoftware.com"].classification is C.OWNED
    assert by["mdmlysoftware.com"].sources == {"csp": "named in the CSP of mdmlycloud.com"}
    assert "csp_trust" in kinds(by["mdmlycloud.com"]) and by["mdmlycloud.com"].classification is C.REVIEW
    assert by["mdmly.io"].classification is C.REJECTED  # discovered, but no evidence
    assert "csp" in rep.sources_used and any(n.startswith("csp: ") for n in rep.notes)
    assert rep.candidates_verified == len(by)


async def test_csp_hop_can_be_turned_off(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "fingerprint", mdmly_fingerprint)
    monkeypatch.setattr(pipeline, "seed_org_from_ct", no_ct_org)
    monkeypatch.setattr(pipeline, "ALL_SOURCES", [])
    rep = await pipeline.run("mdmly.com", Settings(cache_dir=tmp_path, use_cache=False, csp_discovery=False),
                             extra_candidates=["mdmlycloud.com"])
    assert {r.domain for r in rep.results} == {"mdmlycloud.com"}
    assert rep.sources_disabled.get("csp")
