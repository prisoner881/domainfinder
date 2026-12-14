"""1.9.23: fixes from the NAICS expansion (on 1.9.22).

* R17: a bot check's page never replaces the site's page; a real copy from
  the last 7 days stands in.
* S4: a filed subsidiary whose SPF includes the organization's own is owned.
* H2: the organization's own DNS under a sibling domain is not a shared service.
* P3: a managed-DNS pool is recognized from a 5% share.
"""

import respx

# R17: a bot check's page never replaces the site's page.
from domainfinder.http import Response, bot_check  # noqa: E402

CF = "<html><head><title>Just a moment...</title></head><body>challenges.cloudflare.com</body></html>"
SG = '<html><head><meta http-equiv="refresh" content="0;/.well-known/sgcaptcha/?r=%2F"></head></html>'


def test_bot_check_pages_are_recognized():
    assert bot_check(Response(status=403, url="u", text=CF))
    assert bot_check(Response(status=202, url="u", text=SG))
    assert bot_check(Response(status=200, url="u", text=CF))
    # a real page that embeds a challenge widget for its contact form
    page = "<html><title>ZDP</title>" + "x" * 30_000 + '<script src="https://challenges.cloudflare.com/t.js">'
    assert not bot_check(Response(status=200, url="u", text=page))
    assert not bot_check(Response(status=403, url="u", text="<html><title>Forbidden</title></html>"))


async def test_a_recent_real_page_stands_in_for_a_bot_check(tmp_path):
    import sqlite3
    import time

    from domainfinder.cache import CACHE_FILE, Cache
    from domainfinder.http import Http

    p, url = tmp_path / CACHE_FILE, "http://zdp.example/"
    with respx.mock:
        http = Http(cache=Cache(p, 3600))
        respx.get(url).respond(200, text="<html><footer>© 2026 Zyntara Data Processing, Inc.</footer></html>")
        await http.fetch_page(url)
        respx.get(url).respond(403, text=CF)
        db = sqlite3.connect(p)
        db.execute("UPDATE kv SET t = ?", (time.time() - 3 * 86400,))
        db.commit()
        db.close()
        _, r = await http.fetch_page(url)
        assert "Zyntara" in r.text  # the real copy, not the check
        assert http.bot_checks["zdp.example"] == 1
        # the check was not cached: the real copy is still there
        db = sqlite3.connect(p)
        db.execute("UPDATE kv SET t = ?", (time.time() - 9 * 86400,))
        db.commit()
        db.close()
        _, r = await http.fetch_page(url)
        assert r.status == 403  # too old a copy: the check itself, with no evidence in it
        await http.aclose()


# S4: an SEC-filed subsidiary whose SPF includes the organization's own.
from helpers import cand, fp, rdap, seed_fp  # noqa: E402

from domainfinder.models import Classification  # noqa: E402
from domainfinder.verify import Scorer, SeedProfile, score_all  # noqa: E402


def _run(f, subs):
    s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40,
               subsidiary_names=subs)
    return score_all(s, [(f, cand(f.domain))])[0]


def test_a_filed_subsidiary_sending_mail_through_the_organizations_spf_is_owned():
    f = fp("quillmech.com", rdap=rdap(registrar="Markmonitor Inc.", region="", iana="292"),
           spf_includes=["_spf.zdp.com"])
    assert _run(f, {"quillmech.com": "Quill Mechanical, LLC"}).classification is Classification.OWNED
    # the same domain without the SEC filing's word stays as it was
    assert _run(f, {}).classification is not Classification.OWNED


# H2: the organization's own DNS under a sibling domain is not a shared service.
async def test_a_nameserver_domain_named_for_the_seed_is_its_own_dns():
    from domainfinder.http import Http
    from domainfinder.provider import CURRENT, ProviderSeed
    from domainfinder.sources.reverse_ns import HackerTargetSource, brand_ns
    from test_sources import ctx_for

    many = "\n".join(f"zdpname{i}.com" for i in range(250))
    for seed_ns, brands, own in (
            (["ns1.zdpdns.com"], ["zdp"], True),          # brand + "dns"
            (["ns1.zdp.net"], ["zdp"], True),             # same brand, another TLD
            (["ns1.zynt.com"], ["zyntara"], True),        # the brand's shorter form
            (["ns1.quilldns.com"], ["zdp"], False)):      # someone else's service
        with respx.mock:
            respx.get("https://api.hackertarget.com/findshareddns/").respond(text=many)
            seed = seed_fp()
            seed.ns = seed_ns
            http = Http()
            ctx = ctx_for(seed=seed, http=http)
            ctx.brand_labels = brands
            out = await HackerTargetSource(ctx.settings).candidates(ctx)
            assert bool(out) is own, seed_ns
            assert bool(ctx.shared_ns_domains) is not own, seed_ns
            await http.aclose()
    # a provider seed's service domains carry its brand and serve customers
    tok = CURRENT.set(ProviderSeed(active=True))
    try:
        ctx = ctx_for()
        ctx.brand_labels = ["zdp"]
        assert not brand_ns(ctx, "zdpcloud.net")
    finally:
        CURRENT.reset(tok)


# P3: a DNS provider's pool is recognized though only some of its tenants match.
async def test_a_dns_providers_pool_is_recognized_at_a_small_share(monkeypatch):
    from domainfinder.http import Http
    from domainfinder.sources import reverse_ns
    from domainfinder.sources.reverse_ns import HackerTargetSource
    from test_sources import ctx_for

    names = [f"zdpname{i:03}.com" for i in range(500)]
    for matches, admin, pooled in ((50, "hostmaster.nsone.net", True),      # 10%, the provider's default contact
                                   (9, "hostmaster.nsone.net", False),      # 1.8%: an own portfolio's size
                                   (50, "hostmaster.zdp.com", False)):      # the organization's own contact
        async def fake(ctx, pool, stats=None, **kw):
            stats["answered"] = len(pool)
            return set(pool[:matches])
        monkeypatch.setattr(reverse_ns, "same_ns_set", fake)
        with respx.mock:
            respx.get("https://api.hackertarget.com/findshareddns/").respond(text="\n".join(names))
            seed = seed_fp()
            seed.ns = ["dns1.p04.nsone.net", "dns2.p04.nsone.net", "dns3.p04.nsone.net"]
            seed.soa_rname = admin
            http = Http()
            ctx = ctx_for(seed=seed, http=http)
            out = await HackerTargetSource(ctx.settings).candidates(ctx)
            assert ctx.ns_set_pooled is pooled, (matches, admin)
            assert len(out) == (0 if pooled else matches)
            await http.aclose()
