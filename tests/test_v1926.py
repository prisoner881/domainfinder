"""1.9.26 candidates: credit unions and staff bodies named after a company are not the company."""

from domainfinder.orgnames import same_org


def test_a_credit_union_named_after_the_company_is_not_the_company():
    assert not same_org("Zyntara Airlines", "Zyntara Airlines Federal Credit Union")
    assert not same_org("Zyntara Airlines, Inc.", "Zyntara Airlines FCU")
    assert not same_org("Zyntara Data", "Zyntara Data Employees Association")
    assert not same_org("Zyntara University", "Zyntara University Alumni Association")
    # the company's own longer names still match
    assert same_org("Zyntara Data", "Zyntara Data Processing Limited")
    assert same_org("Zyntara Motor", "Zyntara Motor Credit Corporation")


def test_the_sec_name_with_its_legal_form_is_the_label():
    from domainfinder.sources.edgar import registrant_for_domain

    tickers = {"0": {"cik_str": 1, "ticker": "ZYN", "title": "ZYNTARA CORP"},
               "1": {"cik_str": 2, "ticker": "QDP", "title": "QUILLON DATA PROCESSING INC"}}
    assert registrant_for_domain(tickers, "zyntaracorp.com") == "ZYNTARA CORP"
    assert registrant_for_domain(tickers, "zyntara.com") == "ZYNTARA CORP"
    assert registrant_for_domain(tickers, "quillondataprocessing.com") == "QUILLON DATA PROCESSING INC"


def test_the_brand_on_the_organizations_own_network():
    from helpers import AKAMAI, CORENET, cand, fp, seed_fp

    from domainfinder.models import Classification
    from domainfinder.verify import Scorer, SeedProfile, score_all

    def run(f):
        s = Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
        return score_all(s, [(f, cand(f.domain))])[0]

    r = run(fp("zdp.ch", a=["198.18.7.7"], netblocks=[CORENET]))
    assert r.classification is Classification.OWNED, r.evidence
    assert any(e.kind == "brand_network" for e in r.evidence)
    # a short brand inside a longer name, or a shared network: not by this rule
    assert not any(e.kind == "brand_network" for e in run(fp("zdpx.ch", a=["198.18.7.7"], netblocks=[CORENET])).evidence)
    assert run(fp("zdp.ch", a=["23.1.1.1"], netblocks=[AKAMAI])).classification is not Classification.OWNED



def test_a_brazilian_protection_service_is_not_a_registrant():
    from domainfinder.data import load

    assert load().is_proxy_registrant("Domain Under Protection Serviços de Internet Ltda.")


def test_a_copyright_notice_in_json_ends_where_the_string_does():
    from domainfinder.collectors.web import extract_copyright

    html = '<div>© 2026 Zyntara Data, Inc."}},"bottomContent":{"jsonValue":{"value":"Gambling problem?"}}</div>'
    assert extract_copyright(html) == ["Zyntara Data, Inc"]


def test_the_sec_name_without_holdings_or_with_a_generic_word_names_the_label():
    from domainfinder.sources.edgar import registrant_for_domain

    tickers = {"0": {"cik_str": 1, "ticker": "ZYN", "title": "Zyntara Diversified Holdings"},
               "1": {"cik_str": 2, "ticker": "QDP", "title": "QUILLON, INC."}}
    assert registrant_for_domain(tickers, "zyntaradiversified.com") == "Zyntara Diversified Holdings"
    assert registrant_for_domain(tickers, "quillonreit.com") == "QUILLON, INC."
    assert registrant_for_domain(tickers, "quillonx.com") == ""


async def test_a_company_no_longer_in_the_ticker_list_is_found_by_sec_company_search():
    from types import SimpleNamespace

    from domainfinder.config import Settings
    from domainfinder.sources.edgar import EdgarSource

    one = ('<feed><company-info><cik>0000874761</cik><conformed-name>ZYNTARA CORP</conformed-name>'
           '</company-info><entry><title>10-K</title></entry></feed>')
    many = '<feed><entry><content><cik>0000000001</cik><name>Zyntara Foods</name></content></entry></feed>'

    class Http:
        def __init__(self, text):
            self.text = text

        async def get(self, url, **kw):
            return SimpleNamespace(ok=True, text=self.text)

    src = EdgarSource(Settings(sec_user_agent="test admin@example.com"))
    ctx = SimpleNamespace(org_names=["Zyntara Corporation"], http=Http(one), notes=[])
    assert await src._former_registrant(ctx, {}) == 874761 and "current ticker list" in ctx.notes[0]
    ctx = SimpleNamespace(org_names=["Zyntara"], http=Http(many), notes=[])
    assert await src._former_registrant(ctx, {}) is None


def test_the_sec_search_form_of_an_organization_name():
    from domainfinder.sources.edgar import search_form

    assert search_form("The Zyntara Corporation") == "Zyntara Corp"
    assert search_form("Quillon, Incorporated") == "Quillon Inc"
    assert search_form("Zyntara Data Company") == "Zyntara Data Co"


async def test_a_registrars_404_is_not_cached(tmp_path):
    import httpx

    from domainfinder.cache import Cache
    from domainfinder.http import Http

    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    calls = []
    http._client = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: (calls.append(1), httpx.Response(404, json={"errorCode": 404}))[1]))
    url = "https://rdap.registrar.example/domain/zyntara.com"
    for _ in range(2):
        r = await http.get_follow(url, ttl=3600, retries=0, cache_404=False)
        assert r.status == 404
    assert len(calls) == 2  # asked again: the first 404 was not kept
    await http.aclose()


async def test_a_registrar_404_kept_by_an_older_version_is_asked_again(tmp_path):
    import httpx

    from domainfinder.cache import Cache
    from domainfinder.http import Http

    http = Http(cache=Cache(tmp_path / "c.sqlite", 3600))
    url = "https://rdap.registrar.example/domain/zyntara.com"
    http._client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    await http.get_follow(url, ttl=3600, retries=0)  # as before: the 404 is kept
    http._client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": 1})))
    r = await http.get_follow(url, ttl=3600, retries=0, cache_404=False)
    assert r.status == 200
    await http.aclose()


def test_a_registrar_rdap_server_on_a_local_address_is_never_asked():
    from domainfinder.collectors.rdap import _local_host

    assert _local_host("127.0.0.1") and _local_host("localhost") and _local_host("10.1.2.3") and _local_host("[::1]")
    assert not _local_host("rdap.registrar.example") and not _local_host("192.0.2.300")


def test_a_registrar_rdap_base_linked_by_the_registry_gets_the_domain_appended():
    from domainfinder.collectors.rdap import related_links

    d = {"links": [{"href": "https://rdap.registrar.example/v1/", "rel": "related", "type": "application/rdap+json"}]}
    assert related_links(d, "https://rdap.registry.example/domain/zdp.com.sg", "ZDP.com.sg") == [
        "https://rdap.registrar.example/v1/domain/zdp.com.sg"]
    full = {"links": [{"href": "https://rdap.registrar.example/domain/ZDP.COM", "rel": "related"}]}
    assert related_links(full, "x", "zdp.com") == ["https://rdap.registrar.example/domain/ZDP.COM"]
