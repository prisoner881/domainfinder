"""1.7.1: a malformed URL on a page or in a redirect never costs a domain its
fingerprint, and one failing collector doesn't wipe out the others."""

import pytest
from helpers import rdap

from domainfinder import fingerprint as fpmod
from domainfinder.collectors.web import extract_canonical, extract_links
from domainfinder.domains import join_url, url_host

BAD = "http://[broken"  # urlsplit raises ValueError("Invalid IPv6 URL")


def test_helpers_return_empty_instead_of_raising():
    with pytest.raises(ValueError):
        __import__("urllib.parse").parse.urlsplit(BAD)
    assert url_host(BAD) == "" and join_url("https://a.example/", BAD) == ""
    assert url_host("https://Www.Example.com:8443/x") == "www.example.com"


def test_a_page_with_a_broken_link_keeps_its_good_links():
    html = f'<a href="{BAD}">x</a><a href="https://shop.zdp-example.com/">y</a><a href="/about">z</a>'
    assert extract_links(html, "https://zdp.com/") == ["zdp-example.com", "zdp.com"]
    assert extract_canonical(f'<link rel="canonical" href="{BAD}">', "https://zdp.com/") == ""


async def test_one_failing_collector_keeps_the_rest(monkeypatch):
    async def ok_dns(f, resolver):
        f.registered, f.a, f.apex_resolves = True, ["192.0.2.1"], True

    async def broken_web(*a, **kw):
        raise ValueError("Invalid IPv6 URL")

    class Rdap:
        async def domain(self, d):
            return rdap(org="Zyntara Data Processing, Inc.")

        async def ip(self, ip):
            return None

    monkeypatch.setattr(fpmod, "collect_dns", ok_dns)
    monkeypatch.setattr(fpmod, "collect_web", broken_web)
    c = fpmod.Collectors(http=None, resolver=None, rdap=Rdap(), tls_check=False, whois=False)
    out = await fpmod.fingerprint("zdp-example.com", c)
    assert out.rdap.registrant_org  # RDAP survived
    assert any(e.startswith("web: ValueError") for e in out.errors)
