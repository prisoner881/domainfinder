"""1.9.0: reverse-IP candidates. Domains hosted on the seed's own web
addresses (not a CDN, not shared hosting) become candidates; scoring is
unchanged, so sharing an address alone never makes a domain owned."""

from dataclasses import replace

import httpx
import respx
from helpers import seed_fp
from test_sources import ctx_for

from domainfinder.config import Settings
from domainfinder.http import Http
from domainfinder.models import Netblock
from domainfinder.sources import ALL_SOURCES
from domainfinder.sources.reverse_ns import SHARED_IP_COUNT, HackerTargetReverseIpSource, own_addresses

OWN = Netblock(handle="NET-203-0-113-0", name="ZDP-WEB", start="203.0.113.0", end="203.0.113.255",
               cidr="203.0.113.0/24", org="Zyntara Data Processing, Inc.", rir="arin")
CDN = Netblock(handle="NET-104-16", name="CLOUDFLARENET", start="104.16.0.0", end="104.31.255.255",
               cidr="104.16.0.0/12", org="Cloudflare, Inc.", rir="arin")


def seed_on(*ips):
    s = seed_fp()
    s.a = list(ips)
    s.netblocks = [OWN, CDN]
    return s


def test_cdn_addresses_are_not_looked_up():
    assert own_addresses(seed_on("104.16.1.1", "203.0.113.7")) == ["203.0.113.7"]
    assert own_addresses(seed_on("104.16.1.1")) == []


def test_at_most_two_addresses():
    assert len(own_addresses(seed_on("203.0.113.1", "203.0.113.2", "203.0.113.3"))) == 2


@respx.mock
async def test_domains_on_the_seeds_own_address_become_candidates():
    respx.get("https://api.hackertarget.com/reverseiplookup/").respond(
        text="zdp.com\nwww.zdp.com\nportside-zdp.com\nmail.zdpland.com\n")
    http = Http()
    ctx = ctx_for(seed=seed_on("203.0.113.7"), http=http)
    out = await HackerTargetReverseIpSource(Settings()).candidates(ctx)
    assert sorted(c.domain for c in out) == ["portside-zdp.com", "zdpland.com"]
    await http.aclose()


@respx.mock
async def test_shared_hosting_address_is_not_used():
    many = "\n".join(f"site{i}.com" for i in range(SHARED_IP_COUNT + 5))
    respx.get("https://api.hackertarget.com/reverseiplookup/").respond(text=many)
    http = Http()
    seed = seed_on("203.0.113.7")
    # Not the organization's own network (there a long list is its own: 1.9.21).
    seed.netblocks = [replace(OWN, name="QUILLON-WEB", org="Quillon Widgets GmbH")]
    ctx = ctx_for(seed=seed, http=http)
    assert await HackerTargetReverseIpSource(Settings()).candidates(ctx) == []
    assert any("shared hosting" in n for n in ctx.notes)
    await http.aclose()


@respx.mock
async def test_reverse_ip_helper_maps_domains_to_addresses_and_skips_shared():
    from domainfinder.sources.reverse_ns import reverse_ip

    answers = iter(["portside-zdp.com\nwww.portside-zdp.com\nzdpland.com",
                    "\n".join(f"site{i}.com" for i in range(SHARED_IP_COUNT))])
    respx.get("https://api.hackertarget.com/reverseiplookup/").mock(
        side_effect=lambda req: httpx.Response(200, text=next(answers)))
    http = Http()
    notes = []
    out = await reverse_ip(http, ["203.0.113.7", "203.0.113.8"], notes)
    assert out == {"portside-zdp.com": "203.0.113.7", "zdpland.com": "203.0.113.7"}
    assert any("203.0.113.8" in n and "shared hosting" in n for n in notes)
    await http.aclose()


def test_owned_domains_addresses_limit():
    s = seed_on("203.0.113.1", "203.0.113.2", "203.0.113.3", "104.16.0.9")
    assert own_addresses(s, limit=8) == ["203.0.113.1", "203.0.113.2", "203.0.113.3"]


def test_source_is_registered_and_shares_the_hackertarget_switch():
    assert HackerTargetReverseIpSource in ALL_SOURCES
    s = Settings()
    s.hackertarget = False
    assert not HackerTargetReverseIpSource(s).enabled()
