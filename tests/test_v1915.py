"""1.9.15: a customer's network inside a carrier's block is not hidden by the
block (the most specific learned network wins; carrier blocks larger than a
/16 are not reused), and addresses still without a network after
fingerprinting get one more try."""

from helpers import fp


# --- (1.9.15) missing netblocks are filled after fingerprinting ---------------

def test_missing_netblock_filled_from_networks_learned_later():
    import asyncio
    from domainfinder.models import Netblock
    from domainfinder.pipeline import fill_netblocks
    wesco = Netblock(handle="NET-1", name="ZDP-NET", org="Zyntara Data Processing, Inc.",
                     start="198.51.100.0", end="198.51.100.127", cidr="198.51.100.0/25")

    class Rdap:
        def _known_net(self, ip):
            return wesco if wesco.contains(ip) else None

        async def ip(self, ip):
            return None

    class Collectors:
        rdap = Rdap()
        max_ips = 3

    a = fp("zdp-fiber.com", a=["198.51.100.78"])      # its lookup had failed: no netblock
    b = fp("zdp-cable.com", a=["198.51.100.10"], netblocks=[wesco])
    assert asyncio.run(fill_netblocks([a, b], Collectors())) == 1
    assert a.netblocks == [wesco] and b.netblocks == [wesco]


def test_known_net_prefers_specific_and_skips_carrier_blocks():
    from domainfinder.collectors.rdap import RdapClient
    from domainfinder.models import Netblock
    c = RdapClient.__new__(RdapClient)
    parent = Netblock(handle="NET-12", name="ATT", org="AT&T Enterprises, LLC", start="12.0.0.0", end="12.255.255.255")
    child = Netblock(handle="NET-C", name="ATT-NET-12-236-46-0-25", org="Zyntara Data Processing, Inc.",
                     start="12.236.46.0", end="12.236.46.127")
    c._nets = [parent]
    assert c._known_net("12.236.46.78") is None          # a /8 is not reused: ask the registry
    c._nets = [parent, child]
    assert c._known_net("12.236.46.78") is child          # the most specific known network


def test_known_net_still_reuses_cloud_blocks():
    from domainfinder.collectors.rdap import RdapClient
    from domainfinder.models import Netblock
    c = RdapClient.__new__(RdapClient)
    cf = Netblock(handle="CLOUDFLARENET", name="CLOUDFLARENET", org="Cloudflare, Inc.",
                  start="104.16.0.0", end="104.31.255.255")
    c._nets = [cf]
    assert c._known_net("104.18.24.90") is cf
