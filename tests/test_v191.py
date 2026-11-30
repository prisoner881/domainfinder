"""1.9.1: reverse IP only on addresses in a netblock registered to an
organization of its own: never on cloud, hosting or CDN networks, nor on an
address whose netblock is unknown (rotating CDN addresses there listed a few
unrelated sites)."""

from helpers import seed_fp

from domainfinder.models import Netblock
from domainfinder.sources.reverse_ns import own_addresses

OWN = Netblock(handle="NET-203-0-113-0", name="ZDPNET", start="203.0.113.0", end="203.0.113.255",
               cidr="203.0.113.0/24", org="Zyntara Data Processing, Inc.", rir="arin")
CLOUD = Netblock(handle="NET-198-51-100-0", name="AT-88-Z", start="198.51.100.0", end="198.51.100.255",
                 cidr="198.51.100.0/24", org="Amazon Technologies Inc.", rir="arin")


def fp_on(*ips):
    s = seed_fp()
    s.a = list(ips)
    s.netblocks = [OWN, CLOUD]
    return s


def test_own_network_is_used():
    assert own_addresses(fp_on("203.0.113.7")) == ["203.0.113.7"]


def test_cloud_network_is_not_used():
    assert own_addresses(fp_on("198.51.100.9")) == []


def test_unknown_netblock_is_not_used():
    assert own_addresses(fp_on("192.0.2.44")) == []
