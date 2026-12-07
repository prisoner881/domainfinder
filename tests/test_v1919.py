"""1.9.19: fixes from the NAICS expansion (on 1.9.18).

* A name whose own nameservers never answer is still registered when the
  registry delegates it (TLD sweeps and SEC subsidiary guesses).
* Constellix's default nameservers are a shared provider set.
"""

from test_sources import ctx_for

from domainfinder.data import load
from domainfinder.dns import DnsAnswer
from domainfinder.sources.cctld import registered_names


class LameResolver:
    """zdp-lame.com: its own nameservers time out, the registry delegates it.
    zdp-gone.com: times out and the registry has no delegation.
    zdp-none.com: does not exist."""

    def __init__(self):
        self.deleg = []

    async def query(self, name, rtype):
        if name in ("zdp-lame.com", "zdp-gone.com"):
            return DnsAnswer("error", error="timeout")
        return DnsAnswer("nxdomain")

    async def delegation_ns(self, domain, parent):
        self.deleg.append((domain, parent))
        if domain == "zdp-lame.com":
            return DnsAnswer("ok", ["ns1.zdp-host.com", "ns2.zdp-host.com"])
        return DnsAnswer("error", error="NXDOMAIN")


async def test_lame_zone_delegated_by_the_registry_is_registered():
    r = LameResolver()
    unchecked = []
    found = await registered_names(ctx_for(resolver=r), ["zdp-lame.com", "zdp-gone.com", "zdp-none.com"],
                                   pause=0, unchecked=unchecked)
    assert found == ["zdp-lame.com"]
    assert unchecked == ["zdp-gone.com"]
    # Only names whose lookups failed go to the registry; an NXDOMAIN is an answer.
    assert sorted(d for d, _ in r.deleg) == ["zdp-gone.com", "zdp-lame.com"]
    assert ("zdp-lame.com", "com") in r.deleg


def test_constellix_default_nameservers_are_shared():
    data = load()
    for host in ("ns11.constellix.com", "ns41.constellix.net"):
        assert data.is_shared_dns(host)


def _scorer(**kw):
    from domainfinder.verify import Scorer, SeedProfile
    from helpers import seed_fp
    return Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40, **kw)


def test_registered_name_missing_from_dns_is_judged_on_its_registration():
    from helpers import cand, fp, rdap
    from domainfinder.models import Classification as C
    held = fp("zdpdataworks.com", not_in_dns=True,
              rdap=rdap(org="Zyntara Data Processing, Inc."))
    r = _scorer().score(held, cand("zdpdataworks.com"), set())
    assert r.classification is C.OWNED
    assert "not_in_dns" in {e.kind for e in r.evidence}
    other = fp("zdpblog.com", not_in_dns=True, rdap=rdap(org="Someone Else LLC", registrar="GoDaddy", iana="146"))
    assert _scorer().score(other, cand("zdpblog.com"), set()).classification is C.REJECTED


async def test_nxdomain_with_a_registry_record_is_registered():
    from domainfinder.fingerprint import Collectors, fingerprint
    from domainfinder.models import RdapInfo

    class Nx:
        async def query(self, name, rtype):
            return DnsAnswer("nxdomain")

    class Rdap:
        async def domain(self, d):
            return RdapInfo(available=d == "zdpdataworks.com", registrar="CSC Corporate Domains, Inc.")

    c = Collectors(http=None, resolver=Nx(), rdap=Rdap())
    held = await fingerprint("zdpdataworks.com", c)
    assert held.registered is True and held.not_in_dns
    gone = await fingerprint("zdp-none.com", c)
    assert gone.registered is False and not gone.not_in_dns


def test_ct_certificate_expired_within_the_window_says_so():
    from helpers import cand, fp
    from domainfinder.sources.base import CtOrgHit
    from helpers import ZDP_NS
    ct = {"zdptax.com": CtOrgHit(org="Zyntara Data Processing, Inc.", count=2, latest_not_after="2020-01-01",
                                 current=True)}
    r = _scorer(ct_org_domains=ct).score(fp("zdptax.com", ns=sorted(ZDP_NS)), cand("zdptax.com"), set())
    e = next(e for e in r.evidence if e.kind == "ct_org_current")
    assert "recently expired certificate" in e.detail and "expired 2020-01-01" in e.detail
