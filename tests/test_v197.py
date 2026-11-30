"""1.9.7: fixes from the research-based audit (on 1.9.6).

* TLD-sweep registration checks retry DNS errors and report names they could
  not check, instead of counting them as unregistered (owned domains dropped
  out of runs at random).
* A domain guessed from an SEC subsidiary's name whose footer names that same
  subsidiary gets no copyright evidence: the name counted twice.
* GoDaddy's service domains are never candidates.
"""

from helpers import cand, fp, seed_fp, web
from test_sources import ctx_for

from domainfinder.dns import DnsAnswer
from domainfinder.sources.base import make_candidates
from domainfinder.sources.cctld import registered_names
from domainfinder.verify import Scorer, SeedProfile


class FlakyResolver:
    """zdp.ai errors twice then answers; zdp.io always errors; zdp.nz doesn't exist."""

    def __init__(self):
        self.calls = {}

    async def query(self, name, rtype):
        n = self.calls[(name, rtype)] = self.calls.get((name, rtype), 0) + 1
        if name == "zdp.ai":
            return DnsAnswer("error") if n <= 2 else DnsAnswer("ok", ["ns1.zdp.com"])
        if name == "zdp.io":
            return DnsAnswer("error")
        return DnsAnswer("nxdomain")


async def test_dns_errors_are_retried_and_reported():
    unchecked = []
    ctx = ctx_for(resolver=FlakyResolver())
    found = await registered_names(ctx, ["zdp.ai", "zdp.io", "zdp.nz"], pause=0, unchecked=unchecked)
    assert found == ["zdp.ai"]
    assert unchecked == ["zdp.io"]


def test_footer_naming_the_subsidiary_a_domain_was_guessed_from_is_not_evidence():
    names = ["Zyntara Data Processing, Inc.", "Northwind Granite Company, LLC"]
    s = Scorer(SeedProfile.build(seed_fp(), names, ["zdp"]), 70, 40,
               subsidiary_names={"northwindgranite.com": "Northwind Granite Company, LLC"})
    page = web("https://northwindgranite.com/", copyright_orgs=["Northwind Granite & Marble Inc"])
    r = s.score(fp("northwindgranite.com", web=page), cand("northwindgranite.com", "edgar"), set())
    assert "copyright_org" not in {e.kind for e in r.evidence}
    # The same footer on a domain found another way still counts.
    page2 = web("https://ngmarble.com/", copyright_orgs=["Northwind Granite & Marble Inc"])
    r2 = s.score(fp("ngmarble.com", web=page2), cand("ngmarble.com"), set())
    assert "copyright_org" in {e.kind for e in r2.evidence}


def test_godaddy_service_domains_are_never_candidates():
    got = make_candidates(["godaddy.com", "secureserver.net", "dev-godaddy.com", "zdp.ca"], "csp", "zdp.com")
    assert [c.domain for c in got] == ["zdp.ca"]
