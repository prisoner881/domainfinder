"""1.9.13: reverse-NS DNS checks retry lookup errors; one brand-protection
provider's regional entities count as one registrar in the client-site rule."""

from helpers import seed_fp

from domainfinder.verify import Scorer, SeedProfile


# --- the reverse-NS DNS check retries lookup errors -------------------------

import asyncio  # noqa: E402

from helpers import ZDP_NS  # noqa: E402
from test_sources import ctx_for  # noqa: E402

from domainfinder.dns import DnsAnswer  # noqa: E402
from domainfinder.sources.reverse_ns import same_ns_set  # noqa: E402


class FlakyResolver:
    """Answers each NS query with an error the first time."""

    def __init__(self):
        self.calls = {}

    async def query(self, name, rtype):
        n = self.calls[(name, rtype)] = self.calls.get((name, rtype), 0) + 1
        if rtype == "NS" and n == 1:
            return DnsAnswer("error", error="timeout")
        if rtype == "SOA":
            return DnsAnswer("ok", ["a1-1.akam.net. hostmaster.zdp.com. 1 3600 600 604800 300"])
        return DnsAnswer("ok", sorted(ZDP_NS)) if name.endswith("zdp.com") else DnsAnswer("nxdomain")


def test_lookup_errors_are_retried():
    ctx = ctx_for(resolver=FlakyResolver())
    got = asyncio.run(same_ns_set(ctx, ["alpha-zdp.com", "other.com"], pause=0))
    assert got == {"alpha-zdp.com"}


# --- one brand-protection provider's regional entities are one registrar ----

from domainfinder.data import load  # noqa: E402


def test_registrar_families():
    d = load()
    assert d.registrar_family("CSC Corporate Domains, Inc.") == "csc"
    assert d.registrar_family("Corporation Service Company (Aust) Pty Ltd") == "csc"
    assert d.registrar_family("Nom-iq Ltd. dba COM LAUDE") == "comlaude"
    assert d.registrar_family("NameCheap, Inc.") == ""


def test_client_rule_treats_a_provider_regional_entity_as_the_same_registrar():
    from helpers import cand, fp
    from domainfinder.models import CertInfo, RdapInfo
    from domainfinder.models import Classification as C
    seed = seed_fp()
    seed.rdap = RdapInfo(available=True, registrar="CSC Corporate Domains, Inc.", registrar_iana_id="299")
    s = Scorer(SeedProfile.build(seed, ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)
    d = fp("zdpcare.com.au", cert=CertInfo(fetched=True, has_scts=True, subject_org="Zyntara Data Processing, Inc.",
                                         sans=["zdpcare.com.au"]),
           rdap=RdapInfo(available=True, registrar="Corporation Service Company (Aust) Pty Ltd", registrar_iana_id=""))
    d.web.copyright_orgs = ["Zyntara Data Processing, Inc."]
    from helpers import web
    d.web = web("https://zdpcare.com.au/", copyright_orgs=["Zyntara Data Processing, Inc."])
    r = s.score(d, cand("zdpcare.com.au"), set())
    assert "runs for a client" not in " ".join(e.detail for e in r.evidence)
    assert r.classification is C.OWNED
