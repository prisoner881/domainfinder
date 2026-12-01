"""1.9.16: the registry's NS delegation is read for candidates it could
change, and "nameservers under the seed" counts whether the registry's
delegation or the zone's own NS set shows it."""

import asyncio

from helpers import cand, fp, seed_fp

from domainfinder.dns import DnsAnswer
from domainfinder.models import Classification as C
from domainfinder.pipeline import complete_delegations, needs_delegation
from domainfinder.verify import Scorer, SeedProfile, score_all

AKAMAI_SET = ["a1-1.akam.net", "a2-2.akam.net"]


def scorer():
    return Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def kinds(r):
    return {e.kind for e in r.evidence}


def test_delegation_to_seed_nameservers_counts_as_namespace():
    zone = fp("zdp.co.th", ns=AKAMAI_SET)
    before = scorer().score(zone, cand("zdp.co.th"), set())
    assert "namespace" not in kinds(before)
    zone.delegation_ns = ["ns3.zdp.com", "ns4.zdp.com"]
    after = scorer().score(zone, cand("zdp.co.th"), set())
    assert "namespace" in kinds(after)
    assert after.score > before.score


class _Resolver:
    def __init__(self, answers):
        self.answers, self.asked = answers, []

    async def delegation_ns(self, domain, parent):
        self.asked.append((domain, parent))
        recs = self.answers.get(domain)
        return DnsAnswer("ok", recs) if recs else DnsAnswer("error", error="no referral")


class _Collectors:
    def __init__(self, resolver):
        self.resolver = resolver


def test_complete_delegations_reads_registry_and_rescores():
    s = scorer()
    a = fp("zdp.co.th", ns=AKAMAI_SET)
    b = fp("unrelated-thing.com", ns=AKAMAI_SET)
    items = [(a, cand("zdp.co.th")), (b, cand("unrelated-thing.com"))]
    results = score_all(s, items)
    res = _Resolver({"zdp.co.th": ["ns3.zdp.com", "ns4.zdp.com"]})
    out = asyncio.run(complete_delegations(_Collectors(res), s, items, results))
    assert ("zdp.co.th", "co.th") in res.asked
    assert a.delegation_ns == ["ns3.zdp.com", "ns4.zdp.com"]
    r = {x.domain: x for x in out}
    assert "namespace" in kinds(r["zdp.co.th"])
    assert b.delegation_ns == []


def test_same_set_from_registry_is_not_stored():
    s = scorer()
    a = fp("zdp.co.th", ns=AKAMAI_SET)
    items = [(a, cand("zdp.co.th"))]
    results = score_all(s, items)
    out = asyncio.run(complete_delegations(_Collectors(_Resolver({"zdp.co.th": list(AKAMAI_SET)})), s, items, results))
    assert a.delegation_ns == [] and out is results


def test_owned_and_evidence_free_domains_are_not_queried():
    s = scorer()
    owned = fp("zdp-own.com", ns=["ns1.zdp.com", "ns2.zdp.com"], spf_includes=["_spf.zdp.com"],
               soa_rname="hostmaster.zdp.com")
    r = s.score(owned, cand("zdp-own.com"), set())
    assert r.classification is C.OWNED and not needs_delegation(r)
