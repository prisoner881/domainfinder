"""Free reverse-NS lookups: HackerTarget (no key, tiny quota) and ViewDNS (free key)."""

from __future__ import annotations

import logging

from ..data import load as load_data
from ..domains import registrable
from ..http import json_answer
from ..models import Candidate
from .base import Source, SourceContext, make_candidates

log = logging.getLogger(__name__)
TTL = 7 * 86400
# A nameserver host serving at least this many domains is shared DNS
# infrastructure (a DNS provider, possibly the seed's own DNS service).
SHARED_NS_COUNT = 200
# HackerTarget's free tier answers at most this many domains per query,
# alphabetically: a full list is a truncated one.
HT_CAP = 500


def pivot_hosts(ns: list[str], seed: str, limit: int = 3) -> tuple[list[str], str]:
    """NS hosts worth a reverse lookup, and how to combine their results.

    Hosts under the seed's own domain (or any non-shared domain) → union.
    Hosts from selectable managed-DNS pools (Akamai, NS1, ...) → intersection
    of several hosts, which approximates "same NS set". Mass providers → none.
    """
    data = load_data()
    own = [h for h in ns if not data.is_shared_dns(h) and not data.is_selectable_dns(h)]
    if own:
        # One host per nameserver domain: n2-a1.aka-ns.net and
        # ns1.p201.dns.oraclecloud.net, not three hosts of the same pool.
        picked, seen = [], set()
        for h in own:
            rd = registrable(h)
            if rd not in seen:
                seen.add(rd)
                picked.append(h)
        return picked[:limit], "union"
    sel = [h for h in ns if data.is_selectable_dns(h)]
    if len(sel) >= 2:
        return sel[:limit], "intersection"
    return [], ""


def combine(results: list[set[str]], how: str) -> set[str]:
    if not results:
        return set()
    if how == "intersection":
        out = set(results[0])
        for r in results[1:]:
            out &= r
        return out
    out = set()
    for r in results:
        out |= r
    return out



async def same_ns_set(ctx: SourceContext, domains: list[str], min_jaccard: float = 0.5,
                      concurrency: int = 20) -> set[str]:
    """The domains whose delegated NS set overlaps the seed's by at least
    `min_jaccard` (one NS query each, cached)."""
    import asyncio

    seed_ns = {h.lower().rstrip(".") for h in ctx.seed.ns}
    sem = asyncio.Semaphore(concurrency)

    async def check(d: str) -> str | None:
        async with sem:
            ans = await ctx.resolver.query(d, "NS")
        ns = {h.lower().rstrip(".") for h in ans.records}
        if ns and seed_ns and len(ns & seed_ns) / len(ns | seed_ns) >= min_jaccard:
            return d
        return None

    return {d for d in await asyncio.gather(*(check(d) for d in domains)) if d}


def hackertarget_error(body: str) -> bool:
    """HackerTarget reports quota and input errors as text with HTTP 200."""
    b = body.strip().lower()
    return b.startswith(("error", "api count")) or "quota" in b

class HackerTargetSource(Source):
    name = "hackertarget"
    description = "HackerTarget free reverse-NS (findshareddns); small daily quota"

    def enabled(self) -> bool:
        return self.settings.hackertarget

    def disabled_reason(self) -> str:
        return "turned off (DOMAINFINDER_HACKERTARGET=0 or --no-hackertarget)"

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        hosts, how = pivot_hosts(ctx.seed.ns, ctx.seed.domain)
        if not hosts:
            ctx.notes.append("hackertarget: seed NS is shared hosting; reverse NS skipped")
            return []
        results = []
        capped: list[tuple[str, str]] = []  # (host, last name returned) for lists cut at the free-tier cap
        for h in hosts:
            r = await ctx.http.get("https://api.hackertarget.com/findshareddns/", params={"q": h}, ttl=TTL, retries=1,
                                   valid=lambda resp: not hackertarget_error(resp.text))
            body = r.text.strip()
            if not r.ok or hackertarget_error(body):
                ctx.notes.append(f"hackertarget: {h}: {body[:80] or r.status}")
                break
            lines = [x.strip() for x in body.splitlines() if x.strip()]
            found = {d for d in (registrable(x) for x in lines) if d}
            if len(lines) >= HT_CAP:
                capped.append((h, lines[-1]))
            if how == "union" and len(found) >= SHARED_NS_COUNT:
                # Not the seed's own nameserver: a DNS service shared by many
                # unrelated domains. Don't pull them in; tell the scorer.
                ctx.shared_ns_domains.add(registrable(h) or h)
                ctx.notes.append(f"hackertarget: {h} serves {len(found)}+ domains: treated as shared DNS "
                                 f"infrastructure ({registrable(h)}), its domains not used as candidates")
                continue
            results.append(found)
        if capped:
            ctx.notes.append(
                "hackertarget: WARNING: the free tier returns at most "
                f"{HT_CAP} domains per nameserver, alphabetically; "
                + ", ".join(f"{h} stopped at {last}" for h, last in capped)
                + ". Domains later in the alphabet were not seen.")
        if how == "intersection" and capped:
            # Each list covers a different stretch of the alphabet, so their
            # intersection only covers the shortest one. Take every listed
            # domain instead and keep those whose own NS set matches the seed's
            # (the scorer's lowest bar), so other tenants of the pool drop out.
            pool = sorted(combine(results, "union") - {ctx.seed.domain})
            doms = await same_ns_set(ctx, pool)
            ctx.notes.append(f"hackertarget: {len(doms)} of {len(pool)} listed domains have the seed's NS set "
                             f"(lists capped, checked by DNS)")
        else:
            doms = combine(results, how)
            ctx.notes.append(f"hackertarget: {len(doms)} domains share NS ({how} of {len(results)} host(s))")
        return make_candidates(sorted(doms), self.name, ctx.seed.domain, f"shares NS ({how})")


class ViewDnsSource(Source):
    name = "viewdns"
    description = "ViewDNS reverse NS / reverse MX (free API key)"

    def enabled(self) -> bool:
        return bool(self.settings.viewdns_key)

    def disabled_reason(self) -> str:
        return "set VIEWDNS_API_KEY"

    async def _query(self, ctx: SourceContext, endpoint: str, param: str, value: str) -> set[str] | None:
        r = await ctx.http.get(
            f"https://api.viewdns.info/{endpoint}/",
            params={param: value, "apikey": self.settings.viewdns_key, "output": "json"},
            ttl=TTL,
            retries=1,
            valid=lambda resp: json_answer(resp, "response"),
        )
        if not r.ok:
            return None
        try:
            resp = r.json().get("response", {})
        except (ValueError, AttributeError):
            return None
        rows = resp.get("domains") or []
        out = set()
        for row in rows:
            name = row.get("domain") if isinstance(row, dict) else row
            rd = registrable(str(name or ""))
            if rd:
                out.add(rd)
        return out

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        found: dict[str, Candidate] = {}
        hosts, how = pivot_hosts(ctx.seed.ns, ctx.seed.domain)
        res = [r for r in [await self._query(ctx, "reversens", "ns", h) for h in hosts] if r is not None]
        for c in make_candidates(sorted(combine(res, how)), self.name, ctx.seed.domain, f"shares NS ({how})"):
            found[c.domain] = c
        data = load_data()
        mx = [h for h in ctx.seed.mx if not data.is_shared_mail(h) or ctx.seed.mail_tenants]
        for h in mx[:2]:
            r = await self._query(ctx, "reversemx", "mx", h)
            for c in make_candidates(sorted(r or ()), self.name, ctx.seed.domain, f"shares MX {h}"):
                found.setdefault(c.domain, c)
        return list(found.values())
