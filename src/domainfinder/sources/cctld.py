"""TLD sweeps: the brand label across country-code and generic TLDs."""

from __future__ import annotations

import asyncio

from ..data import load as load_data
from ..domains import suffix
from ..models import Candidate
from ..orgnames import normalize
from .base import Source, SourceContext

IANA_TLDS = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
IANA_TTL = 7 * 86400
MAX_ORG_NAMES = 20


def permutations(labels: list[str], seed: str, suffixes: list[str]) -> list[str]:
    seed_sfx = suffix(seed)
    out: list[str] = []
    for lab in labels:
        for s in suffixes:
            d = f"{lab}.{s}"
            if d != seed and not (lab == seed.split(".")[0] and s == seed_sfx) and d not in out:
                out.append(d)
    return out


async def registered_names(ctx: SourceContext, names: list[str], parallel: int = 16, attempts: int = 3,
                           pause: float = 2.0, unchecked: list[str] | None = None) -> list[str]:
    """Cheap existence check: NS, then SOA. Only registered names get verified.

    A DNS error is not an answer: a name whose lookups fail is asked again
    (up to `attempts` times, a pause apart) instead of being taken as
    unregistered, and names that never answered are added to `unchecked`."""
    sem = asyncio.Semaphore(parallel)
    found: list[str] = []

    async def once(d: str) -> str:
        """'yes', 'no' or 'error'."""
        async with sem:
            ns = await ctx.resolver.query(d, "NS")
            if ns.status == "ok":
                return "yes"
            if ns.status in ("nodata", "error"):
                soa = await ctx.resolver.query(d, "SOA")
                if soa.status == "ok":
                    return "yes"
                if "error" in (ns.status, soa.status) and soa.status != "nxdomain" and ns.status != "nxdomain":
                    return "error"
            return "no"

    async def check(d: str):
        for i in range(attempts):
            got = await once(d)
            if got == "yes":
                found.append(d)
                return
            if got == "no":
                return
            if i + 1 < attempts:
                await asyncio.sleep(pause)
        errored.append(d)

    errored: list[str] = []
    await asyncio.gather(*(check(d) for d in names))
    # A name whose own nameservers never answer (lame or slow) is still
    # registered when the registry delegates it: ask the registry directly.
    deleg = getattr(ctx.resolver, "delegation_ns", None)
    for d in list(errored):
        ok = False
        if deleg is not None:
            try:
                ok = (await deleg(d, suffix(d))).status == "ok"
            except Exception:  # noqa: BLE001 - an extra check never stops a run
                ok = False
        if ok:
            found.append(d)
        elif unchecked is not None:
            unchecked.append(d)
    return sorted(found)


class _TldSweep(Source):
    async def suffixes(self, ctx: SourceContext) -> list[str]:
        raise NotImplementedError

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        names = permutations(ctx.brand_labels, ctx.seed.domain, await self.suffixes(ctx))
        unchecked: list[str] = []
        found = await registered_names(ctx, names, unchecked=unchecked)
        note = f"{self.name}: {len(found)} of {len(names)} permutations are registered"
        if unchecked:
            note += (f"; {len(unchecked)} could not be checked (DNS errors after retries): "
                     f"{', '.join(sorted(unchecked)[:10])}{' …' if len(unchecked) > 10 else ''}")
        ctx.notes.append(note)
        return [Candidate(domain=d, sources={self.name: f"brand label .{d.split('.', 1)[1]}"}) for d in found]


class CcTldSource(_TldSweep):
    name = "cctld"
    description = "brand label across common ccTLDs (existence check via NS/SOA)"

    async def suffixes(self, ctx: SourceContext) -> list[str]:
        return list(load_data().cctlds)


class GTldSource(_TldSweep):
    name = "gtld"
    description = "brand label across common generic TLDs (.net, .org, .info, .io, ...); --all-tlds: every TLD"

    async def suffixes(self, ctx: SourceContext) -> list[str]:
        data = load_data()
        covered = set(data.cctlds)
        if self.settings.all_tlds:
            tlds = await iana_tlds(ctx)
            if tlds:
                return [t for t in tlds if t not in covered]
            ctx.notes.append("gtld: IANA TLD list unavailable; using the common generic TLDs")
        return [t for t in data.gtlds if t not in covered]


def name_guesses(org_names: list[str], seed: str) -> list[str]:
    """The organization's full names as .com domains, run together and
    hyphenated: 'Zyntara Data Processing, Inc.' → zyntaradataprocessing.com,
    zyntara-data-processing.com. One-word names are the brand sweeps' job."""
    out: list[str] = []
    for name in org_names:
        toks = normalize(name).split()
        for words in (toks, [t for t in toks if t != "and"]):
            if not 2 <= len(words) <= 5:
                continue
            for lab in ("".join(words), "-".join(words)):
                d = f"{lab}.com"
                if 6 <= len(lab) <= 40 and d != seed and d not in out:
                    out.append(d)
    return out


class OrgNameSource(Source):
    name = "org-name"
    description = "the organization's full names as .com domains, run together and hyphenated"

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        names = name_guesses(ctx.org_names[:MAX_ORG_NAMES], ctx.seed.domain)
        found = await registered_names(ctx, names)
        ctx.notes.append(f"org-name: {len(found)} of {len(names)} spellings of the organization's names are registered")
        return [Candidate(domain=d, sources={self.name: "the organization's name"}) for d in found]


async def iana_tlds(ctx: SourceContext) -> list[str]:
    """Every delegated TLD, from IANA's list (fetched, cached for a week)."""
    r = await ctx.http.get(IANA_TLDS, ttl=IANA_TTL)
    if not r.ok:
        return []
    return [ln.strip().lower() for ln in r.text.splitlines() if ln.strip() and not ln.startswith("#")]
