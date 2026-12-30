"""Free reverse-NS lookups: HackerTarget (no key, tiny quota) and ViewDNS (free key)."""

from __future__ import annotations

import ipaddress
import logging
import re

from ..data import load as load_data
from ..domains import registrable
from ..http import json_answer
from ..models import Candidate
from ..provider import CURRENT as PROVIDER
from ..orgnames import any_match
from .base import Source, SourceContext, make_candidates

log = logging.getLogger(__name__)
TTL = 7 * 86400
# A nameserver host serving at least this many domains is shared DNS
# infrastructure (a DNS provider, possibly the seed's own DNS service).
SHARED_NS_COUNT = 200
# A capped list whose answered domains carry the seed's NS set at least this
# often (with at least this many answers) is a managed-DNS pool too.
POOL_SHARE = 0.05
POOL_MIN_ANSWERED = 40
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



async def ns_registered_to_org(ctx: SourceContext, ns_domain: str) -> bool:
    """The nameservers' own domain is registered to the seed's organization."""
    from ..orgnames import any_match

    if not ns_domain or ctx.collectors is None or getattr(ctx.collectors, "rdap", None) is None:
        return False
    # Not for a seed that sells DNS (its own DNS domain serves its customers),
    # nor for a known DNS service.
    prov = PROVIDER.get()
    if prov is not None and prov.active:
        return False
    from ..data import load as load_data

    data = load_data()
    if data.is_shared_dns(ns_domain) or data.is_selectable_dns(ns_domain):
        return False
    try:
        rdap = ctx.collectors.rdap
        info = await rdap.domain(ns_domain)
        if not info.registrant_org and ns_domain in rdap.deferred():
            await rdap.fetch_deferred({ns_domain})  # thin registries: the registrar holds the registrant
    except Exception:  # noqa: BLE001 - a second opinion never breaks the source
        return False
    return bool(info.registrant_org and any_match(info.registrant_org, ctx.org_names))


async def same_ns_set(ctx: SourceContext, domains: list[str], min_jaccard: float = 0.5,
                      concurrency: int = 20, attempts: int = 3, pause: float = 2.0,
                      stats: dict | None = None) -> set[str]:
    """The domains whose delegated NS set overlaps the seed's by at least
    `min_jaccard`, and whose zone names the same administrator as the seed's
    (SOA contact under the same domain). A managed-DNS pool can hand one
    nameserver set to many unrelated customers; their zones name their own
    administrators. One NS and one SOA query each, cached."""
    import asyncio

    from ..collectors.dnsinfo import rname_domain

    seed_ns = {h.lower().rstrip(".") for h in ctx.seed.ns}
    seed_admin = rname_domain((ctx.seed.soa_rname or "").lower().rstrip("."), ctx.seed.domain)
    sem = asyncio.Semaphore(concurrency)

    async def ask(d: str, rtype: str):
        # A lookup error (timeout, SERVFAIL) is not an answer: retried, as in
        # the TLD sweep, so a transient failure does not silently drop a domain.
        ans = None
        for attempt in range(attempts):
            if attempt:
                await asyncio.sleep(pause)
            async with sem:
                ans = await ctx.resolver.query(d, rtype)
            if ans.status != "error":
                break
        return ans

    # The seed's registry delegation and its zone can list different sets:
    # either of the seed's sets counts.
    seed_sets = [x for x in (seed_ns, {h.lower().rstrip(".") for h in (ctx.seed.delegation_ns or [])}) if x]

    def passes(ns: set[str]) -> bool:
        return bool(ns) and any(len(ns & ss) / len(ns | ss) >= min_jaccard for ss in seed_sets)

    async def other_sides(d: str, ns: set[str]) -> list[set[str]]:
        """The zone's own set and the registry's delegation: a resolver
        returns whichever it cached last, and the two can differ."""
        out: list[set[str]] = []
        resolver = ctx.resolver
        try:
            if hasattr(resolver, "authoritative_ns"):
                a = await resolver.authoritative_ns(d, sorted(ns))
                if a.status == "ok" and a.records:
                    out.append({h.lower().rstrip(".") for h in a.records})
            if hasattr(resolver, "delegation_ns"):
                from ..domains import suffix
                parent = suffix(d)
                if parent:
                    b = await resolver.delegation_ns(d, parent)
                    if b.status == "ok" and b.records:
                        out.append({h.lower().rstrip(".") for h in b.records})
        except Exception:  # noqa: BLE001 - a second opinion never drops a domain
            pass
        return out

    async def check(d: str) -> str | None:
        ans = await ask(d, "NS")
        if stats is not None and ans.status != "error":
            stats["answered"] = stats.get("answered", 0) + 1
        ns = {h.lower().rstrip(".") for h in ans.records}
        prov = PROVIDER.get()
        if ns and all(registrable(h) == ctx.seed.domain for h in ns) and not (prov and prov.active):
            # Delegated to nameservers under the seed's own domain (the
            # registry's side, while its zone names the seed's DNS provider):
            # the organization's own DNS. A candidate; the scorer weighs it.
            return d
        if not passes(ns):
            if not (ns and any(ns & ss for ss in seed_sets)):
                return None
            # Partly matching: only a zone naming the seed's administrator is
            # worth reading from the other side (one SOA query rules out the
            # pool's other tenants first).
            if seed_admin:
                soa = await ask(d, "SOA")
                parts = (soa.records[0].split() if soa.records else [])
                if len(parts) > 1 and rname_domain(parts[1].lower().rstrip("."), d) != seed_admin:
                    return None  # another administrator named; no SOA record is no answer
            if stats is not None:
                stats["reread"] = stats.get("reread", 0) + 1
            if not any(passes(x) for x in await other_sides(d, ns)):
                return None
        if seed_admin:
            soa = await ask(d, "SOA")
            parts = (soa.records[0].split() if soa.records else [])
            if soa.status == "error" or len(parts) < 2:
                # No answer, or an answer without an SOA record, is not another
                # administrator: keep the candidate (the scorer checks it
                # again) rather than drop it unseen.
                if stats is not None:
                    stats["soa_unanswered"] = stats.get("soa_unanswered", 0) + 1
                return d
            admin = rname_domain(parts[1].lower().rstrip("."), d) if len(parts) > 1 else None
            if admin != seed_admin:
                return None
        return d

    return {d for d in await asyncio.gather(*(check(d) for d in domains)) if d}


def provider_admin(ctx: SourceContext) -> bool:
    """The seed's SOA contact is its DNS provider's default (under the
    nameservers' own domain, or a DNS provider's), not the organization's."""
    from ..collectors.dnsinfo import rname_domain

    admin = rname_domain((ctx.seed.soa_rname or "").lower().rstrip("."), ctx.seed.domain)
    if not admin or admin == ctx.seed.domain:
        return False
    data = load_data()
    return admin in {registrable(h) for h in ctx.seed.ns} or data.is_shared_dns(admin) or data.is_selectable_dns(admin)


def hackertarget_error(body: str) -> bool:
    """HackerTarget reports quota and input errors as text with HTTP 200."""
    b = body.strip().lower()
    return b.startswith(("error", "api count")) or "quota" in b


def hackertarget_quota(body: str) -> bool:
    """The daily quota is spent: no further query can be answered today. Any
    other failure (an input HackerTarget refuses, such as one nameserver host's
    name, or no cached answer in a cache-only run) concerns that query alone."""
    b = body.strip().lower()
    return b.startswith("api count") or "quota" in b

class HackerTargetSource(Source):
    name = "hackertarget"
    description = "HackerTarget free reverse-NS (findshareddns); small daily quota"

    def enabled(self) -> bool:
        return self.settings.hackertarget

    def disabled_reason(self) -> str:
        return "turned off (DOMAINFINDER_HACKERTARGET=0 or --no-hackertarget)"

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        hosts, how = pivot_hosts(ctx.seed.ns, ctx.seed.domain)
        if how == "union":
            # The registry and the zone can list different servers (four at
            # the registry, a pair in each zone copy), and HackerTarget's list
            # for one pair can be short: one host of the other set as well.
            other, _ = pivot_hosts([h for h in (ctx.seed.delegation_ns or []) if h not in ctx.seed.ns],
                                   ctx.seed.domain, limit=1)
            hosts += [h for h in other if h not in hosts]
        if not hosts:
            ctx.notes.append("hackertarget: seed NS is shared hosting; reverse NS skipped")
            return []
        results = []
        capped: list[tuple[str, str]] = []  # (host, last name returned) for lists cut at the free-tier cap
        for h in hosts:
            r = await ht_get(ctx.http, h)
            body = r.text.strip()
            if not r.ok or hackertarget_error(body):
                ctx.notes.append(f"hackertarget: {h}: {body[:80] or r.status}")
                if how == "union" and not hackertarget_quota(body):
                    # One host's list is missing; the others still count. (An
                    # intersection of fewer lists would let a pool's other
                    # tenants through, so that case still stops.)
                    continue
                break
            lines = [x.strip() for x in body.splitlines() if x.strip()]
            found = {d for d in (registrable(x) for x in lines) if d}
            if len(lines) >= HT_CAP:
                capped.append((h, lines[-1]))
            # a.ns.zdp.com, or a nameserver in a network registered to the seed's
            # organization: the seed's own DNS, never a provider's, however many
            # domains it serves (a company's own registrations).
            # Nor one under a sibling domain carrying the organization's brand
            # (zdpdns.com, zdp.net, zynt.com for zyntara.com).
            own_ns = (registrable(h) == ctx.seed.domain or brand_ns(ctx, registrable(h) or "")
                      or await ns_on_own_network(ctx, h))
            if not own_ns and how == "union" and len(found) >= SHARED_NS_COUNT:
                # A DNS domain registered to the organization itself is its own
                # DNS, however many zones it serves (pgrdns.com for "PGR").
                own_ns = await ns_registered_to_org(ctx, registrable(h) or "")
            if how == "union" and len(found) >= SHARED_NS_COUNT and not own_ns:
                # Not the seed's own nameserver: a DNS service shared by many
                # unrelated domains. Don't pull them in; tell the scorer.
                ctx.shared_ns_domains.add(registrable(h) or h)
                ctx.shared_ns_lists.setdefault(registrable(h) or h, (h, found))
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
            stats: dict = {}
            doms = await same_ns_set(ctx, pool, stats=stats)
            answered = stats.get("answered", 0)
            ctx.notes.append(f"hackertarget: {len(doms)} of {len(pool)} listed domains have the seed's NS set "
                             f"and zone administrator (lists capped, checked by DNS; {answered} answered"
                             + (f"; {stats['soa_unanswered']} kept although their SOA got no answer"
                                if stats.get("soa_unanswered") else "")
                             + (f"; {stats['reread']} partly matching set(s) re-read from the zone and the registry"
                                if stats.get("reread") else "") + ")")
            # The lists are capped, so the count is a lower bound; and a
            # lookup that fails is not a non-match. A large share of the
            # domains that did answer carrying the seed's very set is as
            # telling as the absolute count.
            share = len(doms) / answered if answered else 0.0
            pooled = len(doms) >= SHARED_NS_COUNT or (answered >= POOL_MIN_ANSWERED and share >= POOL_SHARE)
            if pooled and provider_admin(ctx):
                # The zone administrator is the DNS provider's default, so it
                # does not tell customers apart, and hundreds of domains carry
                # the very same set: the provider hands this set to all of
                # them. Not the organization's own registrations.
                ctx.ns_set_pooled = True
                ctx.notes.append(f"hackertarget: the seed's whole NS set and its provider-default zone administrator "
                                 f"are shared by {len(doms)}+ domains: a managed-DNS pool; its domains are not "
                                 f"used as candidates and a matching NS set is not evidence")
                doms = set()
        else:
            doms = combine(results, how)
            ctx.notes.append(f"hackertarget: {len(doms)} domains share NS ({how} of {len(results)} host(s))")
        return make_candidates(sorted(doms), self.name, ctx.seed.domain, f"shares NS ({how})")


# Content-delivery and web-protection networks: an address there fronts many
# unrelated customers, so a reverse-IP lookup says nothing (and costs quota).
CDN_NETBLOCK = re.compile(r"cloudflare|akamai|fastly|sucuri|incapsula|imperva|amazon-cf|cloudfront|edgecast|"
                          r"stackpath|limelight|edgio|azurefd|google.*cdn", re.I)
# A reverse-IP answer this long means shared hosting, not the seed's own server.
SHARED_IP_COUNT = 50
REVERSE_IP_MAX_ADDRESSES = 4  # a round-robin pair of web servers can each hold half the sites


def brand_ns(ctx: SourceContext, domain: str) -> bool:
    """A nameserver domain named for the seed's brand: zdpdns.com or zdp.net
    for zdp.com, zynt.com for zyntara.com. Not for a seed that is itself a
    DNS, cloud or hosting provider: its service's domains carry its brand too,
    and serve its customers."""
    prov = PROVIDER.get()
    if not domain or (prov is not None and prov.active):
        return False
    lab = domain.split(".")[0].lower()
    return any(len(b) >= 3 and lab.startswith(b) or len(lab) >= 4 and b.startswith(lab)
               for b in (x.lower() for x in ctx.brand_labels) if b)


async def ns_on_own_network(ctx: SourceContext, host: str) -> bool:
    """The nameserver's address is in a netblock registered to the seed's
    organization (by name, or the organization of the seed's own non-shared
    netblock): self-hosted DNS. CDN, cloud and hosting networks never count."""
    data = load_data()
    own_orgs = [n.org for n in ctx.seed.netblocks
                if n.org and not data.is_shared_hosting_net(n) and not CDN_NETBLOCK.search(f"{n.name} {n.org}")]
    names = list(ctx.org_names) + own_orgs
    if not names:
        return False
    try:
        ans = await ctx.resolver.query(host, "A")
        for ip in [r for r in ans.records if r.count(".") == 3][:2]:
            nb = await ctx.collectors.rdap.ip(ip)
            if nb is None or not nb.org or data.is_shared_hosting_net(nb) \
                    or CDN_NETBLOCK.search(f"{nb.name} {nb.org}"):
                continue
            if any_match(nb.org, names):
                return True
    except Exception as e:  # a lookup problem leaves the old behaviour
        log.debug("own-network check for %s failed: %s", host, e)
    return False


def own_addresses(fp, limit: int = 2, orgs=()) -> list[str]:
    """A domain's IPv4 addresses worth a reverse-IP lookup: in a netblock
    registered to an organization of its own, not to a CDN, cloud or hosting
    provider (their addresses front unrelated customers and rotate). An
    address whose netblock is unknown is not used. A network named after a
    carrier but registered to the organization itself (`orgs`) is a block
    the carrier reassigned to it: its own."""
    data = load_data()
    out = []
    for ip in fp.a:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        nb = next((n for n in fp.netblocks if n.cidr and _contains(n.cidr, addr)), None)
        if nb is None or CDN_NETBLOCK.search(f"{nb.name} {nb.org}"):
            continue
        if data.is_shared_hosting_net(nb) and not (
                orgs and nb.org and not data.is_shared_hosting_org(nb.org) and any_match(nb.org, orgs)):
            continue
        out.append(ip)
    return out[:limit]


def organization_addresses(fp, orgs) -> set[str]:
    """The domain's IPv4 addresses in a network registered to the organization
    itself (`orgs`, its names), not to a hosting, cloud or CDN provider."""
    data = load_data()
    out = set()
    for ip in own_addresses(fp, limit=len(fp.a), orgs=orgs):
        addr = ipaddress.ip_address(ip)
        nb = next(n for n in fp.netblocks if n.cidr and _contains(n.cidr, addr))
        if nb.org and any_match(nb.org, orgs) and not data.is_shared_hosting_org(nb.org):
            out.add(ip)
    return out


async def reverse_ip(http, ips: list[str], notes: list[str], label: str = "hackertarget-ip",
                     own: set[str] = frozenset(), useful: int = 0) -> dict[str, str]:
    """Registrable domains HackerTarget lists on each address ({domain: ip}),
    leaving out addresses that serve SHARED_IP_COUNT or more domains, unless
    the address is in the organization's own network (`own`): a company puts
    hundreds of its registrations on one redirect server. With `useful`, stops
    once that many addresses were used: a shared one found on the way does
    not take the place of the next."""
    out: dict[str, str] = {}
    used = 0
    for ip in ips:
        if useful and used >= useful:
            break
        r = await http.get("https://api.hackertarget.com/reverseiplookup/", params={"q": ip}, ttl=TTL,
                           retries=1, valid=lambda resp: not hackertarget_error(resp.text))
        body = r.text.strip()
        if body.lower().startswith("no dns a records"):
            continue
        if not r.ok or hackertarget_error(body):
            notes.append(f"{label}: {ip}: {body[:80] or r.status}")
            if hackertarget_quota(body):
                break
            continue
        found = {d for d in (registrable(x.strip()) for x in body.splitlines()) if d}
        if len(found) >= SHARED_IP_COUNT and ip in own:
            notes.append(f"{label}: {ip} hosts {len(found)}+ domains, in the organization's own network: used")
        elif len(found) >= SHARED_IP_COUNT:
            notes.append(f"{label}: {ip} hosts {len(found)}+ domains: shared hosting, not used")
            continue
        used += 1
        for d in found:
            out.setdefault(d, ip)
    return out


# The organization's own nameservers serve its own zones; a host that serves
# more than this is a DNS service for others.
OWN_NS_MAX = 100
OWN_NS_MAX_HOSTS = 3  # nameserver domains asked (one host each: ns1 and ns2 serve the same zones)


async def ht_get(http, host: str, pause: float = 10.0):
    """HackerTarget's list for one nameserver; a "temporarily unavailable"
    answer is asked once more after a pause."""
    import asyncio

    url = "https://api.hackertarget.com/findshareddns/"
    r = await http.get(url, params={"q": host}, ttl=TTL, retries=1, valid=lambda resp: not hackertarget_error(resp.text))
    if "temporarily unavailable" in (r.text or "").lower():
        await asyncio.sleep(pause)
        r = await http.get(url, params={"q": host}, ttl=TTL, retries=1,
                           valid=lambda resp: not hackertarget_error(resp.text))
    return r


async def reverse_ns(http, hosts: list[str], notes: list[str], label: str = "hackertarget-ns",
                     max_ok: int = 0, own_domain: str = "", own_ns_domains: set[str] = frozenset()) -> dict[str, str]:
    """Registrable domains HackerTarget lists as delegated to each host
    ({domain: host}), leaving out hosts that serve OWN_NS_MAX or more. With
    `max_ok`, stops after that many hosts gave a usable list: a host that
    errors or is a DNS service does not use up a place."""
    out: dict[str, str] = {}
    ok = 0
    asked: list[str] = []
    done: set[str] = set()  # nameserver domains that gave a usable list (one host each)
    for h in hosts:
        if max_ok and ok >= max_ok:
            break
        if (registrable(h) or h) in done:
            continue
        asked.append(h)
        r = await ht_get(http, h)
        body = r.text.strip()
        if not r.ok or hackertarget_error(body):
            notes.append(f"{label}: {h}: {body[:80] or r.status}")
            if hackertarget_quota(body):
                break
            continue
        lines = [x.strip() for x in body.splitlines() if x.strip()]
        if len(lines) >= HT_CAP:
            notes.append(f"{label}: {h} answered with the free tier's {HT_CAP} rows, alphabetically up to {lines[-1]}: later names were not seen")
        found = {d for d in (registrable(x) for x in lines) if d}
        if len(found) >= OWN_NS_MAX and (own_domain and registrable(h) == own_domain
                                         or registrable(h) in own_ns_domains):
            # A nameserver under the seed's own domain, or under the domain
            # the seed itself delegates to, is the organization's own DNS,
            # however many of its registrations it serves.
            notes.append(f"{label}: {h} serves {len(found)}+ domains, the organization's own DNS: used")
        elif len(found) >= OWN_NS_MAX:
            notes.append(f"{label}: {h} serves {len(found)}+ domains: a DNS service, not used")
            continue
        if not found:
            # An empty list ("No DNS server records found"): nothing to use,
            # so the place goes to the next host.
            continue
        ok += 1
        done.add(registrable(h) or h)
        for d in found:
            out.setdefault(d, h)
    left = [h for h in hosts if h not in asked and (registrable(h) or h) not in done]
    if max_ok and ok >= max_ok and left:
        notes.append(f"{label}: stopped after {max_ok} usable nameserver domain(s); not asked: {', '.join(left[:6])}")
    reverse_ns.asked = asked
    return out


def _contains(cidrs: str, addr) -> bool:
    for c in cidrs.replace(",", " ").split():
        try:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


class HackerTargetReverseIpSource(Source):
    name = "hackertarget-ip"
    description = "HackerTarget free reverse-IP on the seed's own (non-CDN) web addresses; shares the small quota"

    def enabled(self) -> bool:
        return self.settings.hackertarget

    def disabled_reason(self) -> str:
        return "turned off (DOMAINFINDER_HACKERTARGET=0 or --no-hackertarget)"

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        ips = own_addresses(ctx.seed)
        if not ips:
            ctx.notes.append("hackertarget-ip: the seed's web addresses are not in a network of its own "
                             "(CDN, cloud, hosting or unknown); reverse IP skipped")
            return []
        ctx.reverse_ip_done.update(ips)
        provider = PROVIDER.get()
        own = set() if provider and provider.active else organization_addresses(ctx.seed, list(ctx.org_names))
        doms = set(await reverse_ip(ctx.http, ips, ctx.notes, own=own))
        doms.discard(ctx.seed.domain)
        ctx.notes.append(f"hackertarget-ip: {len(doms)} other domains on the seed's address(es) {', '.join(ips)}")
        return make_candidates(sorted(doms), self.name, ctx.seed.domain, "hosted on the seed's IP address")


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
