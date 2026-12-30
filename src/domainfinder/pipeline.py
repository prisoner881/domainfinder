"""Orchestration: fingerprint the seed → gather candidates → verify → classify."""

from __future__ import annotations

import asyncio
from collections import Counter
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from .cache import CACHE_FILE, Cache
from .collectors.gleif import country_code, prefer_named_parent, seed_family
from .collectors.rdap import RdapClient
from .config import Settings
from .dns import Resolver
from .domains import label, registrable, suffix, url_host
from .collectors.web import chain_domains, own_page
from .fingerprint import Collectors, fingerprint
from .entra import domain_tenant
from .http import Http
from .models import Candidate, Classification, Evidence, Fingerprint, Result, Strength
from .orgnames import any_match as any_match_name
from .orgnames import brand_fit, is_meaningful, normalize, same_org
from .provider import CURRENT as PROVIDER
from .provider import detect as provider_detect
from .rootcheck import RootCheck, check_root
from .sources import ALL_SOURCES, Source, SourceContext
from .sources.crtsh import collect_org_hits, crtsh_json, seed_org_from_ct
from .verify import Scorer, SeedProfile, channel_of, infra_channels, plausible_org_for_label, score_all

log = logging.getLogger(__name__)

# When there are more candidates than --max-candidates, verify these first.
SOURCE_PRIORITY = ["root-check", "manual", "import", "whoisxml", "domaintools", "crtsh-org", "wikidata", "seed-links", "cctld", "gtld", "org-name", "crtsh-san", "hackertarget", "viewdns", "securitytrails", "edgar"]


@dataclass
class RunReport:
    seed: str
    seed_fingerprint: Fingerprint
    org_names: list[str]
    brand_labels: list[str]
    sources_used: list[str]
    sources_disabled: dict[str, str]
    notes: list[str]
    results: list[Result]
    candidates_total: int
    candidates_verified: int
    http_stats: dict[str, int] = field(default_factory=dict)
    root_check: RootCheck | None = None
    gleif: dict | None = None  # the seed's legal entity, subsidiaries count, parents (GLEIF)

    def parent_warning(self) -> str:
        """Set when GLEIF says the seed's organization is itself a subsidiary."""
        g = self.gleif or {}
        p = g.get("ultimate_parent") or g.get("direct_parent")
        if not p:
            return ""
        e = g["entity"]
        direct = g.get("direct_parent")
        via = (f" (directly owned by {direct['legal_name']})"
               if direct and g.get("ultimate_parent") and direct["lei"] != g["ultimate_parent"]["lei"] else "")
        return (f"{e['legal_name']}, the organization behind {self.seed}, is a subsidiary of {p['legal_name']} "
                f"({p['country'] or 'country unknown'}, LEI {p['lei']}){via} according to GLEIF. These results cover "
                f"{e['legal_name']} and its own subsidiaries only, not the parent or the parent's other subsidiaries.")

    def by_class(self, cls: Classification) -> list[Result]:
        return sorted(
            (r for r in self.results if r.classification is cls), key=lambda r: (-r.score, r.domain)
        )


# The second pass, which verifies what owned domains point to (strongest kind
# first), always gets at least 1/SECOND_PASS_RESERVE of the cap, on top of it.
SECOND_PASS_RESERVE = 20
SECOND_PASS_ORDER = {"redirect-target": 0, "csp": 1, "cert-san": 2, "ct-san": 2, "acq-ct": 3, "hackertarget-ip": 4}


def _cap_order(c: Candidate) -> tuple:
    if set(c.sources) == {"crtsh-org"}:
        m = re.search(r"latest expiry (\d{4}-\d{2}-\d{2})", c.sources["crtsh-org"])
        return (1, "".join(chr(255 - ord(ch)) for ch in (m.group(1) if m else "0000-00-00")), c.domain)
    return (0, _priority(c))


def _priority(c: Candidate) -> tuple:
    ranks = [SOURCE_PRIORITY.index(s) if s in SOURCE_PRIORITY else 99 for s in c.sources]
    return (min(ranks) if ranks else 99, -len(c.sources), c.domain)


PAREN_NAME = re.compile(r"^\s*([^()]+?)\s*\(([^()]+)\)\s*$")
FORMER_PREFIX = re.compile(r"(?i)^(formerly|previously|f/?k/?a|fka|aka|a/k/a|dba|d/b/a|trading as|t/a)\b")


def derive_org_names(seed_fp: Fingerprint, ct_orgs: list[str], user_orgs: list[str], brand: str) -> list[str]:
    from .data import load as load_data

    data = load_data()
    names: list[str] = []

    def add_one(n: str):
        if n and is_meaningful(n) and n.strip() not in names:
            names.append(n.strip())

    def add(n: str):
        # 'Zyntara (ZynTara Inc)' (a certificate organization with an
        # alternate name in parentheses) is two names, neither of which
        # matches the combined string. A former name in parentheses
        # ('Zyntara Inc. (formerly ZDP Ltd)') is dropped.
        m = PAREN_NAME.match(n or "")
        if not m:
            add_one(n)
            return
        add_one(m.group(1))
        inner = m.group(2).strip()
        if not FORMER_PREFIX.match(inner):
            add_one(inner)

    for n in user_orgs:
        add(n)
    if seed_fp.cert.subject_org and not data.is_shared_hosting_org(seed_fp.cert.subject_org) \
            and not data.is_brand_registrar(seed_fp.cert.subject_org):
        add(seed_fp.cert.subject_org)
    for n in ct_orgs:
        if not data.is_brand_registrar(n):
            add(n)
    # A netblock registered to something that looks like the seed's name.
    for nb in seed_fp.netblocks:
        if nb.org and not data.is_shared_hosting_net(nb) and plausible_org_for_label(nb.org, brand):
            add(nb.org)
    r = seed_fp.rdap.registrant_org
    if r and not data.is_proxy_registrant(r, seed_fp.rdap.registrar) and not gov_parent_org(seed_fp, names):
        add(r)
    return names


GOV_DEPARTMENT = re.compile(r"(?i)^(the\s+)?(u\.?\s?s\.?\s+|united states\s+)?department\s+of\b")


def gov_parent_org(seed_fp: Fingerprint, names: list[str]) -> str:
    """For a .gov seed, the registrant organization when it is the parent
    department rather than the agency itself, or "". The .gov registry lists
    the department ('Department of Commerce') for every agency under it, so
    it is not the seed's own name: counting it would make sibling agencies'
    domains the seed's. Only a department name that none of the seed's other
    names (certificate, CT, network) matches counts as a parent."""
    from .orgnames import any_match

    if suffix(seed_fp.domain) != "gov":
        return ""
    r = (seed_fp.rdap.registrant_org or "").strip()
    if not r or not GOV_DEPARTMENT.match(r):
        return ""
    others = [n for n in names if n.strip() != r]
    return r if others and not any_match(r, others) else ""


COPYRIGHT_LEGAL_FORMS = {
    "inc", "incorporated", "llc", "llp", "lp", "ltd", "limited", "corp", "corporation", "co", "company",
    "gmbh", "ag", "kg", "sa", "sas", "sarl", "srl", "spa", "bv", "nv", "plc", "pty", "pte", "oy", "oyj",
    "ab", "asa", "aps", "kk", "ltda", "lda", "bhd", "tbk",
}


LABEL_LEGAL_TAIL = re.compile(r"(?:corp|inc|co|llc|ltd|group|holdings|hq|usa)$")


def label_fit(name: str, brand: str) -> int:
    """brand_fit, also against the label without a trailing legal form
    ('zyntaracorp' read as 'zyntara', which 'Zyntara Corporation' fits)."""
    core = LABEL_LEGAL_TAIL.sub("", brand)
    return max(brand_fit(name, brand), brand_fit(name, core) if len(core) >= 3 and core != brand else 0)


def copyright_holder(seed_fp: Fingerprint, brand: str) -> str:
    """The organization named in the seed homepage's copyright notice, for a
    seed whose certificates and registration name none: the footer's holder,
    when it fits the seed's label ("Zyntara Data Processing, Inc." for zdp)
    or carries a legal form ("..., Inc.", "... GmbH"). Only the seed's own
    page counts (not a redirect target's), and never a hosting provider or
    brand-protection registrar."""
    from .data import load as load_data
    from .orgnames import org_fits_brand

    if not own_page(seed_fp.web, seed_fp.domain):
        return ""
    data = load_data()
    for name in seed_fp.web.copyright_orgs:
        if not is_meaningful(name) or data.is_shared_hosting_org(name) or data.is_brand_registrar(name) \
                or data.is_privacy_proxy(name):
            continue
        last = name.lower().replace(".", " ").replace(",", " ").split()[-1:]
        if org_fits_brand(name, brand) or (last and last[0] in COPYRIGHT_LEGAL_FORMS):
            return name
    return ""


async def run(
    seed: str,
    settings: Settings,
    *,
    user_orgs: list[str] | None = None,
    extra_brands: list[str] | None = None,
    only_sources: list[str] | None = None,
    skip_sources: list[str] | None = None,
    extra_candidates: list[str] | None = None,
    imported_candidates: list[tuple[str, str]] | None = None,
    import_notes: list[str] | None = None,
    max_candidates: int = 10000,
    progress: Callable[[str, int, int], None] | None = None,
    attested: list[tuple[str, str]] | None = None,
) -> RunReport:
    supplied = seed
    seed = registrable(seed) or seed
    cache = Cache(settings.cache_dir / CACHE_FILE, settings.cache_ttl_hours * 3600, enabled=settings.use_cache,
                  max_stale=max(0, settings.cache_max_stale_days) * 86400)
    import time as _time

    fresh_after = _time.time() if settings.fresh and (settings.source_proxy or settings.web_proxy) else 0.0
    http = Http(cache=cache, timeout=settings.http_timeout, source_proxy=settings.source_proxy,
                source_ca=settings.source_ca, web_proxy=settings.web_proxy, fresh_after=fresh_after)
    if settings.hackertarget_cache_only:
        http.cache_only = ("https://api.hackertarget.com/",)
    resolver = Resolver(http, cache=cache, mode=settings.dns_mode, server=settings.dns_server,
                        nameserver_proxy=settings.nameserver_proxy)
    collectors = Collectors(http=http, resolver=resolver, rdap=RdapClient(http), tls_check=settings.tls_check,
                            whois=settings.whois)
    from .sources.crtsh_db import CURRENT, CrtshDb

    db = (CrtshDb(limit=settings.crtsh_db_limit, search_timeout=settings.crtsh_db_timeout)
          if settings.crtsh_db else None)
    from .source_proxy import CURRENT as SOURCE_PROXY

    token = CURRENT.set(db)
    stoken = SOURCE_PROXY.set(settings.source_proxy)
    from .source_proxy import FRESH_AFTER

    ftoken = FRESH_AFTER.set(fresh_after)
    ptoken = PROVIDER.set(None)  # decided once the seed's organization is known
    try:
        return await _run(seed, supplied, settings, collectors, user_orgs or [], extra_brands or [], only_sources,
                          skip_sources or [], extra_candidates or [], imported_candidates or [],
                          import_notes or [], max_candidates, progress, attested or [])
    finally:
        PROVIDER.reset(ptoken)
        CURRENT.reset(token)
        SOURCE_PROXY.reset(stoken)
        FRESH_AFTER.reset(ftoken)
        if db is not None:
            await db.aclose()
        await http.aclose()
        cache.close()


async def _run(seed, supplied, settings, collectors, user_orgs, extra_brands, only_sources, skip_sources,
               extra_candidates, imported_candidates, import_notes, max_candidates, progress,
               attested=()) -> RunReport:
    def tick(stage: str, done: int = 0, total: int = 0):
        if progress:
            progress(stage, done, total)

    tick("fingerprinting seed")
    seed_fp = await fingerprint(seed, collectors)
    # From here on, registrar RDAP lookups wait until scoring shows which
    # domains they could change (registrars rate limit, some for a day).
    collectors.rdap.defer_registrar = True
    collectors.rdap.whois_fallback = settings.whois
    # The seed's own registrant organization names the organization (and
    # drives the GLEIF lookup) before any candidate is judged, so its failed
    # registrar lookup, or one that left the organization blank, gets the
    # retry and WHOIS now rather than at the end with the candidates'.
    if collectors.rdap._retry:
        await collectors.rdap.retry_failed()
    await collectors.rdap.whois_topup()
    ns_stats = {"checked": 0, "changed": 0}
    # The seed's NS set as the resolver gave it, before the re-read below:
    # often the registry's delegation, which a candidate's resolver answer
    # may match while the seed's own zone publishes a different set.
    seed_delegation = list(seed_fp.ns)
    deleg = getattr(collectors.resolver, "delegation_ns", None)
    if seed_fp.ns and deleg is not None:
        try:  # the registry's side too, whichever side the resolver gave
            ans = await deleg(seed, suffix(seed))
            if ans.status == "ok":
                seed_delegation = sorted(set(seed_delegation) | set(ans.records))
        except Exception as e:
            log.debug("delegation NS for %s failed: %s", seed, e)
    if seed_fp.ns:  # the seed's own set is what every candidate is compared with
        await refresh_ns(seed_fp, collectors.resolver, ns_stats)
    tls_note = ""
    if seed_fp.cert.fetched and not seed_fp.cert.has_scts:
        tls_note = ("tls: the seed's live certificate carries no Certificate Transparency timestamps "
                    "(TLS interception on this network?); live-certificate comparisons are skipped")
    brand = label(seed)
    brand_labels = [brand] + [b.lower() for b in extra_brands if b and b.lower() != brand]
    if "-" in brand:
        first = brand.split("-", 1)[0]
        if len(first) >= 3 and first not in brand_labels:
            brand_labels.append(first)

    ct_orgs: list[str] = []
    if not user_orgs and not seed_fp.cert.subject_org:
        tick("looking up the seed's organization in CT logs")
        ct_orgs = await seed_org_from_ct(collectors.http, seed, settings.crtsh_timeout)
    org_names = derive_org_names(seed_fp, ct_orgs, user_orgs, brand)
    copyright_note = ""
    if not org_names:
        held = copyright_holder(seed_fp, brand)
        if held:
            org_names.append(held)
            copyright_note = (f"organization: {held!r} from the homepage copyright notice "
                              "(no certificate or registration names one)")
    elif not user_orgs and max(label_fit(n, brand) for n in org_names) < 4:
        # No name found is exactly the seed's label (a subsidiary that registered
        # it, once the certificate naming the company expired): the homepage's
        # copyright holder joins them when it fits the label better than all of them.
        held = copyright_holder(seed_fp, brand)
        best = max(label_fit(n, brand) for n in org_names)
        if held and label_fit(held, brand) >= 3 and label_fit(held, brand) > best \
                and not any(same_org(held, n) for n in org_names):
            org_names.append(held)
            copyright_note = (f"organization: {held!r} from the homepage copyright notice "
                              "(it fits the domain better than the other names)")
    if not org_names and settings.sec_user_agent:
        # Nothing on the seed names its organization (a bot check in front of
        # the homepage, a private registration): a US registrant whose SEC
        # name or ticker is the seed's very label names it.
        from .sources.edgar import TICKERS, registrant_for_domain
        try:
            r = await collectors.http.get(TICKERS, headers={"User-Agent": settings.sec_user_agent}, ttl=7 * 86400)
            held = registrant_for_domain(r.json(), seed) if r.ok else ""
        except Exception:  # noqa: BLE001 - a name lookup never stops a run
            held = ""
        if held:
            org_names.append(held)
            copyright_note = (f"organization: {held!r} from SEC EDGAR, whose registrant name or ticker is the "
                              "seed's label (no certificate, registration or homepage names one)")
    seed_fp.org_names = org_names
    if hasattr(collectors.rdap, "seed_orgs"):
        collectors.rdap.seed_orgs = list(org_names)
    fam, gleif_note = None, ""
    if settings.gleif and org_names:
        tick("looking up the organization in GLEIF")
        cc = seed_fp.rdap.registrant_country.strip()
        try:
            fam, why = await seed_family(collectors.http, org_names, country_code(cc))
        except Exception as e:  # noqa: BLE001 - GLEIF is enrichment; it must never sink the run
            log.debug("gleif lookup failed", exc_info=True)
            fam, why = None, f"lookup failed: {type(e).__name__}"
        moved = ""
        if fam:
            try:
                fam, moved = await prefer_named_parent(collectors.http, fam, label(seed))
            except Exception:  # keep the entity found
                log.debug("gleif parent lookup failed", exc_info=True)
            if moved and not any_match_name(fam.entity.legal_name, org_names):
                org_names.append(fam.entity.legal_name)
        if fam:
            gleif_note = (f"gleif: {fam.entity.legal_name} (LEI {fam.entity.lei}); {len(fam.children)} consolidated "
                          f"subsidiar{'y' if len(fam.children) == 1 else 'ies'} listed, whose names count as the "
                          f"organization's")
            if moved:
                gleif_note += f"; {moved}"
            if fam.parent():
                gleif_note += f"; IT IS ITSELF A SUBSIDIARY OF {fam.parent().legal_name} (LEI {fam.parent().lei})"
            # Another of the seed's names may be a subsidiary of the entity found
            # (a site whose certificate names the parent): say so.
            subs = [n for n in org_names if not any_match_name(n, [fam.entity.legal_name, *fam.entity.other_names])
                    and any_match_name(n, [x for c in fam.children for x in (c.legal_name, *c.other_names)])]
            for n in subs[:3]:
                gleif_note += f"; {n} (also named for the seed) is a subsidiary of {fam.entity.legal_name}"
        else:
            gleif_note = f"gleif: not used ({why})"

    # A seed that is itself a cloud, DNS, mail or hosting provider: its own
    # service domains are on the lists that keep other seeds' candidates
    # clean, and its customers carry its networks and DNS defaults.
    provider = provider_detect(seed_fp, org_names)
    PROVIDER.set(provider)
    ctx = SourceContext(seed=seed_fp, settings=settings, collectors=collectors,
                        org_names=org_names, brand_labels=brand_labels)
    if fam:
        # Only the entity's own former names: a subsidiary's old name may have
        # gone with a business since sold.
        ctx.former_names = [n for n in fam.entity.former_names
                            if is_meaningful(n) and not any_match_name(n, org_names)][:3]
    if settings.sec_user_agent and org_names and not provider.active:
        # SEC keeps a registrant's former names (GLEIF often has none): a
        # renamed company's older certificates carry them. Not for a provider
        # seed: its old name is on its customers' certificates too.
        from .sources.edgar import sec_former_names
        sec_former = [n for n in await sec_former_names(collectors.http, settings.sec_user_agent, org_names)
                      if is_meaningful(n) and not any_match_name(n, [*org_names, *ctx.former_names])]
        if sec_former:
            ctx.former_names = (sec_former + ctx.former_names)[:4]
            ctx.notes.append(f"edgar: former names searched in CT: {', '.join(sec_former[:4])}")
    if provider.active:
        ctx.notes.append(provider.note())
    if tls_note:
        ctx.notes.append(tls_note)
    if copyright_note:
        ctx.notes.append(copyright_note)
    if gleif_note:
        ctx.notes.append(gleif_note)
    root = check_root(supplied, seed_fp)
    if root.flagged:
        ctx.notes.insert(0, "root check: " + root.headline())
    elif root.normalized:
        ctx.notes.insert(0, "root check: " + root.normalized)
    sources: list[Source] = [cls(settings) for cls in ALL_SOURCES]
    used, disabled = [], {}
    active = []
    for s in sources:
        if only_sources and s.name not in only_sources:
            disabled[s.name] = "not selected"
        elif s.name in skip_sources:
            disabled[s.name] = "skipped on the command line"
        elif not s.enabled():
            disabled[s.name] = s.disabled_reason()
        else:
            active.append(s)
            used.append(s.name)

    tick("gathering candidates")

    async def safe(s: Source):
        try:
            return await s.candidates(ctx)
        except Exception as e:  # a broken source must not sink the run
            log.exception("source %s failed", s.name)
            ctx.notes.append(f"{s.name}: failed ({type(e).__name__}: {e})")
            return []

    # Reverse-NS providers can tell us when the seed's NS set is mass-used.
    ns_shared = False
    for s in active:
        bind = getattr(s, "bind", None)  # keyed sources' ns_usage() needs the run's HTTP client
        if bind is not None:
            bind(ctx.http)
        for h in seed_fp.ns[:2]:
            n = await s.ns_usage(h)
            if n is not None and n > settings.shared_ns_threshold:
                ns_shared = True
                ctx.notes.append(f"{s.name}: {h} serves {n} domains → NS set treated as shared")

    merged: dict[str, Candidate] = {}
    for found in await asyncio.gather(*(safe(s) for s in active)):
        for c in found:
            m = merged.setdefault(c.domain, Candidate(domain=c.domain))
            for k, v in c.sources.items():
                m.add_source(k, v)
            m.hints.extend(c.hints)
    if root.suggested and root.suggested != seed:
        merged.setdefault(root.suggested, Candidate(domain=root.suggested)).add_source(
            "root-check", "suggested real root of the supplied domain")
    for d in extra_candidates:
        rd = registrable(d)
        if rd and rd != seed:
            merged.setdefault(rd, Candidate(domain=rd)).add_source("manual", "given with --candidate")
    # Domains found by other processes: verified exactly like discovered ones.
    for d, origin in imported_candidates:
        rd = registrable(d)
        if rd and rd != seed:
            merged.setdefault(rd, Candidate(domain=rd)).add_source("import", f"imported from {origin}")
    # Domains the organization attests it owns: owned on its word, never cut
    # by --max-candidates, and reference points for the others.
    attested_set: set[str] = set()
    for d, origin in attested:
        rd = registrable(d)
        if rd and rd != seed:
            attested_set.add(rd)
            merged.setdefault(rd, Candidate(domain=rd)).add_source("attested", f"attested by the organization ({origin})")
    ctx.notes[:0] = import_notes
    merged.pop(seed, None)

    cands = sorted(merged.values(), key=_priority)
    total = len(cands)
    if len(cands) > max_candidates:
        given = [c for c in cands if {"manual", "import", "root-check", "attested"} & set(c.sources)]
        found = [c for c in cands if not {"manual", "import", "root-check", "attested"} & set(c.sources)]
        # Past the cap, the candidates only certificate names brought (thousands, once
        # crt.sh is searched in windows) go last, newest certificate first: the small,
        # strong sources (ccTLD sweep, homepage links, SEC, nameserver lists) are never cut.
        found.sort(key=_cap_order)
        keep = max(0, max_candidates - len(given))
        ctx.notes.append(f"verifying {len(given)} given/imported + the first {keep} of {len(found)} discovered "
                         f"candidates (--max-candidates)")
        cands = given + found[:keep]

    sem = asyncio.Semaphore(max(1, settings.concurrency))
    done = 0

    async def fp_one(c: Candidate) -> tuple[Fingerprint, Candidate]:
        nonlocal done
        async with sem:
            try:
                # A long attested list gets a light fingerprint (no website or
                # TLS): the comparisons that use it are DNS, mail and network.
                light = c.domain in attested_set and len(attested_set) > ATTESTED_FULL_LIMIT
                fp = await fingerprint(c.domain, collectors, web=not light)
                if ns_partial(fp.ns, seed_fp.ns, seed_delegation) or soa_on_seed_ns(fp, seed_fp):
                    await refresh_ns(fp, collectors.resolver, ns_stats)
            except Exception as e:
                log.exception("fingerprint %s failed", c.domain)
                fp = Fingerprint(domain=c.domain, errors=[f"{type(e).__name__}: {e}"])
        done += 1
        tick(stage, done, stage_total)
        return fp, c

    stage, stage_total = "verifying candidates", len(cands)
    items = list(await asyncio.gather(*(fp_one(c) for c in cands)))
    await fill_netblocks([fp for fp, _ in items], collectors)
    scoring_orgs = list(org_names)
    from .orgnames import any_match, normalize

    # Duplicates are dropped by exact (normalized) name only. A looser test
    # dropped broader names: 'Shred-it GmbH' ("shred it") matched 'Shred-it
    # Belgium' already listed and was left out, so 'Shred-It International
    # ULC' (matching "shred it", not "shred it belgium") counted as another
    # organization.
    seen_norm = {normalize(n) for n in scoring_orgs}

    def add_name(n: str) -> None:
        k = normalize(n)
        if k and k not in seen_norm:
            seen_norm.add(k)
            scoring_orgs.append(n)

    if fam:
        for n in fam.names():
            add_name(n)
    # The legal entities the seed's own SEC filing lists as its subsidiaries
    # are its own, like GLEIF's consolidated subsidiaries: a registrant or
    # certificate naming one is not another organization.
    for n in ctx.sec_subsidiaries:
        if is_meaningful(n):
            add_name(n)

    if attested_set:
        scoring_orgs += await attested_names(collectors, items, attested_set, org_names, ctx)
    profile = SeedProfile.build(seed_fp, scoring_orgs, brand_labels)
    profile.ns_shared_override = ns_shared or ctx.ns_set_pooled
    scorer = Scorer(profile, settings.high_threshold, settings.review_threshold,
                    ctx.ct_org_domains, ctx.subsidiary_names, ctx.shared_ns_domains, ctx.ct_cocerts)
    scorer.attested = attested_set
    scorer.former_orgs = [n for n in dict.fromkeys([*(fam.former_names() if fam else []), *ctx.former_names])
                          if not any_match(n, scoring_orgs)]
    # Wikidata's current subsidiaries: a registrant naming one is neither
    # counted for nor against (the lists lag behind sales), and it is a
    # registration tie for the affiliates rule.
    scorer.wikidata_subs = [n for n in ctx.wikidata_subsidiaries
                            if is_meaningful(n) and len(normalize(n)) >= 4 and not any_match(n, scoring_orgs)]
    parent = gov_parent_org(seed_fp, org_names)
    scorer.parent_orgs = [parent] if parent else []
    scorer.other_companies = await listed_companies(collectors.http, settings)
    from .verify import core_name
    scorer.other_cores = {c for c in (core_name(n) for n in scorer.other_companies) if len(c.split()) >= 2}
    scorer.sec_subs = list(ctx.sec_subsidiaries)
    # The seed's own SEC registrant and its GLEIF parents are its group, not
    # another company (Verizon Communications for a Verizon subsidiary's seed).
    # The seed's own SEC registrant and its GLEIF parents, under their current
    # SEC names as well (a parent renamed since GLEIF recorded it), are its
    # group, never "another company".
    parents = [p.legal_name for p in ((fam.direct_parent, fam.ultimate_parent) if fam else ()) if p]
    own_group = [n for n in [ctx.sec_registrant, *parents] if n]
    if settings.sec_user_agent and scorer.other_companies:
        # Listed-company names found on candidates whose SEC record shows a
        # former name of the seed's group or organization: the group renamed.
        from .sources.edgar import renamed_into_group
        seen_names = list(dict.fromkeys(
            n for fp, _ in items
            for n in [fp.cert.subject_org, fp.rdap.registrant_org, *fp.web.copyright_orgs]
            if n and len(normalize(n).split()) >= 2 and normalize(n) in scorer.other_companies
            and not any_match(n, [*own_group, *scoring_orgs])))
        # Matched against the seed's registered group only (its SEC registrant
        # and GLEIF parents): its other names can be a holding entity shared
        # by separate companies, or a spin-off's former name.
        renamed = await renamed_into_group(collectors.http, settings.sec_user_agent, seen_names,
                                           list(own_group)) if own_group else []
        if renamed:
            own_group += renamed
            ctx.notes.append("edgar: renamed, still the organization's group: " + ", ".join(renamed[:5]))
    if not own_group and scorer.other_companies:
        # The seed's own listed company, when nothing registered names it:
        # the one its own homepage (or the page it redirects to) names in its
        # copyright notice, by exact name ('Zyntara Sports Corp.' on
        # a renamed company's site).
        for name in seed_fp.web.copyright_orgs or []:
            if len(normalize(name).split()) >= 2 and normalize(name) in scorer.other_companies:
                own_group.append(name)
                ctx.notes.append(f"organization: {name!r}, a company listed with SEC, is named by the seed's own page: "
                                 "its group")
                break
    scorer.own_group = own_group
    # Wikidata lags behind spin-offs: a "subsidiary" that is itself listed
    # with SEC, and that neither the Exhibit 21 nor GLEIF names, is a
    # separate company now.
    listed_subs = listed_separately(scorer.wikidata_subs, scorer.other_companies,
                                    [*ctx.sec_subsidiaries, *(fam.names() if fam else [])])
    if listed_subs:
        scorer.wikidata_subs = [n for n in scorer.wikidata_subs if n not in listed_subs]
        ctx.notes.append("wikidata: listed separately with SEC, not counted as subsidiaries: " + ", ".join(listed_subs[:5]))
    if parent:
        ctx.notes.append(f"org: {parent!r} is the .gov registrant for every agency under it, not the seed's own "
                         f"name; a domain naming it is neither counted for nor against the seed")
    scorer.core_orgs = list(org_names)
    scorer.provider_seed = provider.active
    tenant = await domain_tenant(collectors.http, seed)
    if tenant:
        scorer.seed_tenants = {tenant}
    scorer.anchors = [fp for fp, _ in items if fp.domain in attested_set and fp.registered is not False]
    results = score_all(scorer, items)
    results = await complete_delegations(collectors, scorer, items, results, tick)
    results = await complete_registrars(collectors, scorer, items, results, tick)
    verified_count = len(cands)

    # Second pass, one hop out, all verified like any other candidate:
    #  * domains named in the CSP or on the TLS certificate of owned/review domains;
    #  * domains with certificates in the name of an acquired company, a name
    #    learned from an owned domain proven by two infrastructure matches.
    def pseudo_on(name: str) -> bool:
        return name not in skip_sources and (not only_sources or name in only_sources)

    known = {c.domain for c in cands} | {seed}
    second: dict[str, Candidate] = {}
    # No discovery from domains that are owned only on the organization's
    # word: hundreds of attested domains would multiply the run.
    hop_from = [r for r in results if not (r.domain in attested_set and set(r.sources) == {"attested"})]
    if settings.acquisitions and pseudo_on("acq-ct"):
        names = acquisition_names(hop_from, org_names)
        names = await drop_other_registrants(collectors.http, settings, names, org_names,
                                             [*ctx.sec_subsidiaries, *(fam.names() if fam else []),
                                              *scorer.own_group], ctx.notes)
        for name, origin in names:
            hits: dict = {}
            for extra in ({"exclude": "expired"}, {}):
                rows = await crtsh_json(collectors.http, {"O": name, **extra}, settings.crtsh_timeout)
                if rows:
                    collect_org_hits(rows, [name], hits)
            hits.pop(seed, None)
            # A name GLEIF lists in the organization's family is the
            # organization's own: its certificates count in full. GLEIF lags on
            # acquisitions, so a name it does not confirm is not rejected,
            # only weighed as an acquired company's.
            confirmed = bool(fam) and any_match_name(name, fam.names())
            for dom, hit in hits.items():
                if not confirmed:
                    hit.acquired = origin
                scorer.ct.setdefault(dom, hit)  # evidence in the seed's own name wins
                if dom not in known and dom not in second:
                    second[dom] = Candidate(domain=dom, sources={"acq-ct": f"certificate O={name} (name from {origin})"})
            ctx.notes.append(f"acquisitions: CT search for {name!r} (named by owned {origin}"
                             f"{'; a subsidiary according to GLEIF' if confirmed else ''}): {len(hits)} domain(s)")
        if names:
            used.append("acq-ct")
    elif not settings.acquisitions:
        disabled["acq-ct"] = "turned off (DOMAINFINDER_ACQUISITIONS=0)"
    if settings.hackertarget and pseudo_on("hackertarget-ip"):
        # The seed itself is often behind a CDN while its owned sites share
        # its own web server: ask about the addresses owned domains share most.
        from .sources.reverse_ns import REVERSE_IP_MAX_ADDRESSES, organization_addresses, own_addresses, reverse_ip

        fps = {fp.domain: fp for fp, _ in items}
        counts = Counter(ip for r in hop_from if r.classification is Classification.OWNED and r.domain in fps
                         for ip in own_addresses(fps[r.domain], limit=8, orgs=scorer.seed.org_names)
                         if ip not in ctx.reverse_ip_done)
        own = set() if scorer._provider_seed() else {
            ip for r in hop_from if r.classification is Classification.OWNED and r.domain in fps
            for ip in organization_addresses(fps[r.domain], scorer.seed.org_names)}
        # Addresses in the organization's own network first, then by how many
        # owned domains use them: a cloud address shared by a few new finds
        # must not take the place of the organization's own web server.
        ranked = sorted(((ip, n) for ip, n in counts.items() if n >= 2), key=lambda x: (x[0] not in own, -x[1]))
        ips = [ip for ip, _ in ranked[:2 * REVERSE_IP_MAX_ADDRESSES]]
        if ips:
            notes_before = len(ctx.notes)
            found = await reverse_ip(collectors.http, ips, ctx.notes, own=own, useful=REVERSE_IP_MAX_ADDRESSES)
            asked = {ip for ip in ips if any(ip in n for n in ctx.notes[notes_before:])} | set(found.values())
            ips = [ip for ip in ips if ip in asked] or ips[:REVERSE_IP_MAX_ADDRESSES]
            ctx.reverse_ip_done.update(ips)
            fresh = {d: ip for d, ip in found.items() if d not in known and d != seed}
            for d, ip in fresh.items():
                c = Candidate(domain=d, sources={"hackertarget-ip": f"hosted on {ip}, an address of owned domains"})
                if d in second:
                    second[d].add_source("hackertarget-ip", c.sources["hackertarget-ip"])
                else:
                    second[d] = c
            ctx.notes.append(f"hackertarget-ip: {len(fresh)} new domains on owned domains' address(es) {', '.join(ips)}")
            if "hackertarget-ip" not in used:
                used.append("hackertarget-ip")
    r5_served: dict[str, str] = {}  # domain -> nameserver domain it was found on (reverse NS, R5)
    if settings.hackertarget and pseudo_on("hackertarget-ns"):
        # The organization's own nameservers that its owned domains use but
        # the seed no longer does (the seed moved to a DNS provider, the old
        # in-house servers still serve other zones): ask which domains they
        # serve.
        from .sources.reverse_ns import OWN_NS_MAX_HOSTS, reverse_ns

        fps = {fp.domain: fp for fp, _ in items}
        owned = {r.domain for r in hop_from if r.classification is Classification.OWNED} | {seed}
        seed_ns = {h.lower().rstrip(".") for h in seed_fp.ns}
        from .data import load as load_data
        dns_data = load_data()
        # The domains the seed itself delegates to, when owned and not a DNS
        # provider's: the organization's in-house DNS (zyntara.com's
        # servers for zyntaracorp.com). Its other hosts (ns1, ns3) are
        # looked for on every verified candidate, not only on owned ones:
        # the domains that use them may all still be waiting to be found.
        inhouse = set() if scorer._provider_seed() else {
            registrable(h) for h in seed_ns
            if registrable(h) in owned and not dns_data.is_shared_dns(h) and not dns_data.is_selectable_dns(h)}
        def sides(fp) -> set[str]:
            return {h.lower().rstrip(".") for h in [*fp.ns, *(fp.delegation_ns or [])]}

        # The registry and the zone can name different in-house servers (ns,
        # ns2 at the registry; ns1e, ns3e in the zone): a row whose servers
        # are all the seed's own is asked for its zone's own set as well
        # (a capped sample).
        zone_side: dict[str, set[str]] = {}
        ask_zone = getattr(collectors.resolver, "authoritative_ns", None)
        if inhouse and ask_zone is not None:
            sample = [fps[r.domain] for r in hop_from if r.domain in fps and r.classification is Classification.OWNED
                      and sides(fps[r.domain]) and sides(fps[r.domain]) <= seed_ns][:INHOUSE_ZONE_SAMPLE]
            for fp in sample:
                try:
                    ans = await ask_zone(fp.domain, list(fp.ns))
                except Exception:  # noqa: BLE001 - a sample lookup never stops the run
                    continue
                if ans.status == "ok" and ans.records:
                    zone_side[fp.domain] = {h.lower().rstrip(".") for h in ans.records}

        counts = own_ns_host_counts(hop_from, fps, zone_side, seed_ns, owned, inhouse)
        # Most used first, one nameserver domain after another; the next host
        # of a domain is asked only when the one before gave nothing usable.
        hosts = [h for h, _ in counts.most_common()][:OWN_NS_MAX_HOSTS * 6]
        if scorer._provider_seed():
            # A provider's other nameserver domains host its customers' zones
            # (centurylinkservices.net at lumen.com): only hosts under the
            # seed's own domain are asked.
            hosts = [h for h in hosts if registrable(h) == seed]
        if hosts:
            found = await reverse_ns(collectors.http, hosts, ctx.notes, max_ok=OWN_NS_MAX_HOSTS,
                                     own_domain="" if scorer._provider_seed() else seed,
                                     own_ns_domains=inhouse)
            r5_served.update({d: registrable(h) or h for d, h in found.items()})
            fresh = {d: h for d, h in found.items() if d not in known and d != seed}
            for d, h in fresh.items():
                c = Candidate(domain=d, sources={"hackertarget-ns": f"delegated to {h}, a nameserver of owned domains"})
                if d in second:
                    second[d].add_source("hackertarget-ns", c.sources["hackertarget-ns"])
                else:
                    second[d] = c
            ctx.notes.append(f"hackertarget-ns: {len(fresh)} new domain(s) on owned domains' nameserver(s) "
                             f"{', '.join(getattr(reverse_ns, 'asked', hosts))}")
            if fresh and "hackertarget-ns" not in used:
                used.append("hackertarget-ns")
    rescore = False
    if settings.hackertarget and pseudo_on("hackertarget-ns") and not provider.active:
        # A nameserver that serves hundreds of domains was taken for a DNS
        # service. When its domain turns out to be the organization's own
        # (owned on evidence other than DNS, since its delegation was not
        # counted), it is the organization's in-house DNS and the domains it
        # serves are the organization's portfolio: its delegation counts again
        # and the domains it serves become candidates (each verified like any
        # other). Not for a provider seed, whose own nameservers serve customers.
        owned_now = {r.domain for r in hop_from if r.classification is Classification.OWNED}
        for rd, (h, listed) in sorted(ctx.shared_ns_lists.items()):
            if rd not in owned_now or rd not in scorer.shared_ns_domains:
                continue
            scorer.shared_ns_domains.discard(rd)
            scorer.inhouse_ns.add(rd)
            rescore = True
            fresh = sorted(d for d in listed if d not in known and d != seed)
            for d in fresh:
                why = f"delegated to {h}, the organization's own nameserver (under owned {rd})"
                if d in second:
                    second[d].add_source("hackertarget-ns", why)
                else:
                    second[d] = Candidate(domain=d, sources={"hackertarget-ns": why})
            ctx.notes.append(f"hackertarget-ns: {h} serves {len(listed)}+ domains but {rd} is owned: the organization's "
                             f"own DNS, not a service; its delegation counts and {len(fresh)} new domain(s) it serves "
                             f"are verified")
            if fresh and "hackertarget-ns" not in used:
                used.append("hackertarget-ns")
    use_csp = settings.csp_discovery and pseudo_on("csp")
    if not settings.csp_discovery:
        disabled["csp"] = "turned off (--no-csp)"
    for c in hop_candidates(hop_from, known, seed, use_csp=use_csp, use_certs=pseudo_on("cert-san"),
                            use_redirects=pseudo_on("redirect-target"), org_certs=not scorer._provider_seed()):
        if c.domain in second:
            for k, v in c.sources.items():
                second[c.domain].add_source(k, v)
        else:
            second[c.domain] = c
    if pseudo_on("cert-san"):
        try:
            for c in await ct_san_candidates(collectors.http, hop_from, known | set(second), seed,
                                             settings.crtsh_timeout, ctx.notes):
                second[c.domain] = c
        except Exception as e:  # noqa: BLE001 - an extra source never breaks the run
            log.debug("ct-san failed: %s", e)
    if second:
        new = sorted(second.values(), key=lambda c: (min(SECOND_PASS_ORDER.get(k, 9) for k in c.sources), c.domain))
        by_src = Counter(k for c in new for k in c.sources)
        # What owned domains themselves point to (redirects, CSP, their
        # certificates) always gets places, on top of a full first pass.
        budget = max(max_candidates - len(cands), max_candidates // SECOND_PASS_RESERVE)
        picked = new[:budget]
        ctx.notes.append("second pass: " + ", ".join(f"{n} from {k}" for k, n in sorted(by_src.items()))
                         + (f"; verifying {len(picked)} of {len(new)} (--max-candidates)" if len(picked) < len(new) else ""))
        for k in ("csp", "cert-san", "redirect-target"):
            if by_src.get(k) and k not in used:
                used.append(k)
        if picked:
            done, stage, stage_total = 0, "verifying second-pass candidates", len(picked)
            items += list(await asyncio.gather(*(fp_one(c) for c in picked)))
            total += len(new)
            verified_count += len(picked)
    if second or scorer.ct or rescore:
        results = score_all(scorer, items)
        results = await complete_delegations(collectors, scorer, items, results, tick)
        results = await complete_registrars(collectors, scorer, items, results, tick)
        hosting = hosting_ns_domains(results, r5_served) - scorer.hosting_ns
        if hosting:
            scorer.hosting_ns |= hosting
            ctx.notes.append(f"hackertarget-ns: most zones on {', '.join(sorted(hosting))}'s nameservers with a "
                             f"published registrant belong to other organizations: a hosting service; delegation "
                             f"there needs a second tie")
            results = score_all(scorer, items)
    rdap = collectors.rdap
    if getattr(rdap, "_registry_failed", None):
        asked, got = await rdap.retry_registry()
        ctx.notes.append(f"rdap: registry lookup failed for {asked} domain(s); {len(got)} answered on a second try"
                         + (f" ({', '.join(got[:6])})" if got else ""))
        if got:
            await rdap.fetch_deferred(set(got) & set(rdap.deferred()))
            await rdap.whois_topup()
            results = score_all(scorer, items)
    late = getattr(collectors.rdap, "retry_late", None)
    if late is not None and getattr(collectors.rdap, "_late", None):
        if await late():
            results = score_all(scorer, items)
    results = await complete_own_ns_addresses(collectors, scorer, items, results, seed, notes=ctx.notes)
    # A redirect to a site that is itself in review is not "unrelated": score
    # once more with those sites known.
    kept = {r.domain for r in results if r.classification is Classification.REVIEW}
    if kept and any(e.kind == "foreign_redirect" and e.detail.rsplit(" ", 1)[-1] in kept
                    for r in results for e in r.evidence):
        scorer.kept_targets = kept
        results = score_all(scorer, items)
    results = await registrant_before_moving(collectors, scorer, items, results, ctx.notes)
    results = follow_independent_targets(results, seed, scorer.high, ctx.notes,
                                         consulted=scorer._registration_consulted)
    if scorer._provider_seed():
        results = provider_service_only(results, seed, scorer.high, ctx.notes)
    results = redirect_to_rejected(results, seed, scorer.high, ctx.notes)
    results = redirect_convergence(results, seed, scorer.review, ctx.notes)
    if ns_stats["checked"]:
        ctx.notes.append(f"dns: {ns_stats['checked']} nameserver set(s) only partly matching the seed's re-read from "
                         f"the domains' own nameservers; {ns_stats['changed']} changed")
    note = registrar_note(collectors.rdap)
    if note:
        ctx.notes.append(note)
    ctx.notes.append(cache_note(collectors.http))
    if settings.source_proxy:
        n = collectors.http.source_cache
        ctx.notes.append(f"source cache: {sum(n.values())} source requests, {n['HIT']} answered from it"
                         + (f"; asked directly: {', '.join(sorted(collectors.http.direct_hosts))}"
                            if collectors.http.direct_hosts else ""))
    from .sources.crtsh_db import CURRENT

    if collectors.http.web_proxied:
        n = collectors.http.web_cache
        ctx.notes.append(f"web pages through the source cache: {sum(n.values())} requests, {n['HIT']} answered "
                         f"from it, {n['STALE']} with a recent copy, {n['ERROR']} unreachable")
    db = CURRENT.get()
    if db is not None and (db.queries or db.fallbacks or db.disabled_reason or db.via_cache):
        ctx.notes.append(db.summary())
    return RunReport(
        seed=seed, seed_fingerprint=seed_fp, org_names=org_names, brand_labels=brand_labels,
        sources_used=used, sources_disabled=disabled, notes=ctx.notes, results=results,
        candidates_total=total, candidates_verified=verified_count, http_stats=dict(collectors.http.stats),
        root_check=root,
        gleif=({"entity": fam.entity.to_dict(), "subsidiaries": len(fam.children),
                "direct_parent": fam.direct_parent.to_dict() if fam.direct_parent else None,
                "ultimate_parent": fam.ultimate_parent.to_dict() if fam.ultimate_parent else None}
               if fam else None),
    )


async def fill_netblocks(fps: list[Fingerprint], collectors, max_ips: int | None = None) -> int:
    """Addresses whose network lookup failed during fingerprinting (a
    registry rate-limiting a burst of lookups) get their netblock now: from
    the networks learned since (no request), else from one more lookup. A
    domain whose lookup failed while its siblings' succeeded otherwise lost
    "IP in the organization's network" by the order lookups happened to run.
    Returns how many netblocks were added."""
    rdap = collectors.rdap
    max_ips = max_ips or getattr(collectors, "max_ips", 3)
    added = 0
    for fp in fps:
        have = {(nb.handle, nb.start) for nb in fp.netblocks}
        for ip in fp.a[:max_ips]:
            if any(nb.contains(ip) for nb in fp.netblocks):
                continue
            try:
                nb = rdap._known_net(ip) or await rdap.ip(ip)
            except Exception as e:  # noqa: BLE001 - a lookup problem keeps what we had
                log.debug("netblock retry for %s failed: %s", ip, e)
                continue
            if nb and (nb.handle, nb.start) not in have:
                have.add((nb.handle, nb.start))
                fp.netblocks.append(nb)
                added += 1
    return added


def ns_partial(ns: list[str], seed_ns: list[str], seed_delegation: list[str] = ()) -> bool:
    """Shares some but not all nameservers with the seed: possibly a partial
    answer (a registry's delegation) rather than the domain's real set. A set
    that overlaps the seed's own delegation (as the resolver first gave it,
    before the seed's zone was re-read) is checked too: the resolver may hand
    back the delegation for the candidate and the zone's own set for the seed."""
    a, b = set(ns), set(seed_ns)
    if bool(a & b) and a != b:
        return True
    d = set(seed_delegation)
    return bool(a & d) and a != b


def soa_on_seed_ns(fp: Fingerprint, seed_fp: Fingerprint) -> bool:
    """The domain's NS answer shares nothing with the seed's, but its zone names
    one of the seed's nameservers as its primary (SOA mname): the resolver
    probably gave the registry's delegation, not the zone's own set."""
    mname = (fp.soa_mname or "").lower().rstrip(".")
    seed = {h.lower().rstrip(".") for h in seed_fp.ns}
    return bool(mname) and mname in seed and not (set(fp.ns) & set(seed_fp.ns))


async def refresh_ns(fp: Fingerprint, resolver, stats: dict[str, int] | None = None) -> None:
    """Replace a resolver's NS answer with the set the domain's own
    nameservers publish, when one of them answers authoritatively."""
    ask = getattr(resolver, "authoritative_ns", None)
    if ask is None:
        return
    try:
        ans = await ask(fp.domain, fp.ns)
    except Exception as e:  # never let a second opinion break the fingerprint
        log.debug("authoritative NS for %s failed: %s", fp.domain, e)
        return
    if stats is not None:
        stats["checked"] = stats.get("checked", 0) + 1
    if ans.status == "ok" and ans.records and set(ans.records) < set(fp.ns):
        # Some of the domain's servers publish only part of the set the others
        # do (a secondary answering with itself alone): the fuller set stays,
        # and the zone's own part is kept as the other side, so a domain on
        # exactly that part still matches (a seed in the middle of a DNS move).
        if not fp.delegation_ns or set(fp.delegation_ns) == set(fp.ns):
            fp.delegation_ns = sorted(set(ans.records))
        return
    if ans.status == "ok" and ans.records and sorted(set(ans.records)) != sorted(set(fp.ns)):
        log.debug("NS of %s: resolver said %s, its nameservers say %s", fp.domain, fp.ns, ans.records)
        fp.ns = sorted(set(ans.records))
        if stats is not None:
            stats["changed"] = stats.get("changed", 0) + 1


ATTESTED_FULL_LIMIT = 200  # above this many attested domains: light fingerprints, no registrar lookups


async def attested_names(collectors, items, attested_set, org_names, ctx) -> list[str]:
    """Registrant organization names on attested domains: names the
    organization uses (a subsidiary, an acquisition's legal name). Taken from
    registrations only: an attested site on a vendor's platform carries the
    vendor's certificate, and its name must not become the organization's."""
    from .data import load as load_data
    from .orgnames import any_match

    data = load_data()
    if len(attested_set) <= ATTESTED_FULL_LIMIT:
        await collectors.rdap.fetch_deferred(attested_set)
    names: list[str] = []
    for fp, _ in items:
        n = fp.rdap.registrant_org if fp.domain in attested_set else ""
        if (n and is_meaningful(n) and not data.is_proxy_registrant(n, fp.rdap.registrar)
                and not data.is_brand_registrar(n) and not any_match(n, org_names + names)):
            names.append(n)
    note = f"attested: {len(attested_set)} domain(s) owned by the organization's word"
    if len(attested_set) > ATTESTED_FULL_LIMIT:
        note += (f"; more than {ATTESTED_FULL_LIMIT}, so fingerprinted without website/TLS and without "
                 f"registrar lookups")
    if names:
        note += f"; organization name(s) from their registrations: {', '.join(names[:8])}"
    ctx.notes.append(note)
    return names[:20]


HOSTING_MIN_OTHER = 3


def hosting_ns_domains(results: list[Result], served: dict[str, str], min_other: int = HOSTING_MIN_OTHER) -> set[str]:
    """Nameserver domains (found by reverse NS on owned domains' nameservers)
    whose served zones mostly belong to other organizations: among the zones
    with a published registrant, at least `min_other` and more than half name
    another organization. Such nameservers are a hosting service the
    organization runs (an acquired hosting business), not its own portfolio."""
    counts: dict[str, list[int]] = {}
    for r in results:
        rd = served.get(r.domain)
        if not rd:
            continue
        kinds = {e.kind for e in r.evidence}
        if not kinds & {"rdap_org", "rdap_org_sub", "whois_org", "different_org_rdap"}:
            continue
        c = counts.setdefault(rd, [0, 0])
        c[0] += 1
        c[1] += "different_org_rdap" in kinds
    return {rd for rd, (n, other) in counts.items() if other >= min_other and 2 * other > n}


def needs_registrar(r: Result) -> bool:
    """Could the registrar's record (registrant, contacts) change this result?

    Not for a domain already owned through two independent infrastructure
    matches: registrant details cannot change that, and even another
    organization's name is overridden there. Not for a domain whose only
    evidence is its name (a registrant match could lift it to needs review at
    most), unless that name is an SEC subsidiary's and the domain is in use.
    Held domains always: their classification rests on the registrant
    region."""
    if r.classification is Classification.OWNED and len(infra_channels(r.evidence)) >= 2:
        return False
    if r.status == "held/inactive":
        return True
    if any(e.kind == "subsidiary" and e.points > 0 for e in r.evidence) and (
            r.status.startswith(("active", "redirects", "mail only"))):
        # The exact name of a subsidiary in the seed's own SEC filing, in
        # use: a registrant naming the organization is control evidence, and
        # it lets the site's footer naming that subsidiary count too. Enough
        # to make it owned, not just "needs review".
        return True
    return any(e.points > 0 and channel_of(e.kind) not in ("name", "corroboration") for e in r.evidence)


def needs_delegation(r: Result) -> bool:
    """Could the registry's NS delegation change this result? Only for a
    domain not already owned, with some positive evidence (its name at
    least), and not already shown on the seed's nameservers."""
    if r.classification is Classification.OWNED:
        return False
    if any(e.kind == "namespace" for e in r.evidence):
        return False
    return any(e.points > 0 for e in r.evidence)


async def complete_delegations(collectors, scorer, items, results, tick=None, limit: int = 20):
    """Read the registry's delegation for candidates it could change, and
    score again if any differs from the NS set already held.

    A recursive resolver returns either the registry's delegation or the
    zone's own NS set, depending on what it has cached; the two differ when
    a zone served by the seed's nameservers lists a CDN's servers inside it.
    Knowing both sides makes the result independent of which one was seen."""
    deleg = getattr(collectors.resolver, "delegation_ns", None)
    auth = getattr(collectors.resolver, "authoritative_ns", None)
    if deleg is None:
        return results
    by_domain = {fp.domain: fp for fp, _ in items}
    todo = [by_domain[r.domain] for r in results
            if r.domain in by_domain and needs_delegation(r)
            and not by_domain[r.domain].delegation_ns
            # No NS answer at all can be a lame zone (delegated to nameservers
            # that don't serve it): the registry's delegation still says whose.
            and (by_domain[r.domain].ns or (by_domain[r.domain].registered is not False
                                            and not by_domain[r.domain].not_in_dns))]
    todo = [fp for fp in todo if suffix(fp.domain) and suffix(fp.domain) != fp.domain]
    if not todo:
        return results
    if tick:
        tick("registry delegations", 0, len(todo))
    sem = asyncio.Semaphore(limit)
    changed = 0

    async def one(fp: Fingerprint) -> None:
        nonlocal changed
        async with sem:
            try:
                ans = await deleg(fp.domain, suffix(fp.domain))
            except Exception as e:  # a second opinion never breaks the run
                log.debug("delegation NS for %s failed: %s", fp.domain, e)
                return
        if ans.status == "ok" and ans.records and set(ans.records) != set(fp.ns):
            fp.delegation_ns = sorted(set(ans.records))
            changed += 1
        elif ans.status == "ok" and ans.records and auth is not None:
            # The resolver gave the registry's set: the zone's own servers may
            # list another (a CDN's hosts outside, the owner's inside). Keep
            # it as the other side.
            try:
                own = await auth(fp.domain, fp.ns)
            except Exception as e:  # a second opinion never breaks the run
                log.debug("zone NS for %s failed: %s", fp.domain, e)
                return
            if own.status == "ok" and own.records and set(own.records) != set(fp.ns):
                fp.delegation_ns = sorted(set(own.records))
                changed += 1

    await asyncio.gather(*(one(fp) for fp in todo))
    return score_all(scorer, items) if changed else results


async def complete_registrars(collectors, scorer, items, results, tick=None):
    """Make the deferred registrar lookups that could matter, retry failures
    slowly (then WHOIS), and score again if anything arrived."""
    rdap = collectors.rdap
    need = {r.domain for r in results if needs_registrar(r)} & rdap.deferred()
    need |= second_look_registrars(results, rdap)
    if not need and not rdap._retry:
        return results
    if tick:
        tick("registrar lookups", 0, len(need))
    await rdap.fetch_deferred(need)
    if rdap._retry:
        await rdap.retry_failed()
    await rdap.whois_topup()
    return score_all(scorer, items)


# Second look (R2): owned domains linked only by infrastructure (no registrant,
# redirect, link, copyright or brand) get their registrar's record too, so an
# independent business that registered its own domain shows its own name and a
# subsidiary its parent's. Per registrar and run: registrars that publish
# registrants (CSC, MarkMonitor in part) are asked up to SECOND_LOOK_BUDGET
# times; ones that redact nearly everything are not asked; registrars with a
# shared daily limit get a small share.
SECOND_LOOK_BUDGET = 300
# GoDaddy and Brandsight (RDAP and WHOIS) share one daily limit across every
# address: one second look per run for both together.
SECOND_LOOK_SMALL = {"godaddy": 1, "brandsight": 1}
SECOND_LOOK_SHARED = ("godaddy", "brandsight")
SECOND_LOOK_SKIP = ("key systems", "safenames", "brandshelter")  # normalized names


def second_look_registrars(results, rdap) -> set[str]:
    deferred = rdap.deferred()
    picked: set[str] = set()
    used: Counter[str] = Counter()
    # Rows the affiliates rule waits on come first.
    for r in sorted(results, key=lambda r: not any(e.kind == "registrar_not_asked" for e in r.evidence)):
        if r.classification is not Classification.OWNED or r.domain not in deferred:
            continue
        if any(e.points > 0 and channel_of(e.kind) in ("registration", "website", "name") for e in r.evidence):
            continue
        info = r.fingerprint.rdap if r.fingerprint else None
        if info and (info.registrant_org or info.region_key()):
            continue
        reg = normalize(info.registrar if info else "")
        if any(k in reg for k in SECOND_LOOK_SKIP):
            continue
        cap = next((n for k, n in SECOND_LOOK_SMALL.items() if k in reg), SECOND_LOOK_BUDGET)
        key = "shared-limit" if any(k in reg for k in SECOND_LOOK_SHARED) else (reg or "?")
        if used[key] >= cap:
            continue
        used[key] += 1
        picked.add(r.domain)
    return picked


# RC1: several of the organization's owned domains redirecting to one site is
# a tie the organization made itself. Not enough for "owned" (business
# partners, sold units and platforms get redirects too), but such a site is
# not rejected: it goes to review for a person to look at.
CONVERGENCE_MIN = 4


def own_ns_host_counts(rows, fps, zone_side: dict[str, set[str]], seed_ns: set[str], owned: set[str],
                       inhouse: set[str]) -> Counter:
    """How many rows use each nameserver host under an owned domain (not the
    seed's own hosts): owned rows, and any row on the in-house NS domain;
    both NS sides (resolver, registry) and the zone's own answer count."""
    def all_sides(r) -> set[str]:
        fp = fps[r.domain]
        return {h.lower().rstrip(".") for h in [*fp.ns, *(fp.delegation_ns or [])]} | zone_side.get(r.domain, set())

    return Counter(h for r in rows
                   if r.domain in fps and (r.classification is Classification.OWNED or any(
                       registrable(x) in inhouse for x in all_sides(r)))
                   for h in all_sides(r)
                   if registrable(h) in owned and h not in seed_ns)


INHOUSE_ZONE_SAMPLE = 150  # owned rows on the seed's own servers whose zone is asked for its own set


# What a provider's customers get from it: its certificates, its mail and
# script services, its registrar, and hosting behind its customer-hosting
# domains (CNAME targets that many of the run's candidates point to).
SERVICE_KINDS = {"cert_org", "ct_org_current", "ct_org_historic", "spf_seed", "spf_provider", "csp_trust",
                 "csp_trust_brand", "csp_trust_one", "registrar_region", "registrar_brand", "corroboration"}
HOSTING_MIN = 20  # candidates CNAMEd to one target before it is a customer-hosting domain


def provider_service_only(results, seed: str, high: int, notes: list[str]):
    from .verify import PROVIDER_KINDS

    """At a provider seed, an owned row whose every positive sign is one its
    customers get too (above) goes to review: a customer's site on the
    provider's hosting, not the provider's own."""
    def served_by(fp) -> set[str]:
        # The domains a row's website points at (www CNAME).
        return {registrable(c.lower().rstrip(".")) for c in (fp.www_cname or [])} - {None, "", seed}

    targets: Counter[str] = Counter()
    for r in results:
        if r.fingerprint:
            for t in served_by(r.fingerprint):
                targets[t] += 1
    hosting = {t for t, n in targets.items() if n >= HOSTING_MIN}  # for redirects only
    moved = []
    for r in results:
        if r.classification is not Classification.OWNED or not r.fingerprint:
            continue
        fp = r.fingerprint
        cnames = served_by(fp)
        target = registrable(url_host(fp.web.final_url)) if fp.web.final_url else ""
        pos = [e for e in r.evidence if e.points > 0]
        if not pos:
            continue

        def service(e) -> bool:
            if e.kind in SERVICE_KINDS or e.kind in PROVIDER_KINDS:
                return True  # the latter: what the scorer itself calls the organization's service for customers
            if e.kind in ("namespace_www", "www_provider"):
                # A site on the provider's hosting: at a provider seed, a www
                # CNAME to any of its domains is what customers get (however
                # few of them this run saw), unless something else ties it.
                return True
            if e.kind in ("redirect", "redirect_provider"):
                return target in hosting
            return False

        if all(service(e) for e in pos) and any(e.kind in ("namespace_www", "www_provider", "redirect",
                                                            "redirect_provider") for e in pos):
            r.evidence.append(Evidence("provider_service_only", Strength.INFO, 0,
                                       "only what the organization gives its customers links it (its hosting, "
                                       "certificates, mail or script services): possibly a customer's site"))
            r.classification, r.score = Classification.REVIEW, min(r.score, high - 1)
            moved.append(r.domain)
    if moved:
        notes.append(f"provider: {len(moved)} owned row(s) linked only by customer services moved to review: "
                     + ", ".join(moved[:10]))
    return results


# Evidence that says nothing about today: expired certificates, the name, the
# registrar, and the bonus for kinds agreeing.
NOT_CURRENT_KINDS = {"ct_org_historic", "brand_label", "registrar_region", "registrar_brand", "corroboration"}


def redirect_to_rejected(results, seed: str, high: int, notes: list[str]):
    """An owned row whose only current sign is a redirect that ends at a site
    this run rejected (a business sold since: its old address forwards to the
    buyer's) goes to review. Not when the final site is a sign-in service."""
    from .verify import SIGNIN_SERVICES

    rejected = {r.domain for r in results if r.classification is Classification.REJECTED}
    moved = []
    for r in results:
        fp = r.fingerprint
        if r.classification is not Classification.OWNED or not fp or not fp.web.final_url:
            continue
        final = registrable(url_host(fp.web.final_url)) or ""
        if final not in rejected or final in SIGNIN_SERVICES or final in (seed, r.domain):
            continue
        pos = [e for e in r.evidence if e.points > 0]

        def current(e) -> bool:
            if e.kind in NOT_CURRENT_KINDS:
                return False
            return not (e.kind == "ct_org_current" and "expired" in e.detail)

        if any(e.kind.startswith("redirect") for e in pos) and not any(
                current(e) for e in pos if not e.kind.startswith("redirect")):
            r.evidence.append(Evidence("redirect_to_rejected", Strength.INFO, 0,
                                       f"its redirect ends at {final}, a site this run rejected, and nothing current "
                                       "besides the redirect ties it: possibly a business sold since"))
            r.classification, r.score = Classification.REVIEW, min(r.score, high - 1)
            moved.append(r.domain)
    if moved:
        notes.append(f"redirects: {len(moved)} owned row(s) ending at a rejected site moved to review: "
                     + ", ".join(moved[:10]))
    return results


def same_registrant(a, b) -> bool:
    """Both rows name the same registrant organization."""
    if not a or not b or not a.fingerprint or not b.fingerprint:
        return False
    x, y = a.fingerprint.rdap.registrant_org, b.fingerprint.rdap.registrant_org
    return bool(x and y and normalize(x) == normalize(y))


async def registrant_before_moving(collectors, scorer, items, results, notes: list[str]):
    """Owned rows about to follow a redirect into review whose registration
    was never read (the lookup is skipped while a row stands owned on
    infrastructure): ask their registrar now and score them again, so the
    registrant decides (the organization keeps it owned; anyone else, a
    hidden registrant or no answer lets it move)."""
    indep = {r.domain for r in results if r.classification is Classification.REVIEW
             and any(e.kind in ("independent_business", "other_listed_company") for e in r.evidence)}
    if not indep:
        return results
    pending = [r.domain for r in results if r.classification is Classification.OWNED and r.fingerprint
               and r.fingerprint.web.final_url
               and (registrable(url_host(r.fingerprint.web.final_url)) or "") in indep - {r.domain}
               and not scorer._registration_consulted(r.fingerprint)]
    rdap = collectors.rdap
    if not pending or not hasattr(rdap, "fetch_deferred"):
        return results
    asked = await rdap.fetch_deferred(set(pending))
    if getattr(rdap, "_retry", None):
        await rdap.retry_failed()
    await rdap.whois_topup()
    by_domain = {fp.domain: (fp, c) for fp, c in items}
    rescored = {x.domain: x for x in score_all(scorer, [by_domain[d] for d in pending if d in by_domain])}
    notes.append(f"registrar: {asked} lookup(s) for owned rows about to follow a redirect into review "
                 f"({', '.join(pending[:6])})")
    return [rescored.get(r.domain, r) if r.domain in rescored else r for r in results]


def follow_independent_targets(results, seed: str, high: int, notes: list[str], consulted=None):
    """An owned site that redirects to a site the affiliates and franchise rule
    put in review (a dealer's, a practice's) follows it, unless its own
    registration ties it to the organization."""
    from .verify import REGISTRATION_TIES

    indep = {r.domain for r in results if r.classification is Classification.REVIEW
             and any(e.kind in ("independent_business", "other_listed_company") for e in r.evidence)}
    if not indep:
        return results
    listed = {r.domain for r in results if r.classification is Classification.REVIEW
              and any(e.kind == "other_listed_company" for e in r.evidence)}
    by_domain = {r.domain: r for r in results}
    moved = []
    for r in results:
        if r.classification is not Classification.OWNED or not r.fingerprint or not r.fingerprint.web.final_url:
            continue
        target = registrable(url_host(r.fingerprint.web.final_url)) or ""
        tied = any(e.kind in REGISTRATION_TIES and e.points > 0 for e in r.evidence)
        if tied and target in listed and same_registrant(r, by_domain.get(target)):
            tied = False  # the registrant both share is what the target's own page outweighed
        if target in indep and target != r.domain and not tied:
            r.evidence.append(Evidence("independent_business", Strength.INFO, 0,
                                       f"redirects to {target}, an independently owned business's site "
                                       "(or another listed company's)"))
            r.classification, r.score = Classification.REVIEW, min(r.score, high - 1)
            moved.append(r.domain)
    if moved:
        notes.append(f"affiliates: {len(moved)} owned site(s) redirecting to an independent business's site moved "
                     f"to review: {', '.join(moved[:10])}")
    return results


def redirect_convergence(results, seed: str, review: int, notes: list[str]):
    from .data import load as load_data

    data = load_data()
    count: Counter[str] = Counter()
    for r in results:
        if r.classification is not Classification.OWNED or not r.fingerprint or not r.fingerprint.web.final_url:
            continue
        target = registrable(url_host(r.fingerprint.web.final_url)) or ""
        if target and target not in (seed, r.domain):
            count[target] += 1
    lifted = []
    for r in results:
        n = count.get(r.domain, 0)
        if n < CONVERGENCE_MIN or r.classification is not Classification.REJECTED or r.fingerprint is None \
                or r.fingerprint.registered is False:
            continue
        if r.domain in data.common_third_party or any(e.kind == "provider_customer" for e in r.evidence):
            continue
        r.evidence.append(Evidence("redirect_convergence", Strength.INFO, 0,
                                   f"{n} of the organization's owned domains redirect to it: needs a person's look"))
        r.classification, r.score = Classification.REVIEW, max(r.score, review)
        lifted.append(f"{r.domain} ({n})")
    if lifted:
        notes.append("redirects: rejected sites that several owned domains redirect to, moved to review: "
                     + ", ".join(lifted[:10]))
    return results


async def complete_own_ns_addresses(collectors, scorer, items, results, seed: str, limit: int = 200,
                                    notes: list[str] | None = None):
    """Rows in review on nameservers under the organization's own domain that
    got no address: ask each of those nameservers for it directly (they can
    disagree), look the addresses' networks up, and score again."""
    ask = getattr(collectors.resolver, "authoritative_a", None)
    if ask is None:
        return results
    by_domain = {fp.domain: fp for fp, _ in items}
    todo = [by_domain[r.domain] for r in results
            if r.classification is Classification.REVIEW and r.domain in by_domain and not by_domain[r.domain].a
            and any(e.kind == "namespace" and e.points > 0 for e in r.evidence)][:limit]
    changed = 0
    for fp in todo:
        own = [h for h in fp.ns if registrable(h.lower().rstrip(".")) == seed] or fp.ns
        try:
            ips = await ask(fp.domain, own)
        except Exception:  # noqa: BLE001 - a second opinion never breaks the run
            continue
        if not ips:
            continue
        fp.a = ips
        nbs = await asyncio.gather(*(collectors.rdap.ip(ip) for ip in ips[:3]), return_exceptions=True)
        fp.netblocks = [nb for nb in nbs if nb and not isinstance(nb, BaseException)]
        changed += 1
    if todo and notes is not None:
        notes.append(f"dns: {len(todo)} domain(s) in review on the organization's own nameservers without an "
                     f"address asked each nameserver directly; {changed} got one")
    return score_all(scorer, items) if changed else results


def registrar_note(rdap) -> str:
    """Registrar lookups made, skipped and failed (with why), back-offs."""
    if not (rdap.registrar_lookups or rdap.deferred()):
        return ""
    note = (f"rdap: {rdap.registrar_lookups} registrar lookup(s) made, {len(rdap.deferred())} not needed "
            f"(result already settled, or name evidence only)")
    reasons: dict[str, list[str]] = {}
    for (host, why), n in rdap.failure_reasons.most_common():
        reasons.setdefault(host, []).append(f"{why} ×{n}")
    if reasons:
        note += "; failed: " + "; ".join(f"{h} ({', '.join(r)})" for h, r in list(reasons.items())[:6])
    cool = rdap.cooldowns()
    if cool:
        note += "; backing off: " + ", ".join(
            f"{h} until {time.strftime('%Y-%m-%d %H:%M', time.localtime(u))}" for h, u in sorted(cool.items()))
    if rdap.registrar_failures:
        note += f"; still without registrar data: {sum(rdap.registrar_failures.values())}"
    if rdap.whois_recovered:
        note += f"; {rdap.whois_recovered} completed from the registrar's WHOIS"
    if rdap.whois_topped:
        note += (f"; {rdap.whois_topped} registrant organization(s) the registrar's RDAP left blank "
                 f"taken from its WHOIS")
    return note


def cache_note(http) -> str:
    """Where the cache is, how big, how much it answered, and any expired
    answers used because a fresh lookup failed."""
    c = http.cache
    if not c.enabled:
        return "cache: off (--no-cache)"
    s = c.stats
    note = (f"cache: {c.path} ({c.size_bytes() / 1e6:.1f} MB); {s['hit']} answer(s) from cache, "
            f"{s['stored']} stored")
    if s["pruned"]:
        note += f", {s['pruned']} expired entr{'y' if s['pruned'] == 1 else 'ies'} removed"
    if s["write_skipped"]:
        note += f", {s['write_skipped']} write(s) skipped (file busy)"
    if http.stale_hosts:
        note += "; fresh lookups failed, older cached answers used: " + ", ".join(
            f"{host} {n}" for host, n in http.stale_hosts.most_common(6))
    if http.bot_checks:
        note += (f"; {sum(http.bot_checks.values())} page(s) answered by a bot check (a copy from the last 7 days "
                 "used where there was one): " + ", ".join(h for h, _ in http.bot_checks.most_common(6)))
    return note


def hop_candidates(results: list[Result], known: set[str], seed: str, *, use_csp: bool = True,
                   use_certs: bool = True, use_redirects: bool = True, org_certs: bool = True) -> list[Candidate]:
    """Candidates named in the CSP header (own page only) or on the TLS
    certificate of owned and needs-review results, and the redirect targets
    of owned results."""
    from .collectors.tls import covers
    from .sources.base import make_candidates

    found: dict[str, Candidate] = {}
    known = set(known) | {r.domain for r in results}
    # Only proven domains vouch for a certificate: two needs-review domains on
    # one vendor certificate (athletics sites on the vendor's shared
    # certificate) would otherwise make it look like ours.
    ours = {seed} | {r.domain for r in results if r.classification is Classification.OWNED}

    def add(cands: list[Candidate]):
        for c in cands:
            if c.domain in known:
                continue
            if c.domain in found:
                for k, v in c.sources.items():
                    found[c.domain].add_source(k, v)
            else:
                found[c.domain] = c

    for r in sorted(results, key=lambda r: (r.classification is not Classification.OWNED, r.domain)):
        if r.classification not in (Classification.OWNED, Classification.REVIEW) or r.fingerprint is None:
            continue
        f = r.fingerprint
        if use_redirects and r.classification is Classification.OWNED:
            # Where an owned domain sends its visitors: often a new brand of the
            # same organization. Verified like any other candidate.
            later = [h for h in chain_domains(f.web) if h != r.domain]
            if later:
                add(make_candidates(later[-1:], "redirect-target", seed, f"{r.domain} redirects to it"))
        if use_csp and own_page(f.web, r.domain):  # a redirecting domain's CSP is its target's
            add(make_candidates(f.web.csp_domains, "csp", seed, f"named in the CSP of {r.domain}"))
        cert = f.cert
        if (use_certs and cert.fetched and cert.has_scts
                and (covers(cert.sans, r.domain) or covers(cert.sans, "www." + r.domain))):
            # A certificate naming several other domains, none of them known
            # to be ours, is a shared one (a CDN, or a vendor hosting the
            # site): its names are the vendor's customers, not sister domains.
            # Not when an owned domain serves it and a CA issued it to the
            # organization itself (`org_certs`; a provider's own certificate
            # can name its customers).
            issued_to_org = org_certs and r.classification is Classification.OWNED and any(
                e.kind in ("cert_org", "cert_org_sub") and e.points > 0 for e in r.evidence)
            others = {registrable(x) for x in cert.sans} - {None, r.domain}
            shared = len(others) > 50 or (len(others) > 3 and not others & ours and not issued_to_org)
            if not shared:
                add(make_candidates(cert.sans, "cert-san", seed, f"on the TLS certificate of {r.domain}"))
    return list(found.values())


CT_SAN_BUDGET = 20  # owned domains per run whose current CT certificates are read for sister names


async def ct_san_candidates(http, results: list[Result], known: set[str], seed: str, timeout: float,
                            notes: list[str]) -> list[Candidate]:
    """C6: names from the current CT certificates of owned domains whose live
    certificate names only themselves (a CDN edge or a renewal may serve a
    narrower certificate than the one in the logs). Same shared-certificate
    test as for live certificates; issued to the organization first."""
    from .sources.base import make_candidates
    from .sources.crtsh import crtsh_json

    ours = {r.domain for r in results if r.classification is Classification.OWNED} | {seed}
    pick = [r for r in results if r.classification is Classification.OWNED and r.fingerprint
            and r.fingerprint.cert.fetched
            and not ({registrable(x) for x in r.fingerprint.cert.sans} - {None, r.domain})]
    pick.sort(key=lambda r: not any(e.kind in ("cert_org", "ct_org_current") and e.points > 0 for e in r.evidence))
    found: dict[str, Candidate] = {}
    asked = 0
    for r in pick[:CT_SAN_BUDGET]:
        rows = await crtsh_json(http, {"q": r.domain, "exclude": "expired"}, timeout)
        asked += 1
        for row in rows or []:
            names = [n.strip().lstrip("*.").lower() for n in str(row.get("name_value") or "").split("\n") if n.strip()]
            if not any(n == r.domain or n.endswith("." + r.domain) for n in names):
                continue
            others = {registrable(n) for n in names} - {None, r.domain}
            if len(others) > 50 or (len(others) > 3 and not others & ours):
                continue  # a shared certificate (CDN, vendor)
            for c in make_candidates(names, "ct-san", seed, f"on a current CT certificate of {r.domain}"):
                if c.domain not in known and c.domain not in found:
                    found[c.domain] = c
    if asked:
        notes.append(f"ct-san: current CT certificates of {asked} owned domain(s) whose live certificate names only "
                     f"themselves: {len(found)} new name(s)")
    return list(found.values())


def csp_candidates(results: list[Result], known: set[str], seed: str) -> list[Candidate]:
    """Candidates from the CSP headers of owned and needs-review results (one hop)."""
    return hop_candidates(results, known, seed, use_csp=True, use_certs=False, use_redirects=False)


def listed_separately(names: list[str], listed: set[str], family: list[str]) -> list[str]:
    """The names (Wikidata's subsidiaries) that are companies listed with SEC
    in their own right and that the Exhibit 21 and GLEIF family do not name."""
    from .orgnames import any_match, normalize

    return [n for n in names if len(normalize(n).split()) >= 2 and normalize(n) in listed
            and not any_match(n, family)]


async def listed_companies(http, settings) -> set[str]:
    """Normalized names of every company SEC lists with a ticker (cached a
    week); empty when SEC is not asked."""
    if not settings.sec_user_agent:
        return set()
    from .orgnames import normalize
    from .sources.edgar import TICKERS, sec_title

    try:
        r = await http.get(TICKERS, headers={"User-Agent": settings.sec_user_agent}, ttl=7 * 86400)
        return {normalize(sec_title(v.get("title", ""))) for v in r.json().values()} if r.ok else set()
    except Exception:  # noqa: BLE001 - a filter never breaks the run
        return set()


async def drop_other_registrants(http, settings, names, org_names, family, notes):
    """A learned name that is itself a different company listed with SEC (a
    licensee, a partner, a business since sold: 'Zyntara Vacations Inc.'
    on a Zyntara certificate) is not an acquisition: it is not learned. The
    organization's own names, its Exhibit 21 subsidiaries and its GLEIF family
    stay."""
    if not names or not settings.sec_user_agent:
        return names
    from .orgnames import any_match, normalize

    titles = await listed_companies(http, settings)
    keep, dropped = [], []
    for name, origin in names:
        n = normalize(name)
        if len(n.split()) >= 2 and n in titles and not any_match(name, [*org_names, *family]):
            dropped.append(name)
        else:
            keep.append((name, origin))
    if dropped:
        notes.append(f"acq-ct: not learned, a different company listed with SEC: {', '.join(dropped)}")
    return keep


def acquisition_names(results: list[Result], org_names: list[str], limit: int = 5) -> list[tuple[str, str]]:
    """(name, owned domain) for acquired companies: names on the certificate or
    registration of owned domains proven by two or more infrastructure matches,
    when they are not the seed's own names. Learned from evidence, not guessed."""
    from .data import load as load_data
    from .orgnames import any_match, normalize
    from .verify import infra_channels

    data = load_data()
    out: list[tuple[str, str]] = []
    ranked = sorted((r for r in results if r.classification is Classification.OWNED and r.fingerprint),
                    key=lambda r: (-r.score, r.domain))
    for r in ranked:
        if len(infra_channels(r.evidence)) < 2:
            continue
        f = r.fingerprint
        names = []
        if f.cert.subject_org and f.cert.has_scts:
            names.append(f.cert.subject_org)
        if f.rdap.registrant_org and not data.is_proxy_registrant(f.rdap.registrant_org, f.rdap.registrar):
            names.append(f.rdap.registrant_org)
        for n in names:
            norm = normalize(n)
            if (not is_meaningful(n) or any_match(n, org_names) or data.is_shared_hosting_org(n)
                    or data.is_brand_registrar(n) or (len(norm.split()) < 2 and len(norm) < 8)):
                continue  # the seed's own name, a provider, or too short to search safely
            if any(same_org(n, x) for x, _ in out):
                continue
            out.append((n, r.domain))
            if len(out) >= limit:
                return out
    return out
