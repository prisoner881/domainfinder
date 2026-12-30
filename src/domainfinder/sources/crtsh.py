"""Certificate Transparency via crt.sh: by organization name and by seed domain."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from ..domains import label, registrable
from ..http import Http, json_answer
from ..source_proxy import CURRENT as SOURCE_PROXY
from .crtsh_db import describe
from ..models import Candidate
from ..orgnames import org_fits_brand, same_org
from .base import CtOrgHit, Source, SourceContext, make_candidates

log = logging.getLogger(__name__)

CRTSH = "https://crt.sh/"
CT_TTL = 3 * 86400
# Issuers that only do domain validation never carry O=; skip them when
# looking for the seed's organization name.
DV_ISSUERS = re.compile(r"let's encrypt|letsencrypt|zerossl|\bR3\b|\bE[1-9]\b|\bR1[0-4]\b|domain validat|\bDV\b|"
                        r"cpanel|amazon|google trust|gts ca|cloudflare", re.I)


def _variants(params: dict[str, str]) -> list[tuple[str, dict[str, str]]]:
    """URL forms to try, in order. crt.sh intermittently answers one form of a
    large query with 404/502/504 while another form of the same query works."""
    out = [(CRTSH, {**params, "output": "json"}), (CRTSH + "json", dict(params))]
    if "exclude" in params:  # last resort: include expired certs (filtered later)
        bare = {k: v for k, v in params.items() if k != "exclude"}
        out += [(CRTSH + "json", bare), (CRTSH, {**bare, "output": "json"})]
    return out


WEB_CAP = 10_000  # crt.sh's web API stops every search at 10,000 identities


class CtRows(list):
    """crt.sh rows, with where they came from and whether the row limit cut them off."""

    def __init__(self, rows=(), backend: str = "web", cap: int = WEB_CAP):
        super().__init__(rows)
        self.backend = backend
        self.cap = cap

    @property
    def truncated(self) -> bool:
        if self.backend == "database":  # exact: identities fetched vs the LIMIT
            return sum(int(r.get("result_count") or 1) for r in self) >= self.cap
        return len(self) >= self.cap - 10


def merge_earlier(rows: list[dict], earlier: list[dict], current_only: bool = False) -> list[dict]:
    """A cut-off answer, plus what earlier cut-off answers to the same search
    saw. A search past the row limit returns an arbitrary part, another one
    each time; a certificate once logged stays a fact. Of the earlier rows,
    the latest one per organization and common name is kept."""
    def key(r: dict) -> tuple[str, str]:
        return str(r.get("name_value") or ""), str(r.get("common_name") or "")

    seen = {key(r) for r in rows}
    today = _now().strftime("%Y-%m-%dT%H:%M:%S")
    kept: dict[tuple[str, str], dict] = {}
    for r in earlier:
        k, until = key(r), str(r.get("not_after") or "")
        if k in seen or (current_only and until < today):
            continue
        if k not in kept or until > str(kept[k].get("not_after") or ""):
            kept[k] = r
    return [*rows, *kept.values()]


async def crtsh_json(http: Http, params: dict[str, str], timeout: float) -> CtRows | None:
    """A crt.sh search: the public database first, the web API if that fails."""
    from .crtsh_db import CURRENT

    db = CURRENT.get()
    if db is not None and SOURCE_PROXY.get():
        rows = await _crtsh_via_source_cache(http, params, db)
        if rows is not None:
            return rows
        if any(k in params for k in WINDOW_PARAMS):
            return None  # the web API ignores a window: no fallback for a windowed search
        # The shared cache had neither a fresh nor an earlier answer (a large
        # organization's search timed out there, say): an earlier database
        # answer of our own, then the web API, as without the shared cache.
        stale = http.cache.get_stale(f"CTDB {db.limit} " + json.dumps(params, sort_keys=True))
        if stale is not None and isinstance(stale[0], list):
            http.stale_hosts["crt.sh (database)"] += 1
            return CtRows(stale[0], "database", db.limit)
        found = await _crtsh_web(http, params, timeout)
        return None if found is None else CtRows(found, "web", WEB_CAP)
    if db is not None and not db.disabled_reason:
        key = f"CTDB {db.limit} " + json.dumps(params, sort_keys=True)
        cached = http.cache.get(key, CT_TTL)
        if isinstance(cached, list):
            return CtRows(cached, "database", db.limit)
        rows = await db.search(params, timeout)
        if rows is not None:
            if CtRows(rows, "database", db.limit).truncated:
                earlier = http.cache.get_stale(key)
                if earlier is not None and isinstance(earlier[0], list):
                    rows = merge_earlier(rows, earlier[0], current_only=params.get("exclude") == "expired")
            http.cache.set(key, rows)
            return CtRows(rows, "database", db.limit)
    found = await _crtsh_web(http, params, timeout)
    web = None if found is None else CtRows(found, "web", WEB_CAP)
    if db is not None and (web is None or web.truncated):
        # An expired database answer beats none. It also beats a web answer
        # cut off at its row limit, which adds the certificates issued since.
        stale = http.cache.get_stale(f"CTDB {db.limit} " + json.dumps(params, sort_keys=True))
        if stale is not None and isinstance(stale[0], list):
            http.stale_hosts["crt.sh (database)"] += 1
            ids = {r.get("id") for r in stale[0]}
            return CtRows([*stale[0], *(r for r in web or () if r.get("id") not in ids)], "database", db.limit)
    return web


# 50,000 database rows can run past 20 MB (one organization: 20.1 MB); a cut answer does not parse.
CT_MAX_BYTES = 200_000_000


async def _crtsh_via_source_cache(http: Http, params: dict[str, str], db) -> CtRows | None:
    """The database search through the shared cache, which runs it with our row limit (its ``limit``
    extension), keeps the answer, merges earlier cut-off answers and stands in with an earlier one
    when the database fails; the web API's answer (``X-Crtsh-Route: web``) is cut off at 10,000."""
    r = await http.get(CRTSH, params={**params, "output": "json", "limit": str(db.limit)},
                       timeout=(db.search_timeout or 300) + 60, retries=1, store=False, valid=json_answer,
                       max_bytes=CT_MAX_BYTES)
    if not r.ok or not json_answer(r):
        log.info("crt.sh %s through the source cache: %s", describe(params), r.status or r.error)
        return None
    try:
        rows = json.loads(r.text)
    except ValueError:
        return None
    route = r.headers.get("x-crtsh-route", "database")
    db.via_cache[route] += 1
    if route == "web":
        return CtRows(rows, "web", WEB_CAP)
    # crt.sh cancelled the full search and the cache asked again with its own
    # 10,000-row cap: a cut-off answer at that cap, not at ours.
    cap = r.headers.get("x-crtsh-limit", "")
    return CtRows(rows, "database", int(cap) if cap.isdigit() else db.limit)


async def _crtsh_web(http: Http, params: dict[str, str], timeout: float) -> list[dict] | None:
    last = ""
    for url, p in _variants(params):
        # Failures are never cached: crt.sh's 404s are transient, not "no data".
        r = await http.get(url, params=p, ttl=CT_TTL, timeout=timeout, retries=2, cache_404=False,
                           valid=json_answer)  # an HTML error page with HTTP 200 must not be cached
        ctype = r.headers.get("content-type", "")
        if not r.ok or ("json" not in ctype and not r.text.lstrip().startswith(("[", "{"))):
            last = f"HTTP {r.status or r.error}"
            log.debug("crt.sh %s %s failed: %s", url, p, last)
            continue
        try:
            data = json.loads(r.text) if r.text.strip() else []
        except ValueError:
            last = "non-JSON answer"
            continue
        if isinstance(data, list):
            return data
    log.info("crt.sh %s failed in every URL form (%s)", params, last)
    return None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return None


def collect_org_hits(rows: list[dict], org_names: list[str], hits: dict[str, CtOrgHit], current_window_days: int = 400) -> None:
    cutoff = _now() - timedelta(days=current_window_days)
    for row in rows:
        o = str(row.get("name_value") or "")
        if org_names and not any(same_org(o, n) for n in org_names):
            continue  # crt.sh's O= search is fuzzy; keep only real matches
        cn = str(row.get("common_name") or "")
        rd = registrable(cn)
        if not rd:
            continue
        h = hits.setdefault(rd, CtOrgHit(org=o.strip()))
        h.count += 1
        na = str(row.get("not_after") or "")
        if na > h.latest_not_after:
            h.latest_not_after = na
        dt = _parse_dt(na)
        if dt and dt >= cutoff:
            h.current = True


def search_forms(names: list[str]) -> list[list[str]]:
    """How to search crt.sh for each name. Its search ignores '&' but not
    'and': 'Zyntara & Quillon' finds both spellings, 'Zyntara and Quillon'
    only its own. So a name with 'and' is searched with '&', and again as
    written when that answer is cut off at the row limit."""
    out: list[list[str]] = []
    done: set[str] = set()
    for name in names:
        amp = re.sub(r"(?i)\s+and\s+", " & ", name)
        if amp.lower() in done:
            continue
        done.add(amp.lower())
        out.append([amp] if amp == name else [amp, name])
    return out


WINDOW_PARAMS = ("not_after_from", "not_after_to", "id_from", "id_to")
MAX_WINDOWS = 48


def expiry_windows(current_only: bool, today: date | None = None) -> list[tuple[str, str]]:
    """(not_after_from, not_after_to) pairs, "" for an open end, along the
    partitions of crt.sh's certificate table (cheap to search one at a time):
    everything before 2014, one per year 2014-2026, one per quarter 2027-2029,
    then 2030 on. A current-certificates search starts at this year."""
    today = today or date.today()
    edges = ["2014-01-01"] + [f"{y}-01-01" for y in range(2015, 2028)]
    edges += [f"{y}-{m:02d}-01" for y in range(2027, 2030) for m in (4, 7, 10)]
    edges += [f"{y}-01-01" for y in (2028, 2029, 2030)]
    edges = sorted(set(edges))
    out = [("", edges[0])] + list(zip(edges, edges[1:])) + [(edges[-1], "")]
    if current_only:
        start = f"{today.year}-01-01"
        out = [w for w in out if not w[1] or w[1] > start]
    return out


def _halves(w: tuple[str, str]) -> list[tuple[str, str]]:
    """A closed window split at its middle day; open windows, and windows of a
    week or less, are not split."""
    a, b = w
    if not a or not b:
        return []
    try:
        d0, d1 = date.fromisoformat(a), date.fromisoformat(b)
    except ValueError:
        return []
    if (d1 - d0).days <= 7:
        return []
    mid = (d0 + (d1 - d0) / 2).replace(day=1) if (d1 - d0).days > 62 else d0 + (d1 - d0) / 2
    mid = mid.isoformat()
    return [(a, mid), (mid, b)]


async def windowed_search(http: Http, params: dict[str, str], timeout: float, failed: list[str] | None = None,
                          unasked: list[str] | None = None) -> tuple[list[CtRows], int]:
    """The search again, one expiry window at a time: first every base window,
    newest first (the certificates that matter most are never left out by the
    budget); then, with what is left of MAX_WINDOWS, a window still at its
    limit is split in halves, and a branch is split further only while its
    halves bring new registrable domains. Returns the answers and how many
    windows were still cut off; windows that got no answer go to `failed`,
    windows the budget left unasked to `unasked`."""
    def label_of(w):
        return f"{w[0] or '…'}..{w[1] or '…'}"

    lost: list[tuple[str, str]] = []  # windows that got no answer, asked again at the end

    async def ask(w, record=True):
        p = dict(params)
        if w[0]:
            p["not_after_from"] = w[0]
        if w[1]:
            p["not_after_to"] = w[1]
        rows = await crtsh_json(http, p, timeout)
        if rows is None and record:
            lost.append(w)
        return rows

    seen: set[str] = set()

    def fresh(rows) -> int:
        new = {registrable(n.strip().lstrip("*.").lower()) for r in rows
               for n in str(r.get("name_value") or r.get("common_name") or "").split("\n")} - {"", None} - seen
        seen.update(new)
        return len(new)

    answers: list[CtRows] = []
    to_split: list[tuple[str, str]] = []
    asked = cut = 0
    for w in reversed(expiry_windows(params.get("exclude") == "expired")):
        asked += 1
        rows = await ask(w)
        if rows is None:
            continue
        answers.append(rows)
        fresh(rows)
        if rows.truncated:  # judged against the limit it was answered under (X-Crtsh-Limit)
            to_split.append(w)
    while to_split:
        w = to_split.pop(0)
        halves = _halves(w)
        if not halves:
            cut += 1
            continue
        if asked + len(halves) > MAX_WINDOWS:
            cut += 1
            if unasked is not None:
                unasked.extend(label_of(h) for h in halves)
            continue
        for h in halves:
            asked += 1
            rows = await ask(h)
            if rows is None:
                continue
            answers.append(rows)
            gained = fresh(rows)
            if rows.truncated:
                if gained:
                    to_split.append(h)  # still cut and still finding domains: split further
                else:
                    cut += 1  # cut, but nothing new here: leave this branch
    # Windows that got no answer are usually one-off failures: ask each once
    # more; one lost twice is asked in halves (smaller answers fail less).
    for w in list(lost):
        rows = await ask(w, record=False)
        if rows is not None:
            answers.append(rows)
            fresh(rows)
            continue
        halves = _halves(w)
        for h in halves or [w]:
            rows = await ask(h, record=False) if halves else None
            if rows is None:
                if failed is not None:
                    failed.append(label_of(h))
                continue
            answers.append(rows)
            fresh(rows)
            if rows.truncated:
                cut += 1
    return answers, cut


class CrtshOrgSource(Source):
    name = "crtsh-org"
    description = "crt.sh: certificates whose Subject O= is the seed's organization"

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        if not ctx.org_names:
            ctx.notes.append("crtsh-org: no organization name known for the seed (use --org)")
            return []
        hits: dict[str, CtOrgHit] = {}
        # The organization's own former legal names (a renamed company's older
        # certificates) are searched after its current ones.
        names = ctx.org_names[:3] + [n for n in ctx.former_names[:2] if n not in ctx.org_names]
        match = ctx.org_names + ctx.former_names
        former = {n.lower() for n in ctx.former_names if n not in ctx.org_names}
        current_found: set[str] | None = None
        for forms in search_forms(names):
            if current_found is None and any(f.lower() in former or f.lower().replace(" & ", " and ") in former
                                             for f in forms):
                current_found = set(hits)  # the current names come first
            for extra in ({"exclude": "expired"}, {}):
                for org in forms:
                    rows = await crtsh_json(ctx.http, {"O": org, **extra}, self.settings.crtsh_timeout)
                    if rows is None:
                        ctx.notes.append(f"crtsh-org: query O={org!r} {extra or ''} failed")
                        continue
                    collect_org_hits(rows, match, hits)
                    # The web API standing in for a database search that got no
                    # answer (crt.sh's statement timeout on a large organization)
                    # is no complete answer, however few rows it gave: ask by
                    # expiry windows as for a cut-off answer.
                    stand_in = rows.backend == "web" and bool(SOURCE_PROXY.get())
                    if not rows.truncated and not stand_in:
                        break  # the first form finds everything the next one does
                    if stand_in:
                        ctx.notes.append(f"crtsh-org: O={org!r} {extra or ''} got no database answer (the web API "
                                         f"stood in with {len(rows):,} rows): asked by expiry windows")
                    if SOURCE_PROXY.get():
                        # Past the row limit crt.sh returns an arbitrary slice, another one
                        # each run: ask again one expiry window at a time (the shared
                        # cache's window parameters), each window under its own limit.
                        lost: list[str] = []
                        skipped: list[str] = []
                        windows, cut = await windowed_search(ctx.http, {"O": org, **extra},
                                                             self.settings.crtsh_timeout, lost, skipped)
                        for w in windows:
                            collect_org_hits(w, match, hits)
                        ctx.notes.append(f"crtsh-org: O={org!r} {extra or ''} past the {rows.cap:,}-row limit: asked "
                                         f"again in {len(windows)} expiry window(s)"
                                         + (f", {cut} still cut off" if cut else "")
                                         + (f"; no answer for {', '.join(lost)}" if lost else "")
                                         + (f"; not asked (window budget): {', '.join(skipped)}" if skipped else ""))
                        continue
                    route = "database" if rows.backend == "database" else "web API"
                    ctx.notes.append(f"crtsh-org: O={org!r} hit the {rows.cap:,}-row limit of crt.sh's "
                                     f"{route}; results truncated")
        if current_found is not None:
            added = set(hits) - current_found
            if len(added) >= FORMER_FLOOD_MIN and len(added) > FORMER_FLOOD_RATIO * max(len(current_found), 1):
                # A former name on many times more domains than the current
                # ones: a company that still issues its customers' certificates
                # under it (a hosting or marketing-cloud business), not its own.
                for d in added:
                    hits.pop(d, None)
                ctx.notes.append(f"crtsh-org: the former name(s) found {len(added):,} more domains, over "
                                 f"{FORMER_FLOOD_RATIO}x the {len(current_found):,} of the current name(s): "
                                 "its certificates are its customers', not used")
        hits.pop(ctx.seed.domain, None)
        ctx.ct_org_domains.update(hits)
        out = make_candidates(hits.keys(), self.name, ctx.seed.domain)
        for c in out:
            h = hits[c.domain]
            c.sources[self.name] = f"{h.count} cert(s) O={h.org}, latest expiry {h.latest_not_after[:10]}"
        return out


FORMER_FLOOD_MIN = 1000  # domains a former name adds before it can be judged a customers' name
FORMER_FLOOD_RATIO = 10  # ... and over this many times what the current names found


class CrtshDomainSource(Source):
    name = "crtsh-san"
    description = "crt.sh: other registrable domains in the SANs of the seed's certificates"

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        seed = ctx.seed.domain
        names: Counter[str] = Counter()
        now = _now()
        seen_certs: set = set()
        for q in (seed, f"%.{seed}"):
            rows = await crtsh_json(ctx.http, {"q": q, "exclude": "expired"}, self.settings.crtsh_timeout)
            if rows is None:
                ctx.notes.append(f"crtsh-san: query {q!r} failed")
                continue
            for row in rows:
                regs = sorted({rd for rd in (registrable(n) for n in str(row.get("name_value") or "").split("\n")) if rd})
                for rd in regs:
                    if rd != seed:
                        names[rd] += 1
                # Current certificates covering the seed and other domains: one
                # party proved control of all of them to the CA (scorer evidence).
                na = _parse_dt(str(row.get("not_after") or ""))
                key = tuple(regs)
                if seed in regs and len(regs) > 1 and na and na >= now and key not in seen_certs:
                    seen_certs.add(key)
                    for rd in regs:
                        if rd != seed:
                            lst = ctx.ct_cocerts.setdefault(rd, [])
                            if len(lst) < 5:
                                lst.append(list(regs))
        out = make_candidates(names.keys(), self.name, seed)
        for c in out:
            c.sources[self.name] = f"in SANs of {names[c.domain]} current cert(s) naming {seed}"
        return out


async def seed_org_from_ct(http: Http, seed: str, timeout: float = 120.0, max_certs: int = 6) -> list[str]:
    """The seed's legal name from Subject O= of its recent OV/EV certificates.

    A certificate for the seed's own site (the seed itself, www.seed or a
    wildcard for it) always counts. A certificate for another subdomain counts
    only when its organization name fits the seed's name (org_fits_brand):
    such names are often delegated to service providers (marketing, e-mail,
    help-desk platforms) whose certificates carry the provider's own
    organization. A seed with DV certificates on its own site and a marketing
    platform's OV certificates on click.mail.example.com would otherwise be
    taken for the platform, and the platform's customers would become
    candidates; "Example Foods, Inc." on intranet.example.com still names it."""
    rows = await crtsh_json(http, {"q": seed, "exclude": "expired"}, timeout)
    if not rows:
        return []
    own_site = {seed, "www." + seed}
    brand = label(seed)

    def is_own(row) -> bool:
        names = {str(n).strip().lower().lstrip("*.") for n in
                 [row.get("common_name") or "", *str(row.get("name_value") or "").split("\n")]}
        return bool(names & own_site)

    candidates = []
    for row in rows:
        cn = str(row.get("common_name") or "").lower()
        if registrable(cn.lstrip("*.")) != seed or DV_ISSUERS.search(str(row.get("issuer_name") or "")):
            continue
        candidates.append((is_own(row), str(row.get("not_before") or ""), row.get("id")))
    # The seed's own site first, then the newest.
    candidates.sort(key=lambda c: (c[0], c[1]), reverse=True)
    picks = [(own, cid) for own, _, cid in candidates[:max_certs] if cid]
    orgs: Counter[str] = Counter()

    from .crtsh_db import CURRENT

    db = CURRENT.get()

    async def one(cid):
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        cert = None
        if db is not None and not db.disabled_reason and not SOURCE_PROXY.get():  # the cache asks the database
            der = await db.certificate_der(int(cid))
            if der:
                try:
                    cert = x509.load_der_x509_certificate(der)
                except ValueError:
                    cert = None
        if cert is None:
            r = await http.get(CRTSH, params={"d": str(cid)}, ttl=30 * 86400, timeout=60, retries=2, cache_404=False)
            if not r.ok or "BEGIN CERTIFICATE" not in r.text:
                return None
            try:
                cert = x509.load_pem_x509_certificate(r.text.encode())
            except ValueError:
                return None
        try:
            o = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            return str(o[0].value).strip() if o else None
        except (ValueError, IndexError):
            return None

    for (own, _), o in zip(picks, await asyncio.gather(*(one(cid) for _, cid in picks))):
        if o and (own or org_fits_brand(o, brand)):
            orgs[o] += 1
    return [o for o, _ in orgs.most_common()]
