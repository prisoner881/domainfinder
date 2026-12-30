"""RDAP for domains (registry, then the registrar's server) and IP networks."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from collections import Counter
from typing import Any

from ..contacts import contact, norm_email, norm_phone, norm_street
from ..domains import clean, url_host
from ..http import Http, json_answer
from ..models import Netblock, RdapInfo

log = logging.getLogger(__name__)

IANA_DNS = "https://data.iana.org/rdap/dns.json"
IANA_V4 = "https://data.iana.org/rdap/ipv4.json"
IANA_V6 = "https://data.iana.org/rdap/ipv6.json"
RDAP_ORG = "https://rdap.org"
NO_RDAP_SERVICE = "no RDAP service for this TLD"
BOOTSTRAP_TTL = 7 * 86400
RDAP_TTL = 3 * 86400
ACCEPT = {"Accept": "application/rdap+json, application/json"}


# ---------------------------------------------------------------- vCard ---

def vcard_fields(entity: dict[str, Any]) -> dict[str, Any]:
    """Pull fn/org/adr out of a jCard, tolerating short or malformed arrays."""
    out: dict[str, Any] = {"fn": "", "org": "", "region": "", "country": "", "kind": "",
                           "emails": [], "tels": [], "streets": []}
    va = entity.get("vcardArray")
    if not isinstance(va, list) or len(va) < 2 or not isinstance(va[1], list):
        return out
    for item in va[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        name = str(item[0]).lower()
        params = item[1] if isinstance(item[1], dict) else {}
        value = item[3]
        if name == "fn" and isinstance(value, str):
            out["fn"] = value.strip()
        elif name == "org":
            if isinstance(value, list):
                value = " ".join(str(v) for v in value if v)
            out["org"] = str(value or "").strip()
        elif name == "kind" and isinstance(value, str):
            out["kind"] = value.lower()
        elif name == "email":
            e = norm_email(value)
            if e:
                out["emails"].append(e)
        elif name == "tel":
            t = norm_phone(value if isinstance(value, str) else "")
            if t:
                out["tels"].append(t)
        if name == "adr" and isinstance(value, list) and len(value) > 5:
            st = norm_street(value[2], value[3], value[5])
            if st:
                out["streets"].append(st)
        if name == "adr":
            cc = params.get("cc")
            if isinstance(cc, str):
                out["country"] = cc.strip().upper()
            if isinstance(value, list):
                if len(value) > 4 and isinstance(value[4], str):
                    out["region"] = value[4].strip()
                if len(value) > 6 and isinstance(value[6], str) and value[6].strip() and not out["country"]:
                    c = value[6].strip()
                    out["country"] = c.upper() if len(c) == 2 else c
            label = params.get("label")
            if not out["region"] and isinstance(label, str):
                out["label"] = label
    return out


def walk_entities(obj: dict[str, Any]):
    for e in obj.get("entities") or []:
        if isinstance(e, dict):
            yield e
            yield from walk_entities(e)


def _roles(e: dict[str, Any]) -> list[str]:
    r = e.get("roles") or []
    return [str(x).lower() for x in r] if isinstance(r, list) else []


def _placeholder(value: str) -> bool:
    from ..data import load as load_data

    return load_data().is_privacy_proxy(value)


def parse_domain(d: dict[str, Any], info: RdapInfo, source: str) -> None:
    info.available = True
    info.sources.append(source)
    for e in walk_entities(d):
        roles = _roles(e)
        v = vcard_fields(e)
        _collect_contacts(info, roles, v)
        if "registrar" in roles:
            name = v["org"] or v["fn"]
            if name and not info.registrar:
                info.registrar = name
            for pid in e.get("publicIds") or []:
                if isinstance(pid, dict) and "iana" in str(pid.get("type", "")).lower():
                    info.registrar_iana_id = str(pid.get("identifier", ""))
        if "registrant" in roles:
            org = v["org"] or (v["fn"] if v["kind"] == "org" else "")
            if org and not info.registrant_org:
                info.registrant_org = org
            if v["fn"] and not info.registrant_name:
                info.registrant_name = v["fn"]
            # Registries put placeholders like "REDACTED FOR PRIVACY" in these
            # fields; a placeholder is an unknown region, not a region.
            if v["region"] and not info.registrant_region and not _placeholder(v["region"]):
                info.registrant_region = v["region"]
            if v["country"] and not info.registrant_country and not _placeholder(v["country"]):
                info.registrant_country = v["country"]
    for ev in d.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") == "registration" and not info.created:
            info.created = str(ev.get("eventDate", ""))[:10]
    st = d.get("status")
    if isinstance(st, list):
        for s in st:
            if s not in info.status:
                info.status.append(str(s))
    if not info.nameservers:
        info.nameservers = sorted(
            {clean(n.get("ldhName", "")) for n in d.get("nameservers") or [] if isinstance(n, dict) and n.get("ldhName")}
        )


CONTACT_ROLES = ("registrant", "administrative", "technical", "billing")
REGISTRAR_ROLES = ("registrar", "abuse", "reseller", "sponsor", "proxy")


def _collect_contacts(info: RdapInfo, roles: list[str], v: dict[str, Any]) -> None:
    values = v["emails"] + v["tels"] + v["streets"]
    if not values:
        return
    if any(r in REGISTRAR_ROLES for r in roles):
        for x in values:
            if x not in info.registrar_contacts:
                info.registrar_contacts.append(x)
        return
    # A privacy/proxy service's contact data is shared by all its customers.
    if _placeholder(v["org"]) or _placeholder(v["fn"]):
        return
    for role in (r for r in CONTACT_ROLES if r in roles):
        c = contact(role, (v["emails"] or [None])[0], (v["tels"] or [None])[0], (v["streets"] or [None])[0])
        if c and c not in info.contacts:
            info.contacts.append(c)


def merge_info(info: RdapInfo, extra: RdapInfo) -> None:
    """Fill what `info` lacks from `extra` (registrant fields, contacts)."""
    for f in ("registrant_org", "registrant_name", "registrant_region", "registrant_country"):
        if not getattr(info, f) and getattr(extra, f):
            setattr(info, f, getattr(extra, f))
    for c in extra.contacts:
        if c not in info.contacts:
            info.contacts.append(c)
    for x in extra.registrar_contacts:
        if x not in info.registrar_contacts:
            info.registrar_contacts.append(x)
    info.sources += [s for s in extra.sources if s not in info.sources]


def related_links(d: dict[str, Any], self_url: str, domain: str = "") -> list[str]:
    out = []
    for link in d.get("links") or []:
        if not isinstance(link, dict):
            continue
        href = link.get("href") or ""
        if link.get("rel") == "related" and "rdap" in str(link.get("type", "rdap")) and href.startswith("http"):
            if domain and "/domain/" not in href.lower():
                # Some registries link the registrar's RDAP base, not its record
                # for the domain (.sg: 'https://rdap.registrar.example/v1/').
                href = href.rstrip("/") + "/domain/" + domain.lower()
            if href.rstrip("/").lower() != self_url.rstrip("/").lower():
                out.append(href)
    return out


# ------------------------------------------------------------- bootstrap ---

def _local_host(host: str) -> bool:
    """localhost, or a loopback, private or link-local IP address."""
    import ipaddress

    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified


class Bootstrap:
    def __init__(self, http: Http):
        self.http = http
        self._dns: dict[str, str] | None = None
        self._ip: list[tuple[ipaddress._BaseNetwork, str]] | None = None
        self._lock = asyncio.Lock()

    async def _load(self, url: str) -> list:
        r = await self.http.get(url, ttl=BOOTSTRAP_TTL, valid=json_answer)
        if not r.ok:
            return []
        try:
            return r.json().get("services") or []
        except (ValueError, AttributeError):
            return []

    async def domain_base(self, domain: str) -> str | None:
        async with self._lock:
            if self._dns is None:
                self._dns = {}
                for svc in await self._load(IANA_DNS):
                    if len(svc) >= 2 and svc[1]:
                        url = next((u for u in svc[1] if u.startswith("https")), svc[1][0])
                        for tld in svc[0]:
                            self._dns[tld.lower()] = url
        tld = domain.rsplit(".", 1)[-1]
        return self._dns.get(tld)

    async def ip_base(self, ip: str) -> str | None:
        async with self._lock:
            if self._ip is None:
                self._ip = []
                for url in (IANA_V4, IANA_V6):
                    for svc in await self._load(url):
                        if len(svc) >= 2 and svc[1]:
                            base = next((u for u in svc[1] if u.startswith("https")), svc[1][0])
                            for cidr in svc[0]:
                                try:
                                    self._ip.append((ipaddress.ip_network(cidr), base))
                                except ValueError:
                                    pass
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        best = None
        for net, base in self._ip:
            if a.version == net.version and a in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, base)
        return best[1] if best else None


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def rdap_object(r, cls: str, need_entities: bool = False) -> bool:
    """A real RDAP object of class `cls` ('domain', 'ip network'), not an error
    or a stub that a rate-limited server answered with HTTP 200. Only such
    answers are cached; anything else is treated as a failed lookup."""
    try:
        d = r.json()
    except ValueError:
        return False
    if not isinstance(d, dict) or d.get("errorCode"):
        return False
    if str(d.get("objectClassName", "")).lower() != cls:
        return False
    return not need_entities or bool(d.get("entities"))


def registrar_answer(r) -> bool:
    return rdap_object(r, "domain", need_entities=True)


def not_rdap_page(r) -> bool:
    """An answer that is an HTML page, not RDAP JSON (RDAP 404s carry JSON or nothing)."""
    ctype = (r.headers or {}).get("content-type", "").lower()
    head = (r.text or "").lstrip()[:200].lower()
    return "html" in ctype or head.startswith(("<!doctype html", "<html"))


def domain_answer(r) -> bool:
    return rdap_object(r, "domain")


def ip_answer(r) -> bool:
    return rdap_object(r, "ip network")


SHARED_LIMIT = ("godaddy", "brandsight", "wild west domains")  # one small daily quota for RDAP and WHOIS
COOLDOWN_KEY = "registrar-cooldown "
MIN_COOLDOWN, MAX_COOLDOWN, DEFAULT_COOLDOWN = 60, 3 * 86400, 3600
RETRY_IN = re.compile(r"(\d+)\s*(second|sec|minute|min|hour|day)s?", re.I)
UNIT = {"sec": 1, "second": 1, "min": 60, "minute": 60, "hour": 3600, "day": 86400}


def retry_after_seconds(r) -> int:
    """How long a registrar asked us to stay away: the Retry-After header, or
    a phrase like "retry after 24 hours" in the answer; one hour if neither."""
    v = (r.headers.get("retry-after") or "").strip()
    secs = None
    if v.isdigit():
        secs = int(v)
    else:
        m = RETRY_IN.search(r.text or "")
        if m:
            secs = int(m.group(1)) * UNIT[m.group(2).lower()]
    return max(MIN_COOLDOWN, min(MAX_COOLDOWN, secs if secs is not None else DEFAULT_COOLDOWN))


def _rate_limited(r) -> bool:
    if r.status == 429 or r.failed_status == 429:
        return True
    try:
        d = r.json()
    except ValueError:
        return False
    return isinstance(d, dict) and str(d.get("errorCode", "")) == "429"


_MAX_REUSE = {False: 1 << 16, True: 1 << 96}  # addresses: a /16 in IPv4, a /32 in IPv6


def _hosting_net(n: Netblock) -> bool:
    from ..data import load as load_data
    from ..sources.reverse_ns import CDN_NETBLOCK
    return load_data().is_shared_hosting_net(n) or bool(CDN_NETBLOCK.search(f"{n.name} {n.org}"))


def _net_size(n: Netblock) -> int | None:
    import ipaddress
    try:
        return int(ipaddress.ip_address(n.end)) - int(ipaddress.ip_address(n.start)) + 1
    except ValueError:
        return None


class RdapClient:
    """RDAP lookups: the registry's record, then (for registrant details and
    contacts) the registrar's.

    Registrars rate limit, some for a day at a time. So registrar lookups can
    be deferred (`defer_registrar`) and made later only for the domains whose
    result they could change (`fetch_deferred`); a registrar that answers
    429 is left alone until the time it names, across runs (the time is kept
    in the cache), and its cached answers are used meanwhile; failed lookups
    get a slower second try, then (`whois_fallback`) the registrar's WHOIS."""

    def __init__(self, http: Http):
        self.http = http
        self.bootstrap = Bootstrap(http)
        self._nets: list[Netblock] = []
        self.registrar_failures: Counter[str] = Counter()  # host -> lookups still without the registrar's data
        self.failure_reasons: Counter[tuple[str, str]] = Counter()  # (host, reason) of failed lookups
        self.defer_registrar = False
        self.whois_fallback = False
        self.registrar_lookups = 0  # registrar lookups attempted (cache hits included)
        self.whois_recovered = 0
        self.whois_topped = 0  # registrant organizations filled in from WHOIS when RDAP left it blank
        self._topup: list[tuple[RdapInfo, str]] = []  # (info, domain): RDAP answered, organization blank
        self._retry: list[tuple[str, RdapInfo, str]] = []  # (registrar URL, info to complete, domain)
        self._late: list[tuple[str, RdapInfo, str]] = []  # still failing after the second try: one try at the end
        self._registry_failed: list[tuple[str, RdapInfo]] = []  # registry lookups that failed: one retry at the end
        self._deferred: dict[str, tuple[str, RdapInfo]] = {}  # domain -> (registrar URL, info)
        self._cool: dict[str, float] = {}  # registrar host -> back off until (epoch seconds)
        self._ip_locks: dict[str, asyncio.Lock] = {}
        self.seed_orgs: list[str] = []  # the seed's organization names (set by the pipeline)

    # ------------------------------------------------------------- domains
    async def domain(self, domain: str) -> RdapInfo:
        info = await self._domain_once(domain)
        if info.error and info.error not in (NO_RDAP_SERVICE, "not found in RDAP"):
            # The registry did not answer (a timeout, a bad gateway): one more
            # try at the end of the run, so a lost registrant (for or against)
            # does not decide by chance.
            if not hasattr(self, "_registry_failed"):
                self._registry_failed = []
            self._registry_failed.append((domain, info))
        return info

    async def retry_registry(self, per_run: int = 300) -> tuple[int, list[str]]:
        """One slow retry for registry lookups that failed, filling the same
        RdapInfo objects in place; returns (asked, the domains recovered)."""
        pending, self._registry_failed = getattr(self, "_registry_failed", []), []
        got: list[str] = []
        for d, info in pending[:per_run]:
            new = await self._domain_once(d)
            if new.error:
                continue
            info.__dict__.update(new.__dict__)
            if d in self._deferred:
                self._deferred[d] = (self._deferred[d][0], info)  # the registrar lookup completes this object
            got.append(d)
        return len(pending[:per_run]), got

    async def _domain_once(self, domain: str) -> RdapInfo:
        info = RdapInfo()
        base = await self.bootstrap.domain_base(domain)
        url = _join(base, f"domain/{domain}") if base else f"{RDAP_ORG}/domain/{domain}"
        r = await self.http.get_follow(url, headers=ACCEPT, ttl=RDAP_TTL, retries=2, valid=domain_answer)
        if r.status == 404 and not_rdap_page(r):
            # A web server's HTML error page in place of RDAP's answer (seen
            # for a whole ccTLD at once) is a failed lookup, not "not found".
            info.error = "RDAP unavailable (HTTP 404 web page, not an RDAP answer)"
            return info
        if r.status == 404:
            # A TLD with no RDAP service in IANA's bootstrap file (.de, .ch):
            # there is no registrar to wait for, only the registry's WHOIS.
            info.error = NO_RDAP_SERVICE if not base else "not found in RDAP"
            return info
        if not r.ok:
            info.error = f"RDAP unavailable (HTTP {r.status or r.error})"
            return info
        try:
            data = r.json()
        except ValueError:
            info.error = "RDAP returned non-JSON"
            return info
        if not isinstance(data, dict) or data.get("errorCode"):
            info.error = f"RDAP error {data.get('errorCode') if isinstance(data, dict) else ''}"
            return info
        parse_domain(data, info, url_host(r.url) or url)
        # The registrar's RDAP often carries registrant fields the registry lacks.
        for href in related_links(data, r.url, domain)[:1]:
            if self.defer_registrar:
                self._deferred[domain] = (href, info)
            elif not await self._registrar(href, info):
                self._retry.append((href, info, domain))
            elif not info.registrant_org:
                self._topup.append((info, domain))
        return info

    def deferred(self) -> set[str]:
        return set(self._deferred)

    async def fetch_deferred(self, domains, spacing: float = 0.25) -> int:
        """Make the deferred registrar lookups for `domains`: one registrar
        at a time per host, `spacing` seconds apart. Failures are queued for
        retry_failed(). Returns how many lookups were made."""
        by_host: dict[str, list[tuple[str, RdapInfo, str]]] = {}
        for d in sorted(domains):
            item = self._deferred.pop(d, None)
            if item:
                by_host.setdefault(url_host(item[0]) or item[0], []).append((item[0], item[1], d))

        async def one_host(items: list[tuple[str, RdapInfo, str]]) -> None:
            for i, (href, info, d) in enumerate(items):
                if i and spacing:
                    await asyncio.sleep(spacing)
                if not await self._registrar(href, info):
                    self._retry.append((href, info, d))
                elif not info.registrant_org:
                    self._topup.append((info, d))

        await asyncio.gather(*(one_host(items) for items in by_host.values()))
        return sum(len(v) for v in by_host.values())

    async def retry_failed(self, spacing: float = 1.0, per_host: int = 300) -> int:
        """A slower second try for registrar lookups that failed, one request
        at a time per registrar, `spacing` seconds apart; never for a registrar
        we are backing off from. What still fails goes to the registrar's
        WHOIS when `whois_fallback` is on. Completes the RdapInfo objects in
        place (the fingerprints hold them); returns how many were recovered."""
        pending, self._retry = self._retry, []
        by_host: dict[str, list[tuple[str, RdapInfo, str]]] = {}
        for item in pending:
            by_host.setdefault(url_host(item[0]) or item[0], []).append(item)

        async def one_host(host: str, items: list[tuple[str, RdapInfo, str]]) -> int:
            done = 0
            for i, (href, info, d) in enumerate(items[:per_host]):
                ok = False
                if not self._cooling(host):
                    if i and spacing:
                        await asyncio.sleep(spacing)
                    ok = await self._registrar(href, info, first=False)
                if not ok and self.whois_fallback:
                    ok = await self._whois(d, info)
                    self.whois_recovered += ok
                if ok:
                    self.registrar_failures[host] -= 1
                    done += 1
                else:
                    self._late.append((href, info, d))
            if self.registrar_failures[host] <= 0:
                del self.registrar_failures[host]
            return done

        results = await asyncio.gather(*(one_host(h, items) for h, items in by_host.items()))
        return sum(results)

    async def retry_late(self, per_run: int = 200) -> int:
        """One last try, at the end of the run, for registrar lookups that
        failed twice (a slow registrar's answer has often reached the shared
        cache by then). Not for a registrar we are backing off from."""
        pending, self._late = self._late, []
        got = 0
        for href, info, d in pending[:per_run]:
            host = url_host(href) or href
            if self._cooling(host):
                continue
            if await self._registrar(href, info, first=False):
                got += 1
                self.registrar_failures[host] -= 1
                if self.registrar_failures[host] <= 0:
                    del self.registrar_failures[host]
        return got

    async def whois_topup(self, per_run: int = 1000) -> int:
        """Registrar lookups that answered with the registrant organization
        blank: some registrars redact it in RDAP but still publish it in their
        WHOIS. Ask the WHOIS (when `whois_fallback` is on), filling only what
        is missing. Returns how many organizations arrived."""
        pending, self._topup = self._topup, []
        if not self.whois_fallback:
            return 0
        got = 0
        # GoDaddy's and Brandsight's WHOIS share their RDAP's small daily limit.
        pending = [(i, d) for i, d in pending if not any(k in (i.registrar or "").lower() for k in SHARED_LIMIT)]
        for info, d in pending[:per_run]:
            before = info.registrant_org
            await self._whois(d, info)
            if info.registrant_org and not before:
                got += 1
        self.whois_topped += got
        return got

    async def _registrar(self, href: str, info: RdapInfo, first: bool = True) -> bool:
        """One registrar lookup into `info`. Returns True when its data arrived
        (fresh, cached, or an older cached answer after a failed lookup)."""
        host = url_host(href) or href
        if first:
            self.registrar_lookups += 1
        if _local_host(host):
            # Some registries name 127.0.0.1 or a private address as the
            # registrar's RDAP server: never a lookup on this machine or network.
            self._fail(host, "registrar RDAP server is a local address", first)
            return False
        if self._cooling(host):
            hit = await self.http.peek_shared(href)  # no request to the registrar while backing off
            if hit is not None and registrar_answer(hit):
                parse_domain(hit.json(), info, host)
                if hit.stale_age:
                    self.http.stale_hosts[host] += 1
                return True
            self._fail(host, "backing off (rate limited)", first)
            return False
        # A registrar's 404 for a domain its registry lists is the registrar
        # failing (a bad evening at its RDAP server), not an answer: never kept.
        rr = await self.http.get_follow(href, headers=ACCEPT, ttl=RDAP_TTL, retries=0, valid=registrar_answer,
                                        cache_404=False)
        if _rate_limited(rr):
            self._cool_down(host, rr)
        if rr.ok and registrar_answer(rr):
            parse_domain(rr.json(), info, url_host(rr.url) or host)
            if rr.stale_age and first:
                self.failure_reasons[(host, f"HTTP {rr.failed_status or 'no answer'}, older cached answer used")] += 1
            return True
        reason = "HTTP 429 (rate limited)" if _rate_limited(rr) else (
            f"HTTP {rr.status}" if rr.status else (rr.error.split(":")[0] or "no answer"))
        self._fail(host, reason, first)
        return False

    def _fail(self, host: str, reason: str, first: bool) -> None:
        if first:
            self.registrar_failures[host] += 1
            self.failure_reasons[(host, reason)] += 1

    def _cooling(self, host: str) -> bool:
        until = self._cool.get(host)
        if until is None:
            saved = self.http.cache.get(COOLDOWN_KEY + host, 0)
            until = float(saved.get("until", 0)) if isinstance(saved, dict) else 0.0
            self._cool[host] = until
        return until > time.time()

    def _cool_down(self, host: str, r) -> None:
        until = time.time() + retry_after_seconds(r)
        if until > self._cool.get(host, 0):
            self._cool[host] = until
            self.http.cache.set(COOLDOWN_KEY + host, {"until": until})
            log.info("registrar RDAP %s rate limited us; backing off until %s", host,
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(until)))

    def cooldowns(self) -> dict[str, float]:
        """Registrar hosts we are backing off from, with the time it ends."""
        now = time.time()
        return {h: u for h, u in self._cool.items() if u > now}

    async def _whois(self, domain: str, info: RdapInfo) -> bool:
        from .whois import registrar_whois

        before = (info.registrant_org, info.registrant_region, len(info.contacts))
        try:
            got = await registrar_whois(domain, self.http.cache)
        except Exception as e:  # noqa: BLE001 - a WHOIS problem must never sink the run
            log.debug("whois fallback for %s failed: %s", domain, e)
            return False
        if got is None:
            return False
        merge_info(info, got)
        return (info.registrant_org, info.registrant_region, len(info.contacts)) != before

    def _seed_block(self, n: Netblock) -> bool:
        from ..orgnames import any_match
        orgs = getattr(self, "seed_orgs", None)
        return bool(orgs and n.org and any_match(n.org, orgs))

    def _known_net(self, ip: str) -> Netblock | None:
        """The most specific network already learned that contains `ip`.
        Large blocks (bigger than a /16, or a /32 in IPv6) are not reused
        unless a CDN, cloud or hosting provider runs them: a carrier's /8
        holds many smaller customer reassignments (a distributor's /25 inside
        AT&T's 12.0.0.0/8), and answering from the parent made the result
        depend on which address was looked up first. A provider's block is
        shared hosting whatever lies inside it, so reusing it costs nothing."""
        best, best_size = None, None
        for n in self._nets:
            if not n.contains(ip):
                continue
            size = _net_size(n)
            if size is None:
                continue
            if size > _MAX_REUSE[":" in ip] and (not _hosting_net(n) or self._seed_block(n)):
                # A large block of the seed's own (a carrier's) holds its
                # customers' reassignments: ask for the address itself.
                continue
            if best is None or size < best_size:
                best, best_size = n, size
        return best

    async def ip(self, ip: str) -> Netblock | None:
        hit = self._known_net(ip)
        if hit:
            return hit
        lock = self._ip_locks.setdefault(ip.rsplit(".", 1)[0], asyncio.Lock())
        async with lock:
            hit = self._known_net(ip)
            if hit:
                return hit
            base = await self.bootstrap.ip_base(ip)
            url = _join(base, f"ip/{ip}") if base else f"{RDAP_ORG}/ip/{ip}"
            r = await self.http.get_follow(url, headers=ACCEPT, ttl=RDAP_TTL * 2, retries=2, valid=ip_answer)
            if not r.ok:
                return None
            try:
                data = r.json()
            except ValueError:
                return None
            nb = parse_ip(data, url_host(r.url) or "")
            if nb and nb.start and nb.end:
                self._nets.append(nb)
            return nb


def _rir_from_host(host: str) -> str:
    for rir in ("arin", "ripe", "apnic", "lacnic", "afrinic"):
        if rir in host:
            return rir
    return host


def parse_ip(d: dict[str, Any], host: str = "") -> Netblock | None:
    if not isinstance(d, dict) or d.get("errorCode"):
        return None
    nb = Netblock(
        handle=str(d.get("handle") or ""),
        name=str(d.get("name") or ""),
        start=str(d.get("startAddress") or ""),
        end=str(d.get("endAddress") or ""),
        country=str(d.get("country") or ""),
        rir=_rir_from_host(host or str(d.get("port43") or "")),
    )
    cidrs = []
    for c in d.get("cidr0_cidrs") or []:
        if isinstance(c, dict):
            pfx = c.get("v4prefix") or c.get("v6prefix")
            if pfx and c.get("length") is not None:
                cidrs.append(f"{pfx}/{c['length']}")
    if not cidrs and nb.start and nb.end:
        try:
            cidrs = [
                str(n)
                for n in ipaddress.summarize_address_range(ipaddress.ip_address(nb.start), ipaddress.ip_address(nb.end))
            ][:3]
        except (ValueError, TypeError):
            pass
    nb.cidr = ", ".join(cidrs)
    org = ""
    by_role: dict[str, str] = {}
    for e in walk_entities(d):
        v = vcard_fields(e)
        name = v["org"] or v["fn"]
        if not name:
            continue
        for role in _roles(e):
            by_role.setdefault(role, name)
    for role in ("registrant", "customer", "administrative", "technical"):
        if role in by_role:
            org = by_role[role]
            break
    if not org:
        for rem in d.get("remarks") or []:
            desc = rem.get("description") if isinstance(rem, dict) else None
            if isinstance(desc, list) and desc:
                org = str(desc[0])
                break
    nb.org = org
    return nb
