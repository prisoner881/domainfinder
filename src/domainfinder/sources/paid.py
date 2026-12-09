"""Paid providers: SecurityTrails and DomainTools Iris Investigate.

Both are completely inert without their API key: enabled() is false, the
pipeline never calls them, and no request is sent. With a key, every answer is
cached for a week (keys and signatures never reach the cache), only one page
is fetched per search, and every domain they return still goes through full
verification, so a paid source cannot add an unverified domain.

Respect each provider's terms on storing and redistributing data, and never
log the key: error notes are scrubbed of it.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from datetime import UTC, datetime
from urllib.parse import quote

from ..data import load as load_data
from ..domains import registrable
from ..http import json_answer
from ..models import Candidate, Evidence, Strength
from ..orgnames import normalize
from .base import Source, SourceContext, make_candidates
from .reverse_ns import SHARED_NS_COUNT, combine, pivot_hosts

log = logging.getLogger(__name__)

TTL = 7 * 86400
MAX_ORGS = 2  # organization names searched (the first ones known: --org, certificate, registrant)
MAX_NS = 3  # nameserver hosts pivoted on
MAX_MX = 2  # mail hosts pivoted on


def _unique_orgs(names: list[str]) -> list[str]:
    out, seen = [], set()
    for n in names:
        k = normalize(n)
        if k and k not in seen:
            seen.add(k)
            out.append(n)
    return out[:MAX_ORGS]


class _KeyedSource(Source):
    paid = True
    key_env: str = ""
    _http = None  # the run's HTTP client, for ns_usage() (set by bind())

    def _key(self) -> str:
        return ""

    def _secrets(self) -> list[str]:
        return [self._key()]

    def enabled(self) -> bool:
        return bool(self._key())

    def disabled_reason(self) -> str:
        return f"no API key (set {self.key_env})"

    def bind(self, http) -> None:
        """Give ns_usage() (which has no context argument) the run's HTTP client."""
        self._http = http

    def _scrub(self, text: str) -> str:
        for s in self._secrets():
            if s:
                text = text.replace(s, "<key>")
        return text


# --------------------------------------------------------------------------- SecurityTrails


class SecurityTrailsSource(_KeyedSource):
    """SecurityTrails (https://docs.securitytrails.com), key in the ``APIKEY`` header.

    Calls (first page only):
      * POST /v1/domains/list  {"filter": {"whois_organization": ORG}}  reverse WHOIS
      * GET  /v1/domain/{seed}/associated                                associated domains
      * POST /v1/domains/list  {"filter": {"ns": NS_HOST}}               reverse NS (+ count → ns_usage)
      * POST /v1/domains/list  {"filter": {"mx": MX_HOST}}               reverse MX

    SecurityTrails' list answers do not say which registrant matched, so its
    domains carry no evidence of their own: verification reads each one's
    registration, DNS and certificates like any other candidate.
    """

    name = "securitytrails"
    description = "SecurityTrails: reverse WHOIS / NS / MX, associated domains (paid key)"
    key_env = "SECURITYTRAILS_API_KEY"
    BASE = "https://api.securitytrails.com/v1"

    def _key(self) -> str:
        return self.settings.securitytrails_key

    def _headers(self) -> dict[str, str]:
        return {"APIKEY": self._key(), "Accept": "application/json"}

    @staticmethod
    def _domains(data: dict) -> set[str]:
        out = set()
        for row in data.get("records") or []:
            name = (row.get("hostname") or row.get("domain") or row.get("host")) if isinstance(row, dict) else row
            rd = registrable(str(name or ""))
            if rd:
                out.add(rd)
        return out

    def _failed(self, ctx: SourceContext, what: str, r) -> None:
        msg = ""
        try:
            data = r.json() if r.text else {}
            if isinstance(data, dict):
                msg = str(data.get("message") or data.get("error") or "")[:200]
        except ValueError:
            pass
        ctx.notes.append(self._scrub(f"securitytrails: {what} failed (HTTP {r.status or r.error}) {msg}".rstrip()))

    async def _filter(self, http, flt: dict):
        """(the answer, the Response); the answer is None on any failure."""
        url = f"{self.BASE}/domains/list?include_ips=false&page=1"
        body = {"filter": flt}
        r = await http.post_json(url, body, cache_payload=body, ttl=TTL, timeout=60, retries=1,
                                 headers=self._headers(), valid=lambda resp: json_answer(resp, "records"))
        try:
            data = r.json() if r.text else {}
        except ValueError:
            data = {}
        if not r.ok or not isinstance(data, dict) or "records" not in data:
            return None, r
        return data, r

    async def ns_usage(self, ns_host: str) -> int | None:
        # The pipeline calls this outside its per-source error guard: never raise.
        if self._http is None:
            return None
        try:
            data, _ = await self._filter(self._http, {"ns": ns_host.lower().rstrip(".")})
            return int(data["record_count"]) if data is not None else None
        except Exception:
            log.debug("securitytrails ns_usage failed for %s", ns_host, exc_info=True)
            return None

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        found: dict[str, Candidate] = {}
        seed = ctx.seed.domain

        def add(cands: list[Candidate]) -> None:
            for c in cands:
                m = found.setdefault(c.domain, Candidate(domain=c.domain))
                for k, v in c.sources.items():
                    m.add_source(k, v)

        # Reverse WHOIS on the organization's names.
        orgs = _unique_orgs(ctx.org_names)
        if not orgs:
            ctx.notes.append("securitytrails: no organization name known for the seed (use --org); "
                             "reverse WHOIS skipped")
        for org in orgs:
            data, r = await self._filter(ctx.http, {"whois_organization": org})
            if data is None:
                self._failed(ctx, f"reverse WHOIS for {org!r}", r)
                return list(found.values())  # bad key, no credits, outage: stop rather than repeat it
            doms = self._domains(data)
            ctx.notes.append(f"securitytrails: {len(doms)} domain(s) with WHOIS organization {org!r}"
                             f" (of {data.get('record_count', len(doms))})")
            add(make_candidates(sorted(doms), self.name, seed, f"WHOIS organization {org!r}"))

        # Associated domains (SecurityTrails' own grouping, usually a shared WHOIS contact).
        r = await ctx.http.get(f"{self.BASE}/domain/{quote(seed)}/associated", params={"page": 1},
                               headers=self._headers(), ttl=TTL, timeout=60, retries=1,
                               valid=lambda resp: json_answer(resp, "records"))
        try:
            data = r.json() if r.ok and r.text else None
        except ValueError:
            data = None
        if isinstance(data, dict) and "records" in data:
            doms = self._domains(data)
            ctx.notes.append(f"securitytrails: {len(doms)} associated domain(s)")
            add(make_candidates(sorted(doms), self.name, seed, "associated domain"))
        else:
            self._failed(ctx, "associated domains", r)

        # Reverse NS on the seed's own (non-shared) nameservers.
        hosts, how = pivot_hosts(ctx.seed.ns, seed, MAX_NS)
        results = []
        for h in hosts:
            data, r = await self._filter(ctx.http, {"ns": h.lower().rstrip(".")})
            if data is None:
                self._failed(ctx, f"reverse NS for {h}", r)
                continue
            count = data.get("record_count")
            if how == "union" and isinstance(count, int) and count >= SHARED_NS_COUNT:
                ctx.notes.append(f"securitytrails: {h} serves {count} domains (shared DNS); its domains not used")
                continue
            results.append(self._domains(data))
        if results:
            add(make_candidates(sorted(combine(results, how)), self.name, seed, f"shares NS ({how})"))

        # Reverse MX, only on the seed's own mail hosts (or with a tenant-specific one).
        dl = load_data()
        mx = [h for h in ctx.seed.mx if not dl.is_shared_mail(h) or ctx.seed.mail_tenants]
        for h in mx[:MAX_MX]:
            data, r = await self._filter(ctx.http, {"mx": h.lower().rstrip(".")})
            if data is None:
                self._failed(ctx, f"reverse MX for {h}", r)
                continue
            add(make_candidates(sorted(self._domains(data)), self.name, seed, f"shares MX {h}"))

        ctx.notes.append(f"securitytrails: {len(found)} candidate domain(s)")
        return list(found.values())


# --------------------------------------------------------------------------- DomainTools


def _iris_ok(resp) -> bool:
    """A cacheable Iris answer: a `response` object and no error (errors can come with HTTP 200)."""
    try:
        data = resp.json()
    except ValueError:
        return False
    return (isinstance(data, dict) and isinstance(data.get("response"), dict)
            and not data.get("error") and not data["response"].get("error"))


class DomainToolsSource(_KeyedSource):
    """DomainTools Iris Investigate (https://docs.domaintools.com/api/iris/investigate/).

    GET /v1/iris-investigate/ (first page only, up to 500 domains each):
      * ?registrant_org=ORG       reverse WHOIS. Iris matches substrings, so
                                  results whose registrant organization is not
                                  exactly one of the seed's names (after
                                  normalization) are dropped.
      * ?email_domain=SEED        WHOIS or SOA e-mail addresses at the seed
      * ?nameserver_host=NS       NS pivot (+ total_count → ns_usage)

    Authentication: with DOMAINTOOLS_API_USERNAME set, each request is
    HMAC-SHA256 signed (the key itself is never sent); with only
    DOMAINTOOLS_API_KEY, the key goes in the X-Api-Key header. Never in a URL.

    A kept reverse-WHOIS result carries the same evidence as a current
    WhoisXML match (whois_org, strong).
    """

    name = "domaintools"
    description = "DomainTools Iris: reverse WHOIS, e-mail domain and NS pivots (paid key)"
    key_env = "DOMAINTOOLS_API_KEY"
    HOST = "https://api.domaintools.com"
    PATH = "/v1/iris-investigate/"

    def _key(self) -> str:
        return self.settings.domaintools_key

    def _secrets(self) -> list[str]:
        return [self.settings.domaintools_key]

    def _auth(self) -> tuple[dict[str, str], dict[str, str]]:
        """(extra query parameters, headers) for one request."""
        user = self.settings.domaintools_user
        if user:
            ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            sig = hmac.new(self._key().encode(), (user + ts + self.PATH).encode(), hashlib.sha256).hexdigest()
            return {"api_username": user, "timestamp": ts, "signature": sig}, {}
        return {}, {"X-Api-Key": self._key()}

    async def _investigate(self, http, query: dict[str, str]) -> tuple[dict | None, str]:
        """The `response` object of one search, or (None, why)."""
        extra, headers = self._auth()
        r = await http.get(self.HOST + self.PATH, params={**query, **extra}, cache_params=query,
                           headers=headers, ttl=TTL, timeout=60, retries=1, cache_404=False, valid=_iris_ok)
        try:
            data = r.json() if r.text else {}
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        resp = data.get("response") if isinstance(data.get("response"), dict) else {}
        err = data.get("error") or resp.get("error")
        if r.ok and resp and not err:
            return resp, ""
        why = f"HTTP {r.status or r.error}"
        if isinstance(err, dict):
            why += f"; error {err.get('code', '')} {str(err.get('message', ''))[:200]}".rstrip()
        return None, why

    @staticmethod
    def _too_many(why: str) -> bool:
        return "error 413" in why

    async def ns_usage(self, ns_host: str) -> int | None:
        if self._http is None:
            return None
        try:
            resp, why = await self._investigate(self._http, {"nameserver_host": ns_host.lower().rstrip(".")})
            if resp is None:
                # "More than 10000 matched" comes back as error 413: certainly shared.
                return 10_001 if self._too_many(why) else None
            return int(resp.get("total_count"))
        except Exception:
            log.debug("domaintools ns_usage failed for %s", ns_host, exc_info=True)
            return None

    @staticmethod
    def _registrant_org(row: dict) -> str:
        v = row.get("registrant_org")
        if isinstance(v, dict):
            v = v.get("value")
        return str(v or "")

    @staticmethod
    def _rows(resp: dict) -> list[dict]:
        return [x for x in resp.get("results") or [] if isinstance(x, dict)]

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        found: dict[str, Candidate] = {}
        seed = ctx.seed.domain

        def add(cands: list[Candidate]) -> None:
            for c in cands:
                found.setdefault(c.domain, Candidate(domain=c.domain)).add_source(self.name, c.sources[self.name])

        def failed(what: str, why: str) -> None:
            ctx.notes.append(self._scrub(f"domaintools: {what} failed ({why})"))

        # Reverse WHOIS, kept only where the registrant organization is the seed's.
        orgs = _unique_orgs(ctx.org_names)
        names = {normalize(n) for n in ctx.org_names} - {""}
        if not orgs:
            ctx.notes.append("domaintools: no organization name known for the seed (use --org); "
                             "reverse WHOIS skipped")
        for org in orgs:
            resp, why = await self._investigate(ctx.http, {"registrant_org": org})
            if resp is None:
                failed(f"reverse WHOIS for {org!r}", why)
                if self._too_many(why):
                    continue
                return list(found.values())  # bad key, no credits, outage: stop rather than repeat it
            kept = dropped = 0
            for row in self._rows(resp):
                rd = registrable(str(row.get("domain") or ""))
                if not rd or rd == seed:
                    continue
                reg = self._registrant_org(row)
                # Exact after normalization: same_org's "leading run" rule would
                # let "<Org> Employees Credit Union" through a substring search.
                if not (reg and normalize(reg) in names):
                    dropped += 1
                    continue
                kept += 1
                c = found.setdefault(rd, Candidate(domain=rd))
                c.add_source(self.name, f"registrant organization {reg!r}")
                if not any(h.kind == "whois_org" for h in c.hints):
                    c.hints.append(Evidence("whois_org", Strength.STRONG, 60,
                                            f"DomainTools: registrant organization is {reg!r} (current WHOIS)"))
            more = "; more results not fetched" if resp.get("has_more_results") else ""
            ctx.notes.append(f"domaintools: {kept} domain(s) with registrant organization {org!r}; "
                             f"{dropped} with another organization containing the text dropped{more}")

        # WHOIS or SOA e-mail addresses at the seed's domain.
        resp, why = await self._investigate(ctx.http, {"email_domain": seed})
        if resp is None:
            failed("e-mail domain pivot", why)
        else:
            doms = [str(r.get("domain") or "") for r in self._rows(resp)]
            add(make_candidates(doms, self.name, seed, f"WHOIS or SOA e-mail at {seed}"))

        # NS pivot on the seed's own (non-shared) nameservers.
        hosts, how = pivot_hosts(ctx.seed.ns, seed, MAX_NS)
        results = []
        for h in hosts:
            resp, why = await self._investigate(ctx.http, {"nameserver_host": h.lower().rstrip(".")})
            if resp is None:
                failed(f"NS pivot for {h}", why)
                continue
            total = resp.get("total_count")
            if how == "union" and isinstance(total, int) and total >= SHARED_NS_COUNT:
                ctx.notes.append(f"domaintools: {h} serves {total} domains (shared DNS); its domains not used")
                continue
            results.append({d for d in (registrable(str(r.get("domain") or "")) for r in self._rows(resp)) if d})
        if results:
            add(make_candidates(sorted(combine(results, how)), self.name, seed, f"shares NS ({how})"))

        ctx.notes.append(f"domaintools: {len(found)} candidate domain(s)")
        return list(found.values())
