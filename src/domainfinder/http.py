"""Polite async HTTP: per-host concurrency and spacing, backoff, Retry-After, cache."""

from __future__ import annotations

import asyncio
import email.utils
import logging
import random
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from . import USER_AGENT
from .cache import Cache
from .domains import join_url, url_host

log = logging.getLogger(__name__)

# host → (max concurrent requests, minimum seconds between request starts)
HOST_LIMITS: dict[str, tuple[int, float]] = {
    "crt.sh": (2, 1.0),
    "rdap.org": (2, 0.5),
    "api.hackertarget.com": (1, 1.5),
    "api.viewdns.info": (1, 1.0),
    "data.sec.gov": (2, 0.15),
    "www.sec.gov": (2, 0.15),
    "efts.sec.gov": (2, 0.15),
    "query.wikidata.org": (1, 1.0),
    "dns.google": (8, 0.0),
    "cloudflare-dns.com": (8, 0.0),
}
DEFAULT_LIMIT = (4, 0.0)
RDAP_LIMIT = (3, 0.15)


def rate_share() -> int:
    """How many runs share this machine's addresses (DOMAINFINDER_RATE_SHARE, default 1):
    registrars limit an address, so each run takes that share of the pace."""
    import os

    try:
        return max(1, int(os.environ.get("DOMAINFINDER_RATE_SHARE", "1") or 1))
    except ValueError:
        return 1
RETRY_STATUSES = {429, 500, 502, 503, 504}
# Through the source cache: it keeps to each source's limits itself, for every address it sends from.
# RDAP servers keep RDAP_LIMIT all the same: some registrars limit a whole network, not one address.
SOURCE_PROXY_LIMIT = (16, 0.0)
MAX_RETRY_AFTER = 60.0


@dataclass
class Response:
    status: int
    url: str
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""
    cached: bool = False  # served from the on-disk cache, no request sent
    stale_age: float = 0.0  # > 0: an expired cached answer, used because the fresh lookup failed
    failed_status: int = 0  # with stale_age: the status of the fresh lookup that failed (0: no answer)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:
        import json

        return json.loads(self.text)

    def to_cache(self) -> dict[str, Any]:
        return {"status": self.status, "url": self.url, "text": self.text, "headers": self.headers}

    @classmethod
    def from_cache(cls, d: dict[str, Any]) -> "Response":
        return cls(status=d["status"], url=d["url"], text=d.get("text", ""), headers=d.get("headers", {}), cached=True)


def json_answer(r: "Response", key: str | None = None) -> bool:
    """A cacheable JSON answer: parses, and (if `key`) is an object with that
    key. For APIs that report errors with HTTP 200."""
    try:
        data = r.json()
    except ValueError:
        return False
    if key is None:
        return isinstance(data, (dict, list)) and not (isinstance(data, dict) and data.get("errorCode"))
    return isinstance(data, dict) and key in data


PAGE_MAX_STALE = 7 * 86400  # a web page stands in for a failed connection this long

# Pages a bot-protection service serves instead of the site (Cloudflare,
# SiteGround, Imperva/Incapsula, DataDome, PerimeterX, a generic "verifying"
# page). The title "Just a moment..." is Cloudflare's challenge on any status.
BOT_TITLE = re.compile(r"<title>\s*Just a moment\.\.\.\s*</title>", re.I)
BOT_MARK = re.compile(
    r"challenges\.cloudflare\.com|/\.well-known/sgcaptcha|Attention Required! \| Cloudflare|_Incapsula_Resource"
    r"|captcha-delivery\.com|px-captcha|request is being verified", re.I)


def bot_check(resp: Response) -> bool:
    """A bot check's page, not the site's: a challenge status (202, 403, 429,
    503) carrying a protection service's challenge, Cloudflare's 'Just a
    moment...' page, or a short page that is nothing but a challenge (a real
    page may embed a challenge widget for a form)."""
    head = (resp.text or "")[:20_000]
    if BOT_TITLE.search(head):
        return True
    if not BOT_MARK.search(head):
        return False
    return resp.status in (202, 403, 429, 503) or (resp.status == 200 and len(resp.text or "") < 15_000)


@dataclass
class Hop:
    url: str
    status: int
    location: str = ""


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(float(value), MAX_RETRY_AFTER)
    try:
        dt = email.utils.parsedate_to_datetime(value)
        return max(0.0, min(dt.timestamp() - time.time(), MAX_RETRY_AFTER))
    except (TypeError, ValueError):
        return None


def _not_a_source(url: str, e: Exception) -> bool:
    """Whether the source cache refused the host: 403 to the CONNECT for https, a closed connection
    for http. (A cache that is down raises ConnectError instead, and stays a failure.)"""
    if isinstance(e, httpx.ProxyError):
        return str(e).startswith("403")
    return isinstance(e, httpx.RemoteProtocolError) and url.lower().startswith("http://")


class _HostGate:
    def __init__(self, concurrent: int, interval: float):
        self.sem = asyncio.Semaphore(concurrent)
        self.interval = interval
        self.next_start = 0.0
        self.lock = asyncio.Lock()

    async def __aenter__(self):
        await self.sem.acquire()
        if self.interval:
            async with self.lock:
                now = time.monotonic()
                wait = self.next_start - now
                self.next_start = max(now, self.next_start) + self.interval
            if wait > 0:
                await asyncio.sleep(wait)
        return self

    async def __aexit__(self, *exc):
        self.sem.release()


KEEP_HEADERS = ("content-type", "location", "content-security-policy", "retry-after", "server", "x-crtsh-route",
                "x-crtsh-limit", "x-source-cache", "age")


class Http:
    def __init__(
        self,
        cache: Cache | None = None,
        timeout: float = 20.0,
        retries: int = 3,
        user_agent: str = USER_AGENT,
        client: httpx.AsyncClient | None = None,
        source_proxy: str = "",
        source_ca: str = "",
        web_proxy: str = "",
        fresh_after: float = 0.0,
    ):
        self.cache = cache or Cache.memory()
        self.timeout = timeout
        # URL prefixes answered from the cache only (any age), never asked:
        # a quota-limited API during a re-run that must not spend the quota.
        self.cache_only: tuple[str, ...] = ()
        self.retries = retries
        self.user_agent = user_agent
        common = dict(
            follow_redirects=False,
            headers={"User-Agent": user_agent, "Accept-Encoding": "gzip, deflate"},
            trust_env=True,
        )
        # Two pools: slow or dead web hosts must never starve the API calls
        # (DNS-over-HTTPS, RDAP, crt.sh) that every candidate depends on.
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, pool=120.0),
            limits=httpx.Limits(max_connections=64, max_keepalive_connections=32),
            **common,
        )
        self._web = client or httpx.AsyncClient(
            timeout=httpx.Timeout(12.0, connect=6.0, pool=60.0),
            limits=httpx.Limits(max_connections=128, max_keepalive_connections=8),
            **common,
        )
        # Optional third client, for sources only: through a shared cache. `fetch_page` never uses it.
        self._source: httpx.AsyncClient | None = None
        if source_proxy and client is None:
            from .source_proxy import ssl_context

            self._source = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout, pool=120.0),
                limits=httpx.Limits(max_connections=64, max_keepalive_connections=32),
                proxy=source_proxy, verify=ssl_context(source_ca), **{**common, "trust_env": False},
            )
        # Optional: the web pages through the shared cache's web port, which keeps them (and stands in
        # with a recent copy for a bot check or a site that does not answer): no page cache here then.
        self.web_proxied = bool(web_proxy) and client is None
        if self.web_proxied:
            from .source_proxy import ssl_context

            self._web = httpx.AsyncClient(
                # the cache tries a dead site from two addresses (6 s each) and waits 20 s for an answer
                timeout=httpx.Timeout(45.0, connect=10.0, pool=60.0),
                limits=httpx.Limits(max_connections=128, max_keepalive_connections=16),
                proxy=web_proxy, verify=ssl_context(source_ca), **{**common, "trust_env": False},
            )
        if fresh_after:
            # --fresh: the cache fetches again what it stored before the run started (never sent upstream).
            from .source_proxy import FRESH_HEADER

            for c in (self._source, self._web if self.web_proxied else None):
                if c is not None:
                    c.headers[FRESH_HEADER] = f"{fresh_after:.3f}"
        self.web_cache: Counter[str] = Counter()  # the web port's answers: HIT, MISS, STALE, ERROR
        self.direct_hosts: set[str] = set()  # API hosts the source cache does not serve (keyed providers, ...)
        self.source_cache: Counter[str] = Counter()  # its answers: HIT, MISS, SHARED, BYPASS
        self._gates: dict[str, _HostGate] = {}
        self.stale_hosts: Counter[str] = Counter()  # host -> expired answers used after a failed lookup
        self.bot_checks: Counter[str] = Counter()  # host -> pages a bot check answered instead of the site
        self.stats: dict[str, int] = {}

    async def aclose(self) -> None:
        await self._client.aclose()
        if self._web is not self._client:
            await self._web.aclose()
        if self._source is not None:
            await self._source.aclose()

    def _gate(self, host: str, proxied: bool = False) -> _HostGate:
        key = f"proxy {host}" if proxied else host
        g = self._gates.get(key)
        if g is None and proxied and "rdap" not in host.split(".")[0]:
            g = self._gates[key] = _HostGate(*SOURCE_PROXY_LIMIT)
        if g is None:
            # RDAP servers (registries' and registrars') rate limit bursts.
            c, i = HOST_LIMITS.get(host) or (RDAP_LIMIT if "rdap" in host.split(".")[0] else DEFAULT_LIMIT)
            if "rdap" in host.split(".")[0] and (n := rate_share()) > 1:
                c, i = max(1, c // n), i * n  # several runs share the registrars' per-address limits
            g = self._gates[host] = _HostGate(c, i)
        return g

    async def _request(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        retries: int | None = None,
        max_bytes: int = 20_000_000,
        web: bool = False,
        json_body: Any = None,
    ) -> Response:
        host = url_host(url)
        method = "GET" if json_body is None else "POST"
        attempts = (self.retries if retries is None else retries) + 1
        last = Response(status=0, url=url, error="not attempted")
        attempt = 0
        while attempt < attempts:
            delay: float | None = None
            proxied = self._source is not None and not web and host not in self.direct_hosts
            client = self._source if proxied else self._web if web else self._client
            async with self._gate(host, proxied):
                self.stats[host] = self.stats.get(host, 0) + 1
                try:
                    req = client.build_request(method, url, params=params, headers=headers, json=json_body,
                                               timeout=timeout or (None if web else self.timeout))
                    resp = await client.send(req, stream=True)
                    try:
                        body = bytearray()
                        async for chunk in resp.aiter_bytes():
                            body.extend(chunk)
                            if len(body) > max_bytes:
                                break
                        enc = resp.encoding or "utf-8"
                        try:
                            text = body.decode(enc, errors="replace")
                        except LookupError:
                            text = body.decode("utf-8", errors="replace")
                    finally:
                        await resp.aclose()
                    hdrs = {k: resp.headers[k] for k in KEEP_HEADERS if k in resp.headers}
                    last = Response(status=resp.status_code, url=str(resp.url), text=text, headers=hdrs)
                    if proxied:
                        self.source_cache[resp.headers.get("x-source-cache", "none").split(";")[0]] += 1
                    if web and self.web_proxied:
                        state = resp.headers.get("x-source-cache", "none").split(";")[0]
                        self.web_cache[state] += 1
                        if state == "ERROR":  # the cache could not reach the site: no answer, not the site's own
                            return Response(status=0, url=url, error=f"via the source cache: {text.strip()}"[:300])
                    if resp.status_code not in RETRY_STATUSES:
                        return last
                    delay = _parse_retry_after(resp.headers.get("retry-after"))
                except (httpx.TransportError, httpx.DecodingError) as e:
                    if proxied and _not_a_source(url, e):
                        log.debug("%s is not served by the source cache; asking it directly", host)
                        self.direct_hosts.add(host)
                        self.stats[host] -= 1
                        continue  # the same attempt again, directly
                    last = Response(status=0, url=url, error=f"{type(e).__name__}: {e}"[:300])
            if attempt + 1 < attempts:
                if delay is None:
                    delay = min(2 ** (attempt + 1), 30) + random.uniform(0, 1)
                log.debug("retrying %s in %.1fs (%s)", url, delay, last.status or last.error)
                await asyncio.sleep(delay)
            attempt += 1
        return last

    async def get(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        ttl: int | None = None,
        timeout: float | None = None,
        retries: int | None = None,
        cache_errors: bool = False,
        cache_404: bool = True,
        valid: Callable[[Response], bool] | None = None,
        store: bool = True,
        stale_ok: bool = True,
        cache_params: dict[str, Any] | None = None,
        max_bytes: int = 20_000_000,
    ) -> Response:
        """GET a URL (no redirect following), cached by URL+params.

        `valid` checks a 2xx answer before it is cached: APIs that report
        errors (quota exceeded, no credits) with HTTP 200 must not have them
        replayed from the cache. `store=False` neither reads nor writes the
        cache. When the fresh lookup fails and `stale_ok`, an expired cached
        answer is returned instead (Response.stale_age > 0). `cache_params`,
        when given, replaces `params` in the cache key: pass the parameters
        *without* secrets or signatures, so keys never reach the cache and a
        signed request (a fresh timestamp each time) still hits it."""
        key = "GET " + str(httpx.URL(url, params=params if cache_params is None else cache_params))
        if store and self.cache_only and url.startswith(self.cache_only):
            cached = self.cache.get(key, 0)
            if cached is not None:
                return Response.from_cache(cached)
            if self._source is not None and url_host(url) not in self.direct_hosts:
                # the shared cache keeps the answers now: its stored answer (any age it still keeps), never asked
                r = await self._request(url, params=params, headers={**(headers or {}),
                                                                     "Cache-Control": "only-if-cached"},
                                        timeout=timeout, retries=0)
                if r.status and r.status != 504:
                    return r
            return Response(status=0, url=url, text="cache only: no cached answer", error="cache only")
        if store:
            cached = self.cache.get(key, ttl)
            if cached is not None:
                hit = Response.from_cache(cached)
                # Answers cached by an older version were not checked: re-check.
                # A 404 kept by an older version is asked again where 404s are not kept now.
                if not (hit.ok and valid is not None and not valid(hit)) and not (hit.status == 404 and not cache_404):
                    return hit
        resp = await self._request(url, params=params, headers=headers, timeout=timeout, retries=retries,
                                   max_bytes=max_bytes)
        cacheable = (301, 302, 303, 307, 308, 404) if cache_404 else (301, 302, 303, 307, 308)
        good = bool(resp.status) and (resp.ok or resp.status in cacheable or cache_errors)
        if good and resp.ok and valid is not None and not valid(resp):
            good = False
        if not store:
            return resp
        if good:
            self.cache.set(key, resp.to_cache())
            return resp
        return self._stale(key, url, resp) if stale_ok else resp

    def peek(self, url: str) -> Response | None:
        """The cached answer for a GET of `url`, fresh or stale (up to the
        cache's stale limit), without sending a request."""
        key = "GET " + str(httpx.URL(url))
        hit = self.cache.get_stale(key)
        if hit is None:
            return None
        r = Response.from_cache(hit[0])
        r.stale_age = hit[1]
        return r

    async def peek_shared(self, url: str) -> Response | None:
        """Like `peek`, and when our own cache has nothing, the shared source
        cache's stored answer (fresh or kept after expiry), asked with
        only-if-cached: it never contacts the source, so a back-off holds."""
        hit = self.peek(url)
        if hit is not None or self._source is None or url_host(url) in self.direct_hosts:
            return hit
        r = await self._request(url, headers={"Cache-Control": "only-if-cached"}, retries=0)
        if not r.ok:
            return None
        if "stale" in r.headers.get("x-source-cache", "").lower():
            r.stale_age = float(r.headers.get("age", "1") or 1) or 1.0
        return r

    def _stale(self, key: str, url: str, fresh: Response) -> Response:
        """An expired cached answer for `key`, or `fresh` (the failed answer) if none."""
        hit = self.cache.get_stale(key)
        if hit is None:
            return fresh
        value, age = hit
        r = Response.from_cache(value)
        r.stale_age = max(age, 1.0)
        r.failed_status = fresh.status
        self.stale_hosts[url_host(url) or url] += 1
        log.info("using a cached answer %.1f days old for %s (fresh lookup failed)", age / 86400, url)
        return r

    async def post_json(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        cache_payload: dict[str, Any] | None = None,
        ttl: int | None = None,
        timeout: float | None = None,
        retries: int | None = None,
        valid: Callable[[Response], bool] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        """POST a JSON body; successful answers are cached by URL + `cache_payload`
        (pass the payload *without* secrets, so keys never reach the cache).
        `headers` (an API key header, for example) never reach the cache."""
        import json as _json

        key = None
        if cache_payload is not None:
            key = "POST " + url + " " + _json.dumps(cache_payload, sort_keys=True)
            cached = self.cache.get(key, ttl)
            if cached is not None:
                return Response.from_cache(cached)
        resp = await self._request(url, json_body=payload, headers=headers, timeout=timeout, retries=retries)
        if not key:
            return resp
        if resp.ok and (valid is None or valid(resp)):
            self.cache.set(key, resp.to_cache())
            return resp
        return self._stale(key, url, resp)

    async def get_follow(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_redirects: int = 5,
        ttl: int | None = None,
        timeout: float | None = None,
        retries: int | None = None,
        valid: Callable[[Response], bool] | None = None,
        cache_404: bool = True,
    ) -> Response:
        """GET following redirects (for APIs like RDAP that redirect)."""
        current = url
        for _ in range(max_redirects + 1):
            r = await self.get(current, headers=headers, ttl=ttl, timeout=timeout, retries=retries, valid=valid,
                               cache_404=cache_404)
            loc = r.headers.get("location")
            nxt = join_url(current, loc) if r.status in (301, 302, 303, 307, 308) and loc else ""
            if nxt:
                current = nxt
                continue
            return r
        return r

    async def fetch_page(
        self,
        url: str,
        *,
        max_redirects: int = 10,
        max_bytes: int = 3_000_000,  # a footer can sit a megabyte or more into a large page
        ttl: int | None = None,
        timeout: float | None = None,
        seen: list[Hop] | None = None,
    ) -> tuple[list[Hop], Response]:
        """Fetch a web page hop by hop, recording the redirect chain.

        `seen` receives each hop as it is answered, so a caller that stops
        waiting still has the redirects that did come back."""
        key = f"PAGE {url}"
        cached = None if self.web_proxied else self.cache.get(key, ttl)
        if cached is not None and not bot_check(Response.from_cache(cached["resp"])):
            # (a bot check cached by an earlier version is asked again)
            hops = [Hop(**h) for h in cached["hops"]]
            return hops, Response.from_cache(cached["resp"])
        hops: list[Hop] = []
        current = url
        resp = Response(status=0, url=url, error="no request")
        for _ in range(max_redirects + 1):
            resp = await self._request(current, timeout=timeout, retries=0, max_bytes=max_bytes, web=True)
            loc = resp.headers.get("location", "")
            hops.append(Hop(url=current, status=resp.status, location=loc))
            nxt = join_url(current, loc) if resp.status in (301, 302, 303, 307, 308) and loc else ""
            if nxt:  # a malformed Location ends the chain here
                if seen is not None:
                    seen.append(hops[-1])
                current = nxt
                continue
            break
        resp.text = resp.text[:max_bytes]
        if resp.status and bot_check(resp):
            # A bot check stands in front of the site: its page says nothing
            # about the site. A real copy from the last days stands in; never
            # try to get past the check, and never cache the check itself
            # (it would replace that copy).
            self.bot_checks[url_host(url) or url] += 1
            if self.web_proxied:  # the cache already gave its recent copy if it had one
                return hops, resp
            recent = self.recent_page(url)
            if recent is not None:
                return recent
            return hops, resp
        if self.web_proxied:  # kept by the cache, which also stands in for a site that does not answer
            return hops, resp
        if resp.status:
            self.cache.set(key, {"hops": [h.__dict__ for h in hops], "resp": resp.to_cache()})
        elif len(hops) == 1:
            # No connection at all: an outage, or the server turned us away
            # (a registrar's redirect servers carry hundreds of candidates).
            # What the address answered within the last days still holds.
            recent = self.recent_page(url)
            if recent is not None:
                return recent
        return hops, resp

    def recent_page(self, url: str) -> tuple[list[Hop], Response] | None:
        """The cached page for `url` if it is at most PAGE_MAX_STALE old."""
        hit = self.cache.get_stale(f"PAGE {url}")
        if hit is None or hit[1] > PAGE_MAX_STALE or bot_check(Response.from_cache(hit[0]["resp"])):
            return None
        self.stale_hosts["web pages"] += 1
        log.info("using a page %.1f days old for %s (no answer now)", hit[1] / 86400, url)
        return [Hop(**h) for h in hit[0]["hops"]], Response.from_cache(hit[0]["resp"])
