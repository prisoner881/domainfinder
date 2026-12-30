"""DNS lookups: system resolver (dnspython) with DNS-over-HTTPS fallback."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field

from .cache import Cache
from .http import Http

log = logging.getLogger(__name__)

RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
DOH_ENDPOINTS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
# DNS answers are cached for the TTL the DNS itself gives them: the records'
# TTL, or for "no such name / no such record" the zone's negative-caching TTL
# (SOA). When a resolver reports none, this short default is used.
DEFAULT_TTL = 300
MAX_TTL = 7 * 86400


RETRY_PAUSE = 2.0  # seconds before a failed lookup is asked once more


@dataclass
class DnsAnswer:
    status: str  # ok | nxdomain | nodata | error
    records: list[str] = field(default_factory=list)
    error: str = ""
    ttl: int = 0  # seconds the DNS says this answer may be cached; 0 = unknown

    @property
    def exists(self) -> bool:
        return self.status in ("ok", "nodata")


def _txt_join(data: str) -> str:
    data = data.strip()
    if data.startswith('"') and data.endswith('"'):
        parts = [p for p in data[1:-1].split('" "')]
        return "".join(parts).replace('\\"', '"')
    return data


def _norm(rtype: str, data: str) -> str:
    if rtype == "TXT":
        return _txt_join(data)
    return data.strip().rstrip(".").lower() if rtype in ("NS", "CNAME") else data.strip()


def _cap(ttl) -> int:
    try:
        return max(0, min(int(ttl), MAX_TTL))
    except (TypeError, ValueError):
        return 0


def _negative_ttl_dnspython(response) -> int:
    """Negative-caching TTL of a dnspython response: min(SOA TTL, SOA minimum)
    from the authority section (RFC 2308)."""
    import dns.rdatatype

    for rrset in getattr(response, "authority", None) or []:
        if rrset.rdtype == dns.rdatatype.SOA and len(rrset):
            return _cap(min(rrset.ttl, rrset[0].minimum))
    return 0


def _negative_ttl_doh(d: dict) -> int:
    for a in d.get("Authority") or []:
        if a.get("type") == RTYPES["SOA"]:
            bits = str(a.get("data", "")).split()
            ttl = _cap(a.get("TTL"))
            if len(bits) >= 7 and bits[6].isdigit():
                return min(ttl, _cap(bits[6])) if ttl else _cap(bits[6])
            return ttl
    return 0


NAMESERVER_OPTION = 65431  # sourcecache's EDNS option: port + IPv4 address of the server to ask


class Resolver:
    def __init__(self, http: Http, cache: Cache | None = None, mode: str = "auto", timeout: float = 6.0,
                 server: str = "", nameserver_proxy: str = ""):
        self.http = http
        self.cache = cache or Cache.memory()
        self.mode = mode
        self.timeout = timeout
        self.server = server  # ask this resolver instead of the system's: IP or IP:port
        # questions for a domain's own or its registry's nameservers through the shared cache's DNS
        # listener, which asks the server itself and keeps its reply: IP or IP:port
        self.nameserver_proxy = nameserver_proxy
        self._probe_lock = asyncio.Lock()
        self._effective: str | None = None if mode == "auto" else mode
        self._auth_failures = 0  # consecutive failed authoritative NS lookups
        self.auth_max_failures = 5
        self._doh_zones: set[str] = set()  # zones the system resolver wrongly called nonexistent

    async def _system(self, name: str, rtype: str) -> DnsAnswer:
        import dns.asyncresolver
        import dns.exception
        import dns.resolver

        r = dns.asyncresolver.Resolver(configure=not self.server)
        if self.server:
            from .source_proxy import server_port

            ip, r.port = server_port(self.server)
            r.nameservers = [ip]
            from .source_proxy import fresh_option

            opt = fresh_option()
            if opt is not None:
                r.use_edns(0, 0, 1232, options=[opt])
        r.lifetime = self.timeout
        try:
            ans = await r.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as e:
            ttl = 0
            try:
                ttl = min((_negative_ttl_dnspython(resp) for resp in e.responses().values()), default=0)
            except Exception:  # noqa: BLE001 - the TTL is a nicety; the answer stands
                ttl = 0
            return DnsAnswer("nxdomain", ttl=ttl)
        except (dns.exception.DNSException, OSError) as e:
            return DnsAnswer("error", error=f"{type(e).__name__}: {e}"[:200])
        if ans.rrset is None:
            return DnsAnswer("nodata", ttl=_negative_ttl_dnspython(ans.response))
        out = []
        for rr in ans.rrset:
            if rtype == "TXT":
                out.append("".join(s.decode("utf-8", "replace") for s in rr.strings))
            elif rtype == "MX":
                out.append(f"{rr.preference} {str(rr.exchange).rstrip('.').lower()}")
            elif rtype == "SOA":
                out.append(f"{str(rr.mname).rstrip('.').lower()} {str(rr.rname).rstrip('.').lower()} {rr.serial}")
            else:
                out.append(_norm(rtype, rr.to_text()))
        return DnsAnswer("ok", out, ttl=_cap(ans.rrset.ttl))

    async def _doh(self, name: str, rtype: str) -> DnsAnswer:
        want = RTYPES[rtype]
        last_err = ""
        for ep in DOH_ENDPOINTS:
            r = await self.http.get(
                ep,
                params={"name": name, "type": rtype},
                headers={"Accept": "application/dns-json"},
                store=False,  # the resolver caches the parsed answer with its own lifetime
                timeout=self.timeout + 4,
                retries=1,
            )
            if not r.ok:
                last_err = f"{ep}: HTTP {r.status} {r.error}"
                continue
            try:
                d = r.json()
            except ValueError:
                last_err = f"{ep}: bad JSON"
                continue
            st = d.get("Status")
            if st == 3:
                return DnsAnswer("nxdomain", ttl=_negative_ttl_doh(d))
            if st not in (0, None):
                last_err = f"{ep}: rcode {st}"
                if st == 2:  # SERVFAIL: try the other endpoint
                    continue
                return DnsAnswer("error", error=last_err)
            answers = [a for a in d.get("Answer") or [] if a.get("type") == want]
            recs = [_norm(rtype, a.get("data", "")) for a in answers]
            ttls = [_cap(a.get("TTL")) for a in d.get("Answer") or [] if a.get("TTL") is not None]
            if rtype == "MX":
                recs = [" ".join([p.split()[0], p.split()[1].rstrip(".").lower()]) for p in recs if len(p.split()) == 2]
            if rtype == "SOA":
                fixed = []
                for p in recs:
                    bits = p.split()
                    if len(bits) >= 3:
                        fixed.append(f"{bits[0].rstrip('.').lower()} {bits[1].rstrip('.').lower()} {bits[2]}")
                recs = fixed
            if recs:
                return DnsAnswer("ok", recs, ttl=min(ttls) if ttls else 0)
            return DnsAnswer("nodata", ttl=_negative_ttl_doh(d))
        return DnsAnswer("error", error=last_err)

    async def authoritative_ns(self, domain: str, nameservers: list[str], max_servers: int = 3) -> DnsAnswer:
        """The domain's NS set as its own nameservers publish it (child zone).

        A recursive resolver may answer an NS query with the parent zone's
        delegation instead, which for some registries lists only part of the
        set. Asking one of the domain's nameservers directly and accepting only
        an authoritative answer gives the set its owner configured. Any
        failure (port 53 blocked, timeouts, lame servers) returns "error" and
        the caller keeps what it had."""
        import dns.asyncquery
        import dns.exception
        import dns.flags
        import dns.message
        import dns.rcode
        import dns.rdatatype

        key = f"dns-auth {domain.lower()} NS"
        cached = self._cached(key)
        if cached is not None:
            return cached
        if self._auth_failures >= self.auth_max_failures:  # direct DNS looks blocked on this network
            return DnsAnswer("error", error="direct DNS queries are not getting answers on this network")
        last = "no nameserver answered"
        for host in nameservers[:max_servers]:
            addrs = await self.query(host, "A")
            ips = [r for r in addrs.records if r.count(".") == 3][:1]
            for ip in ips:
                try:
                    q = dns.message.make_query(domain, "NS")
                    resp = await self._ask_server(q, ip)
                except (dns.exception.DNSException, OSError, ValueError) as e:
                    last = f"{host}: {type(e).__name__}"
                    continue
                if resp.rcode() != dns.rcode.NOERROR or not (resp.flags & dns.flags.AA):
                    last = f"{host}: not authoritative"
                    continue
                ns_sets = [rrset for rrset in resp.answer if rrset.rdtype == dns.rdatatype.NS]
                recs = sorted({_norm("NS", rr.to_text()) for rrset in ns_sets for rr in rrset})
                if recs:
                    self._auth_failures = 0
                    ans = DnsAnswer("ok", recs, ttl=_cap(min(rrset.ttl for rrset in ns_sets)))
                    self._store(key, ans)
                    return ans
                last = f"{host}: empty answer"
        self._auth_failures += 1
        return DnsAnswer("error", error=last)

    async def authoritative_a(self, domain: str, nameservers: list[str], max_servers: int = 4) -> list[str]:
        """The domain's A records as each of its own nameservers gives them,
        united: an organization's nameservers can disagree (one answers with
        the address, another with nothing). [] on any failure."""
        import dns.exception
        import dns.flags
        import dns.message
        import dns.rcode
        import dns.rdatatype

        found: set[str] = set()
        for host in nameservers[:max_servers]:
            addrs = await self.query(host, "A")
            for ip in [r for r in addrs.records if r.count(".") == 3][:1]:
                try:
                    resp = await self._ask_server(dns.message.make_query(domain, "A"), ip)
                except (dns.exception.DNSException, OSError, ValueError):
                    continue
                if resp.rcode() != dns.rcode.NOERROR or not (resp.flags & dns.flags.AA):
                    continue
                found |= {rr.to_text() for rrset in resp.answer if rrset.rdtype == dns.rdatatype.A for rr in rrset}
        return sorted(found)

    async def _ask_server(self, q, ip: str):
        """Put the question to one nameserver: directly, or through the shared cache's DNS listener (it asks
        the server itself, from its own addresses, and keeps the reply) when one is set. The listener echoes
        its option back; a reply without it came from something else and is not taken."""
        import dns.asyncquery
        import dns.edns
        import dns.exception
        import socket
        import struct

        if not self.nameserver_proxy:
            resp, _tcp = await dns.asyncquery.udp_with_fallback(q, ip, timeout=self.timeout)
            return resp
        from .source_proxy import server_port

        option = dns.edns.GenericOption(NAMESERVER_OPTION, struct.pack("!H", 53) + socket.inet_aton(ip))
        from .source_proxy import fresh_option

        q.use_edns(0, q.ednsflags, 1232, options=[o for o in (option, fresh_option()) if o is not None])
        proxy, port = server_port(self.nameserver_proxy)
        resp, _tcp = await dns.asyncquery.udp_with_fallback(q, proxy, port=port, timeout=self.timeout + 10)
        if not any(o.otype == NAMESERVER_OPTION for o in resp.options):
            raise dns.exception.DNSException(f"{self.nameserver_proxy} did not ask {ip}: not the source cache?")
        return resp

    async def delegation_ns(self, domain: str, parent: str, max_servers: int = 3) -> DnsAnswer:
        """The NS set the parent zone (`parent`, usually the registry's zone)
        delegates `domain` to, read from the referral's authority section.

        A domain's own zone may publish a different NS set from its
        delegation, and a recursive resolver returns either one depending on
        what it has cached. Knowing both sides lets a candidate that was
        answered with the other side still be compared. Any failure returns
        "error" and the caller keeps what it had."""
        import dns.asyncquery
        import dns.exception
        import dns.flags
        import dns.message
        import dns.name
        import dns.rcode
        import dns.rdatatype

        key = f"dns-deleg {domain.lower()} NS"
        cached = self._cached(key)
        if cached is not None:
            return cached
        if self._auth_failures >= self.auth_max_failures:
            return DnsAnswer("error", error="direct DNS queries are not getting answers on this network")
        servers = await self.query(parent, "NS")
        want = dns.name.from_text(domain)
        last = "no parent nameserver answered"
        answered = False
        for host in servers.records[:max_servers]:
            addrs = await self.query(host, "A")
            for ip in [r for r in addrs.records if r.count(".") == 3][:1]:
                try:
                    q = dns.message.make_query(domain, "NS")
                    q.flags &= ~dns.flags.RD
                    resp = await self._ask_server(q, ip)
                except (dns.exception.DNSException, OSError, ValueError) as e:
                    last = f"{host}: {type(e).__name__}"
                    continue
                answered = True
                if resp.rcode() != dns.rcode.NOERROR:
                    last = f"{host}: {dns.rcode.to_text(resp.rcode())}"
                    continue
                sets = [rr for rr in resp.authority + resp.answer
                        if rr.rdtype == dns.rdatatype.NS and rr.name == want]
                recs = sorted({_norm("NS", r.to_text()) for rr in sets for r in rr})
                if recs:
                    self._auth_failures = 0
                    ans = DnsAnswer("ok", recs, ttl=_cap(min(rr.ttl for rr in sets)))
                    self._store(key, ans)
                    return ans
                last = f"{host}: no referral for {domain}"
        if not answered:  # only silence says direct queries are blocked here
            self._auth_failures += 1
        return DnsAnswer("error", error=last)

    async def _pick_mode(self) -> str:
        if self._effective:
            return self._effective
        async with self._probe_lock:
            if self._effective:
                return self._effective
            probe = await self._system("iana.org", "NS")
            self._effective = "system" if probe.status == "ok" else "doh"
            log.info("DNS mode: %s", self._effective)
            return self._effective

    def _cached(self, key: str) -> DnsAnswer | None:
        """A cached answer still within its own DNS TTL. Answers cached before
        1.7.3 carry no expiry and count as expired."""
        v = self.cache.get(key, 0)
        if not isinstance(v, dict) or "exp" not in v or "a" not in v:
            return None
        if float(v["exp"]) <= time.time():
            return None
        try:
            return DnsAnswer(**v["a"])
        except TypeError:
            return None

    def _store(self, key: str, ans: DnsAnswer) -> None:
        ttl = ans.ttl or DEFAULT_TTL
        self.cache.set(key, {"a": ans.__dict__, "exp": time.time() + ttl})

    async def recheck_nxdomain(self, domain: str, parent: str) -> bool:
        """After the system resolver said `domain` does not exist: True when
        its registry delegates it, and the domain's names are then asked over
        DNS-over-HTTPS. A resolver can wrongly deny existing names (a filter, or
        NXDOMAIN synthesized from cached NSEC records of a faulty zone)."""
        if await self._pick_mode() != "system" or domain in self._doh_zones:
            return False
        if (await self.delegation_ns(domain, parent)).status != "ok":
            return False
        self._doh_zones.add(domain)
        return True

    async def query(self, name: str, rtype: str) -> DnsAnswer:
        rtype = rtype.upper()
        if self._doh_zones:
            n = name.lower().rstrip(".")
            if any(n == z or n.endswith("." + z) for z in self._doh_zones):
                key = f"dns-doh {n} {rtype}"
                cached = self._cached(key)
                if cached is None:
                    cached = await self._doh(n, rtype)
                    if cached.status != "error":
                        self._store(key, cached)
                return cached
        key = f"dns {name.lower()} {rtype}"
        cached = self._cached(key)
        if cached is not None:
            return cached
        mode = await self._pick_mode()
        ans = await (self._system(name, rtype) if mode == "system" else self._doh(name, rtype))
        if ans.status == "error" and mode == "system":
            ans = await self._doh(name, rtype)
        if ans.status == "error":
            # A lookup error (timeout, SERVFAIL) is not an answer, and answers
            # that come and go drop real evidence: once more after a pause.
            await asyncio.sleep(RETRY_PAUSE)
            ans = await (self._system(name, rtype) if mode == "system" else self._doh(name, rtype))
        if ans.status != "error":
            self._store(key, ans)
        return ans
