"""Optional: send lookups at public sources through a shared cache (sourcecache).

sourcecache answers requests to public databases (RDAP, WHOIS, crt.sh, SEC, Wikidata, GLEIF,
HackerTarget, DNS over HTTPS) from its own cache and spreads the rest over several addresses.
Its proxy port serves sources only. Its web port fetches and caches the candidates' web pages
too, when DOMAINFINDER_WEB_PROXY is set. With DOMAINFINDER_NAMESERVER_PROXY (its DNS listener), the questions
put to a domain's own and its registry's nameservers go through it too: it asks the server itself
and keeps the reply. The candidates' TLS certificates always go out directly.

With the proxy set, crt.sh's database searches go through it too (sourcecache runs them with
domainfinder's row limit) instead of a connection of domainfinder's own to port 5432.

Five settings, each optional:
  DOMAINFINDER_SOURCE_PROXY   its proxy, e.g. http://127.0.0.1:3128
  DOMAINFINDER_SOURCE_CA      its CA certificate (needed with either port: it reads HTTPS requests)
  DOMAINFINDER_WEB_PROXY      its web port, e.g. http://127.0.0.1:3129
  DOMAINFINDER_DNS_SERVER     the resolver to ask instead of the system's, e.g. its DNS listener
  DOMAINFINDER_NAMESERVER_PROXY  its DNS listener, for questions to particular nameservers

With all five set, the run needs no cache of its own (--no-cache): sourcecache keeps every
answer, and gives an expired one when a fresh lookup fails.
"""

from __future__ import annotations

import asyncio
import contextvars
import ssl
from pathlib import Path
from urllib.parse import urlsplit

# The proxy's URL during a run ("" = none), for the WHOIS connections, which have no client object.
CURRENT: contextvars.ContextVar[str] = contextvars.ContextVar("source_proxy", default="")
# --fresh: the run's start (Unix seconds); the cache fetches again what it stored before it. 0 = off.
FRESH_AFTER: contextvars.ContextVar[float] = contextvars.ContextVar("source_fresh_after", default=0.0)
FRESH_HEADER = "X-Source-Cache-Fresh-After"
FRESH_OPTION = 65432  # EDNS option: 8 bytes, big-endian Unix milliseconds


def fresh_option():
    """The EDNS option that asks the cache's DNS listener for answers newer than the run's start, or None."""
    after = FRESH_AFTER.get()
    if not after:
        return None
    import struct

    import dns.edns

    return dns.edns.GenericOption(FRESH_OPTION, struct.pack("!Q", int(after * 1000)))


def host_port(url: str) -> tuple[str, int]:
    """("127.0.0.1", 3128) for "http://127.0.0.1:3128". ValueError if it is no such URL."""
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname or not parts.port or parts.username:
        raise ValueError(f"not a proxy address like http://127.0.0.1:3128: {url}")
    return parts.hostname, parts.port


def server_port(server: str) -> tuple[str, int]:
    """("127.0.0.2", 53) for "127.0.0.2", ("127.0.0.1", 5353) for "127.0.0.1:5353"."""
    import ipaddress

    addr, sep, port = server.rpartition(":")
    if sep and server.count(":") == 1 and port.isdigit():
        return str(ipaddress.ip_address(addr)), int(port)
    return str(ipaddress.ip_address(server)), 53


def ssl_context(ca: str) -> ssl.SSLContext:
    """The usual certificate authorities plus the cache's own."""
    import httpx

    ctx = httpx.create_ssl_context()
    if ca:
        ctx.load_verify_locations(cafile=ca)
    return ctx


async def open_whois(server: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """A connection to a WHOIS server: through the source cache when one is set."""
    proxy = CURRENT.get()
    if not proxy:
        return await asyncio.open_connection(server, 43)
    reader, writer = await asyncio.open_connection(*host_port(proxy))
    try:
        fresh = f"{FRESH_HEADER}: {FRESH_AFTER.get():.3f}\r\n" if FRESH_AFTER.get() else ""
        writer.write(f"CONNECT {server}:43 HTTP/1.1\r\nHost: {server}:43\r\n{fresh}\r\n".encode())
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        if head.split(None, 2)[1:2] != [b"200"]:
            raise ConnectionError(f"the source cache refused {server}:43")
    except BaseException:
        writer.close()
        raise
    return reader, writer


async def problem(settings) -> str:
    """Why the configured source cache cannot be used, or "". Asked before a run: without this
    check every lookup of the run would fail and domains would be judged on missing evidence."""
    if settings.source_proxy:
        try:
            host, port = host_port(settings.source_proxy)
        except ValueError as e:
            return f"DOMAINFINDER_SOURCE_PROXY: {e}"
        if settings.source_ca:
            try:
                ssl_context(settings.source_ca)
            except (OSError, ssl.SSLError) as e:
                return f"DOMAINFINDER_SOURCE_CA: cannot read a certificate from {Path(settings.source_ca)} ({e})"
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            writer.close()
        except (OSError, TimeoutError) as e:
            return f"the source cache at {settings.source_proxy} does not answer ({type(e).__name__})"
    if getattr(settings, "web_proxy", ""):
        try:
            host, port = host_port(settings.web_proxy)
        except ValueError as e:
            return f"DOMAINFINDER_WEB_PROXY: {e}"
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            writer.close()
        except (OSError, TimeoutError) as e:
            return f"the source cache's web port at {settings.web_proxy} does not answer ({type(e).__name__})"
    if settings.dns_server:
        import dns.asyncquery
        import dns.exception
        import dns.message

        try:
            ip, port = server_port(settings.dns_server)
        except ValueError as e:
            return f"DOMAINFINDER_DNS_SERVER: an IP address, or one with :port ({e})"
        try:
            await dns.asyncquery.udp(dns.message.make_query("iana.org", "NS"), ip, timeout=8, port=port)
        except (dns.exception.DNSException, OSError) as e:
            return f"the DNS server {settings.dns_server} does not answer ({type(e).__name__})"
    if getattr(settings, "nameserver_proxy", ""):
        import dns.asyncquery
        import dns.exception
        import dns.message

        try:
            ip, port = server_port(settings.nameserver_proxy)
        except ValueError as e:
            return f"DOMAINFINDER_NAMESERVER_PROXY: an IP address, or one with :port ({e})"
        try:
            await dns.asyncquery.udp(dns.message.make_query("iana.org", "NS"), ip, timeout=8, port=port)
        except (dns.exception.DNSException, OSError) as e:
            return f"the source cache's DNS listener {settings.nameserver_proxy} does not answer ({type(e).__name__})"
    return ""
