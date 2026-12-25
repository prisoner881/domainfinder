"""Settings from environment variables (and an optional .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    v = _env(name, "1" if default else "0").lower()
    return v in ("1", "true", "yes", "on")


DISCOVER_URL = "http://127.0.0.1:8099/discover"
PROXY_SETTINGS = ("DOMAINFINDER_SOURCE_PROXY", "DOMAINFINDER_WEB_PROXY", "DOMAINFINDER_DNS_SERVER",
                  "DOMAINFINDER_NAMESERVER_PROXY")


def discover_source_cache(url: str = DISCOVER_URL) -> bool:
    """Use a shared source cache (sourcecache) running on this machine when
    none is configured: its discovery address names its proxy, web port, DNS
    listener and CA. Nothing answers there: the run goes direct, as before.
    DOMAINFINDER_SOURCE_CACHE=off (or --no-source-cache) skips this, and any
    of the proxy settings given by hand wins. True when one was found."""
    if _env("DOMAINFINDER_SOURCE_CACHE").lower() in ("off", "0", "no", "false"):
        return False
    if any(_env(n) for n in PROXY_SETTINGS):
        return False
    import json
    import urllib.request

    try:
        with urllib.request.urlopen(url, timeout=1.5) as r:  # noqa: S310 - a fixed local address
            d = json.load(r)
        proxy, web, dns, pem = d.get("proxy", ""), d.get("web", ""), (d.get("dns") or [""])[0], d.get("ca_pem", "")
    except Exception:  # noqa: BLE001 - no cache there (or not one we understand): go direct
        return False
    if not (proxy and pem):
        return False
    ca = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "domainfinder" / "sourcecache-ca.pem"
    try:
        ca.parent.mkdir(parents=True, exist_ok=True)
        if not ca.exists() or ca.read_text() != pem:
            ca.write_text(pem)
    except OSError:
        return False
    os.environ["DOMAINFINDER_SOURCE_PROXY"] = proxy
    os.environ["DOMAINFINDER_SOURCE_CA"] = str(ca)
    if web:
        os.environ["DOMAINFINDER_WEB_PROXY"] = web
    if dns:
        os.environ["DOMAINFINDER_DNS_SERVER"] = dns
        os.environ["DOMAINFINDER_NAMESERVER_PROXY"] = dns
    return True


def default_cache_dir() -> Path:
    """The directory the tool runs in: the cache file sits next to the results."""
    return Path.cwd()


@dataclass
class Settings:
    dns_mode: str = "auto"
    cache_dir: Path = field(default_factory=default_cache_dir)
    cache_ttl_hours: int = 720  # 30 days
    cache_max_stale_days: int = 30
    use_cache: bool = True
    concurrency: int = 12
    high_threshold: int = 70
    review_threshold: int = 40
    http_timeout: float = 20.0
    hackertarget: bool = True
    # Answer HackerTarget from the cache only (re-runs that must not spend the daily quota).
    hackertarget_cache_only: bool = False
    shared_ns_threshold: int = 5000
    sec_user_agent: str = ""
    contact: str = ""  # optional contact added to the User-Agent for Wikidata (Wikimedia policy)
    viewdns_key: str = field(default="", repr=False)
    securitytrails_key: str = field(default="", repr=False)
    whoisxml_key: str = field(default="", repr=False)
    domaintools_user: str = field(default="", repr=False)
    domaintools_key: str = field(default="", repr=False)
    tls_check: bool = True
    whoisxml_search: str = "both"  # current | historic | both
    whoisxml_max_pages: int = 1  # purchase pages (10,000 domains, 1 credit each) per search
    wikidata: bool = True  # subsidiaries' websites from Wikidata
    acquisitions: bool = True  # CT search for acquired companies' names learned from owned domains
    gleif: bool = True  # GLEIF: the organization's legal entity, its consolidated subsidiaries, its parent
    csp_discovery: bool = True  # one hop: domains in the CSP of owned/review domains become candidates
    all_tlds: bool = False  # gtld sweep over every TLD (IANA list) instead of the common ones
    whois: bool = True  # port-43 WHOIS: .edu (no RDAP) and the fallback when a registrar's RDAP refuses
    crtsh_timeout: float = 120.0
    crtsh_db: bool = True  # try crt.sh's public PostgreSQL database before its web API
    crtsh_db_limit: int = 50_000  # identities per database search (the web API stops at 10,000)
    crtsh_db_timeout: float = 300.0  # seconds per database search (large organizations need minutes)
    source_proxy: str = ""  # a shared cache for source lookups (source_proxy.py); websites never go there
    source_ca: str = ""  # its CA certificate
    web_proxy: str = ""  # the shared cache's web port, for the candidates' web pages (source_proxy.py)
    dns_server: str = ""  # resolver to ask instead of the system's: IP or IP:port
    nameserver_proxy: str = ""
    fresh: bool = False  # the shared cache fetches again what it stored before the run started
    rate_share: int = 1  # runs sharing this machine's addresses: each takes that share of registrars' pace (http.rate_share)  # the shared cache's DNS listener, for questions to particular nameservers
    idn: str = "unicode"  # how internationalized names are written out: unicode | punycode

    @classmethod
    def from_env(cls, load_dotenv_file: bool = True) -> "Settings":
        if load_dotenv_file:
            try:
                from dotenv import load_dotenv

                load_dotenv(override=False)
            except ImportError:  # pragma: no cover - optional
                pass
        discover_source_cache()
        cache_dir = _env("DOMAINFINDER_CACHE_DIR")
        # With the shared source cache in front of the sources and the web pages,
        # it keeps every answer: no cache file of our own unless asked for.
        shared = bool(_env("DOMAINFINDER_SOURCE_PROXY") and _env("DOMAINFINDER_WEB_PROXY"))
        return cls(
            use_cache=_bool("DOMAINFINDER_CACHE", not shared) if _env("DOMAINFINDER_CACHE") else not shared,
            dns_mode=_env("DOMAINFINDER_DNS_MODE", "auto") or "auto",
            cache_dir=Path(cache_dir) if cache_dir else default_cache_dir(),
            cache_ttl_hours=_int("DOMAINFINDER_CACHE_TTL_HOURS", 720),
            cache_max_stale_days=_int("DOMAINFINDER_CACHE_MAX_STALE_DAYS", 30),
            concurrency=_int("DOMAINFINDER_CONCURRENCY", 12),
            high_threshold=_int("DOMAINFINDER_HIGH_THRESHOLD", 70),
            review_threshold=_int("DOMAINFINDER_REVIEW_THRESHOLD", 40),
            hackertarget=_bool("DOMAINFINDER_HACKERTARGET", True),
            hackertarget_cache_only=_bool("DOMAINFINDER_HACKERTARGET_CACHE_ONLY", False),
            shared_ns_threshold=_int("DOMAINFINDER_SHARED_NS_THRESHOLD", 5000),
            sec_user_agent=_env("DOMAINFINDER_SEC_USER_AGENT"),
            contact=_env("DOMAINFINDER_CONTACT"),
            viewdns_key=_env("VIEWDNS_API_KEY"),
            securitytrails_key=_env("SECURITYTRAILS_API_KEY"),
            whoisxml_key=_env("WHOISXML_API_KEY"),
            domaintools_user=_env("DOMAINTOOLS_API_USERNAME"),
            domaintools_key=_env("DOMAINTOOLS_API_KEY"),
            whois=_bool("DOMAINFINDER_WHOIS", True),
            all_tlds=_bool("DOMAINFINDER_ALL_TLDS", False),
            csp_discovery=_bool("DOMAINFINDER_CSP", True),
            wikidata=_bool("DOMAINFINDER_WIKIDATA", True),
            crtsh_db=_bool("DOMAINFINDER_CRTSH_DB", True),
            crtsh_db_limit=max(1000, _int("DOMAINFINDER_CRTSH_DB_LIMIT", 50_000)),
            crtsh_db_timeout=float(max(30, _int("DOMAINFINDER_CRTSH_DB_TIMEOUT", 300))),
            acquisitions=_bool("DOMAINFINDER_ACQUISITIONS", True),
            gleif=_bool("DOMAINFINDER_GLEIF", True),
            whoisxml_search=_env("DOMAINFINDER_WHOISXML_SEARCH", "both").lower() or "both",
            whoisxml_max_pages=_int("DOMAINFINDER_WHOISXML_MAX_PAGES", 1),
            source_proxy=_env("DOMAINFINDER_SOURCE_PROXY"),
            source_ca=_env("DOMAINFINDER_SOURCE_CA"),
            web_proxy=_env("DOMAINFINDER_WEB_PROXY"),
            dns_server=_env("DOMAINFINDER_DNS_SERVER"),
            nameserver_proxy=_env("DOMAINFINDER_NAMESERVER_PROXY"),
            fresh=_bool("DOMAINFINDER_FRESH", False),
            rate_share=max(1, _int("DOMAINFINDER_RATE_SHARE", 1)),
            idn="punycode" if _env("DOMAINFINDER_IDN").lower() == "punycode" else "unicode",
        )
