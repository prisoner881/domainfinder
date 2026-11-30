"""Homepage fetch: redirect chain, analytics IDs, outbound links, CSP domains."""

from __future__ import annotations

import html as htmllib
import re

from ..data import load as load_data
from ..domains import join_url, registrable, url_host
from ..http import Http
from ..models import WebInfo

ANALYTICS_PATTERNS = [
    ("ga4", re.compile(r"\b(G-[A-Z0-9]{8,12})\b")),
    ("ua", re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")),
    ("gtm", re.compile(r"\b(GTM-[A-Z0-9]{5,9})\b")),
    ("adobe-launch", re.compile(r"assets\.adobedtm\.com/(?:launch-)?([0-9a-f]{10,}|[A-Za-z0-9]{6,}/)")),
    ("fb-pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")),
    ("hotjar", re.compile(r"hjid\s*:\s*(\d{5,10})")),
    ("onetrust", re.compile(r"data-domain-script=['\"]([0-9a-f-]{36})")),
]
HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#\s]+)""", re.I)
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG = re.compile(r"<(link|meta)\b([^>]*)>", re.I)
ATTR = re.compile(r"""([a-zA-Z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")


def extract_canonical(html: str, base_url: str) -> str:
    """The page's declared canonical URL: <link rel="canonical"> first, then og:url."""
    og = ""
    for m in TAG.finditer(html[:300_000]):
        attrs = {a.group(1).lower(): (a.group(2) or a.group(3) or a.group(4) or "") for a in ATTR.finditer(m.group(2))}
        if m.group(1).lower() == "link" and "canonical" in attrs.get("rel", "").lower().split() and attrs.get("href"):
            return join_url(base_url, htmllib.unescape(attrs["href"]).strip())
        if m.group(1).lower() == "meta" and attrs.get("property", "").lower() == "og:url" and attrs.get("content"):
            og = og or join_url(base_url, htmllib.unescape(attrs["content"]).strip())
    return og


NON_TEXT = re.compile(r"<(script|style|noscript|template|svg)\b.*?</\1\s*>|<!--.*?-->", re.I | re.S)
ANY_TAG = re.compile(r"<[^>]+>")
COPYRIGHT = re.compile(
    r"(?:©|\(c\)|\bcopyright\b)\s*(?:©|\(c\)|\bcopyright\b)?\s*(?:©|\(c\))?\s*"
    r"(?:(?:19|20)\d\d\s*(?:[-–—/]\s*(?:(?:19|20)\d\d|present)\s*)?[,.:]?\s*)*"
    r"(?:by\s+)?(?P<name>[^|•·\n]{2,120})", re.I)
# Where a copyright notice's holder ends: the reservation clause, a separator,
# the next footer link.
NAME_END = re.compile(
    r"\s(?:all\s+rights|tous\s+droits|todos\s+los\s+derechos|alle\s+rechte|privacy|terms|cookie|legal|sitemap"
    r"|site\s+map|contact|-\s|–\s|—\s)", re.I)
# Credits for whoever built the site, not the site's owner.
AGENCY_CREDIT = re.compile(r"\b(?:website|site|web\s+design|design(?:ed)?|developed|powered|built|made|"
                           r"hosted|created|crafted)\s+(?:and\s+\w+\s+)?by\b", re.I)


def extract_copyright(html: str) -> list[str]:
    """Holders named in the page's visible copyright notices ("© 2026, Zyntara
    Data Processing, Inc. All rights reserved." → "Zyntara Data Processing,
    Inc."), last notice first (the footer). Scripts, styles and comments are
    skipped (font licenses in CSS name the font foundry), and so are agency
    credits ("Website by …")."""
    text = ANY_TAG.sub(" \n ", NON_TEXT.sub(" ", html[-400_000:]))
    text = htmllib.unescape(text).replace("\xa0", " ")
    out: list[str] = []
    for m in COPYRIGHT.finditer(text):
        before = text[max(0, m.start() - 60):m.start()]
        name = " ".join(m.group("name").split())
        cut = NAME_END.search(" " + name)
        if cut:
            name = name[:max(0, cut.start() - 1)]
        name = name.strip(" ,;:.-–—").strip()
        if not name or AGENCY_CREDIT.search(before.split("\n")[-1] + " " + name):
            continue
        if not re.search(r"[A-Za-z]{2}", name) or len(name.split()) > 8:
            continue
        if name not in out:
            out.append(name)
    return list(reversed(out))[:3]


def extract_analytics(html: str) -> list[str]:
    out = []
    for kind, pat in ANALYTICS_PATTERNS:
        for m in pat.finditer(html):
            v = f"{kind}:{m.group(1).rstrip('/')}"
            if v not in out:
                out.append(v)
    return out


def extract_links(html: str, base_url: str) -> list[str]:
    doms: list[str] = []
    for m in HREF.finditer(html):
        href = htmllib.unescape(m.group(1))
        if href.startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        host = url_host(join_url(base_url, href))
        if not host:
            continue
        rd = registrable(host)
        if rd and rd not in doms:
            doms.append(rd)
    return doms


def extract_csp_domains(csp: str) -> list[str]:
    doms: list[str] = []
    for tok in re.split(r"[\s;]+", csp or ""):
        if "." not in tok or tok.startswith("'"):
            continue
        rd = registrable(tok.replace("*.", ""))
        if rd and rd not in doms:
            doms.append(rd)
    return doms


async def collect_web(domain: str, http: Http, apex_resolves: bool = True, budget: float = 30.0) -> WebInfo:
    import asyncio

    try:
        return await asyncio.wait_for(_collect_web(domain, http, apex_resolves), budget)
    except asyncio.TimeoutError:
        return WebInfo(error=f"no web response within {budget:.0f}s")


async def _collect_web(domain: str, http: Http, apex_resolves: bool) -> WebInfo:
    info = WebInfo()
    host = domain if apex_resolves else f"www.{domain}"
    for start in (f"http://{host}/", f"https://{host}/"):
        hops, resp = await http.fetch_page(start)
        if resp.status == 0 and len(hops) <= 1:
            info.error = resp.error
            continue
        info.fetched = True
        info.start_url = start
        info.chain = [h.url for h in hops]
        info.final_url = hops[-1].url if hops else start
        info.status = resp.status
        text = resp.text or ""
        m = TITLE.search(text)
        if m:
            info.title = " ".join(htmllib.unescape(m.group(1)).split())[:200]
        info.analytics_ids = extract_analytics(text)
        info.canonical_url = extract_canonical(text, info.final_url)
        info.linked_domains = extract_links(text, info.final_url)
        info.csp_domains = extract_csp_domains(resp.headers.get("content-security-policy", ""))
        info.copyright_orgs = extract_copyright(text)
        marker = load_data().has_parking_marker(text[:200_000])
        if marker:
            info.parking_marker = marker
        info.error = ""
        break
    return info


def chain_domains(info: WebInfo) -> list[str]:
    out = []
    for u in info.chain:
        rd = registrable(url_host(u))
        if rd and rd not in out:
            out.append(rd)
    return out


def own_page(info: WebInfo, domain: str) -> bool:
    """Did the page the collector ended on come from `domain` itself? After a
    redirect to another domain, the page (its tags, CSP, links) is the target's
    and is not evidence about `domain`."""
    if not info.fetched:
        return False
    url = info.final_url or (info.chain[-1] if info.chain else "")
    return registrable(url_host(url)) == domain
