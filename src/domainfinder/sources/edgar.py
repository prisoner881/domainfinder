"""SEC EDGAR Exhibit 21 (subsidiaries) → '<name>.com' guesses (US public companies)."""

from __future__ import annotations

import html as htmllib
import logging
import re

from ..models import Candidate
from ..orgnames import normalize, same_org
from .base import Source, SourceContext

log = logging.getLogger(__name__)

TICKERS = "https://www.sec.gov/files/company_tickers.json"
SUBMISSIONS = "https://data.sec.gov/submissions/CIK{cik:010d}.json"
COMPANY_SEARCH = "https://www.sec.gov/cgi-bin/browse-edgar"
ARCHIVE = "https://www.sec.gov/Archives/edgar/data/{cik}/{acc}/"
TTL = 7 * 86400
CELL = re.compile(r"<t[dh][^>]*>(.*?)</t[dh]>", re.I | re.S)
TAG = re.compile(r"<[^>]+>")
NOT_NAMES = re.compile(r"^(name|jurisdiction|state|country|subsidiar|percent|owned|organized|incorporat|\(?\d)", re.I)


# Exhibit 21 file names vary by filer: ex21.htm, ex-21.htm, ex211.htm,
# zdp-20260630xexhibit21.htm, exhibit21_1.htm ...
EX21_NAME = re.compile(r"(?:ex|exhibit)[-_.]?21", re.I)
HREF = re.compile(r'href="([^"]+)"', re.I)

# The SEC's SGML wrapper (<DOCUMENT><TYPE>EX-21<FILENAME>x.htm ... <TEXT>):
# its fields are not subsidiary names.
SGML_HEADER = re.compile(r"<DOCUMENT>.*?<TEXT>|</TEXT>\s*</DOCUMENT>", re.I | re.S)
NON_TEXT = re.compile(r"<(script|style|head)\b.*?</\1\s*>|<!--.*?-->", re.I | re.S)
# Closing (or opening) a block ends a name; inline wrappers inside one (a
# spacer <div style="display:inline-block">) are spaces.
BLOCK_BREAK = re.compile(r"<(?:div|p|br|li|h\d)\b(?![^>]*inline-block)[^>]*>|</(?:p|li|h\d)\s*>", re.I)
LEGAL_FORM_END = re.compile(
    r"\b(?:inc|incorporated|llc|l\.l\.c|llp|lp|l\.p|ltd|limited|corp|corporation|co|company|gmbh|ag|s\.?a|"
    r"s\.?a\.?s|s\.?r\.?l|b\.?v|n\.?v|plc|pty|pte|oy|ab|a/s|aps|kk|ltda|s\.?de\s+r\.?l\.?(?:\s+de\s+c\.?v)?)\.?$",
    re.I)
# What filers write around a name in the same cell: a list number before it,
# and after it the legal description (", a Delaware corporation") or, behind
# the legal form, bracketed notes ("LLC (South Carolina)", "Inc. (a)(b)", "Inc. 2,3").
LIST_NUMBER = re.compile(r"^\(?\d{1,4}[.)]\s+(?=\S)")
DESCRIPTION = re.compile(r",\s+an?\s+.{0,80}?\b(?:corporation|company|partnership|trust|association)\.?$", re.I)
NOTES_END = re.compile(r"(?:\s*\([^()]*\)|\s+\d{1,2}(?:,\s?\d{1,2})*)+\s*$")
ROW = re.compile(r"<tr[^>]*>(.*?)</tr>", re.I | re.S)
TABLE = re.compile(r"<table[^>]*>(.*?)</table>", re.I | re.S)


def _text(cell: str) -> str:
    return " ".join(htmllib.unescape(TAG.sub(" ", cell)).split())


def _bare_name(text: str) -> str:
    """A listed name without its list number, description and notes."""
    text = DESCRIPTION.sub("", LIST_NUMBER.sub("", text))
    bare = NOTES_END.sub("", text)
    return bare if LEGAL_FORM_END.search(bare) else text


def _name_column(rows: list[list[str]]) -> int:
    """The leftmost column that is regularly filled in. Later columns hold the
    jurisdiction or ownership; empty leading columns are layout spacers, and a
    column of list numbers ("1.", "2.") holds no names."""
    width = max(len(r) for r in rows)
    filled = [sum(1 for r in rows if i < len(r) and re.search(r"[^\W\d_]{2}", r[i]))
              for i in range(width)]
    best = max(filled)
    return next(i for i, n in enumerate(filled) if n >= best / 2)


def subsidiary_names(doc: str) -> list[str]:
    """Subsidiary names from an Exhibit 21: each table's name column; for an
    exhibit without tables (fixed-layout pages place every cell in its own
    positioned <div>), the text blocks that end in a legal form."""
    doc = SGML_HEADER.sub("", doc)
    names: list[str] = []
    cells: list[str] = []
    for table in TABLE.findall(doc) or ([doc] if ROW.search(doc) else []):
        rows = [[_text(c) for c in CELL.findall(r)] for r in ROW.findall(table)]
        rows = [r for r in rows if any(r)]
        if not rows:
            continue
        col = _name_column(rows)
        cells += [r[col] for r in rows if col < len(r) and r[col]]
    if not cells:
        # No table: one name per block, and only blocks that read as a company
        # (jurisdictions, percentages and headings carry no legal form).
        text = BLOCK_BREAK.sub("\n", NON_TEXT.sub(" ", doc))
        cells = [b for b in (_text(x) for x in text.split("\n")) 
                 if LEGAL_FORM_END.search(b) or LEGAL_FORM_END.search(_bare_name(b))]
    for raw in cells:
        text = _bare_name(_text(raw))
        if not (3 <= len(text) <= 90) or NOT_NAMES.match(text):
            continue
        if not re.search(r"[A-Za-z]{3}", text):
            continue
        if text not in names:
            names.append(text)
    return names


def ex21_from_index(page: str) -> list[str]:
    """Exhibit 21 documents from a filing's -index.htm, by their declared
    document type (EX-21, EX-21.1, ...), whatever the file is called."""
    out = []
    for row in ROW.findall(page):
        cells = [_text(c) for c in CELL.findall(row)]
        if any(re.fullmatch(r"EX-21(\.\d+)?", c, re.I) for c in cells):
            m = HREF.search(row)
            if m:
                out.append(m.group(1).rsplit("/", 1)[-1])
    return out


# EDGAR's conformed names carry a state or status tag after a slash:
# "EXAMPLE CORP /DE/", "EXAMPLE INC/MN", "EXAMPLE CORP /NEW/", "EXAMPLE PLC/ADR".
SEC_TAG = re.compile(r"\s*/\s*[A-Za-z]{0,4}\s*/?\s*$")


def sec_title(title: str) -> str:
    """An EDGAR company title without its trailing state/status tag."""
    return SEC_TAG.sub("", title or "").strip()


LEGAL_TAIL = {"inc", "incorporated", "co", "corp", "corporation", "company", "llc", "lp", "ltd", "limited",
              "plc", "sa", "nv", "ag", "the"}


# Words after a registrant's name that its domain often leaves out, and
# generic words a domain adds after the name.
HOLDING_WORDS = ("holdings", "holding", "group")
LABEL_SUFFIXES = ("reit", "group", "hq", "usa", "online", "inc", "corp")


def _run_together(title: str) -> str:
    """'ZYNTARA DATA PROCESSING INC' → 'zyntaradataprocessing' (legal forms dropped)."""
    words = re.findall(r"[a-z0-9]+", sec_title(title).lower())
    while words and words[-1] in LEGAL_TAIL:
        words.pop()
    while words and words[0] == "the":
        words.pop(0)
    return "".join(words)


def registrant_for_domain(tickers: dict, domain: str) -> str:
    """The SEC registrant whose name or ticker IS the seed's label, for a seed
    whose own pages name no organization: zyntaradataprocessing.com → 'ZYNTARA
    DATA PROCESSING INC' (name run together), quil.com → 'QUILLON WIDGETS CORP'
    (ticker QUIL, and the name starts with it). Exactly one registrant must
    match; anything looser (a ticker alone, a partial name) is a guess."""
    label = re.sub(r"[^a-z0-9]", "", domain.split(".")[0].lower())
    if len(label) < 2:
        return ""
    hits: dict[int, str] = {}
    loose: dict[int, str] = {}  # without Holdings/Group, or with a generic word: only when nothing matches exactly
    for row in tickers.values():
        title, ticker = row.get("title", ""), str(row.get("ticker", "")).lower()
        run = _run_together(title)
        if not run:
            continue
        # 'ZYNTARA CORP' is zyntaracorp.com too: the legal form is part of some labels.
        whole = "".join(re.findall(r"[a-z0-9]+", sec_title(title).lower()))
        # 'ZYNTARA CORP' is zyntaracorporation.com: the legal form written out in full.
        spelled = re.sub(r"(corp|inc|co)$", lambda m: {"corp": "corporation", "inc": "incorporated",
                                                       "co": "company"}[m.group(1)], whole)
        # 'ZYNTARA DATA HOLDINGS INC' is zyntaradata.com, and zyntarareit.com
        # is 'ZYNTARA INC' with a generic word after its name.
        bare = re.sub(f"({'|'.join(HOLDING_WORDS)})$", "", run)
        suffixed = any(label == bare + w for w in LABEL_SUFFIXES)
        if run == label or whole == label or spelled == label or (
                ticker == label and len(label) >= 3 and run.startswith(label)):
            hits[int(row.get("cik_str", 0))] = sec_title(title)
        elif len(bare) >= 4 and (bare == label or suffixed):
            loose[int(row.get("cik_str", 0))] = sec_title(title)
    if hits:
        return next(iter(hits.values())) if len(hits) == 1 else ""
    return next(iter(loose.values())) if len(loose) == 1 else ""


def guesses(name: str) -> list[str]:
    toks = normalize(name).split()
    if not toks or len(toks) > 3:
        return []
    slug = "".join(toks)
    if not (4 <= len(slug) <= 30) or not slug.isalnum():
        return []
    return [f"{slug}.com"]


def search_form(name: str) -> str:
    """The organization's name as SEC's company search (which matches from the
    start of the conformed name) expects it: 'The Zyntara Corporation' →
    'Zyntara Corp', 'Quillon, Incorporated' → 'Quillon Inc'."""
    n = re.sub(r"(?i)^the\s+", "", name.strip())
    n = re.sub(r"[,.]", "", n)
    n = re.sub(r"(?i)\bcorporation$", "Corp", n)
    n = re.sub(r"(?i)\bincorporated$", "Inc", n)
    n = re.sub(r"(?i)\bcompany$", "Co", n)
    return " ".join(n.split())


class EdgarSource(Source):
    name = "edgar"
    description = "SEC EDGAR Exhibit 21 subsidiary names → <name>.com guesses"

    def enabled(self) -> bool:
        return bool(self.settings.sec_user_agent)

    def disabled_reason(self) -> str:
        return "set DOMAINFINDER_SEC_USER_AGENT (name + contact e-mail, per SEC policy)"

    async def _last_10k(self, ctx: SourceContext, hdr: dict, cik: int) -> str | None:
        """The accession number (no dashes) of the registrant's latest 10-K, or None."""
        r = await ctx.http.get(SUBMISSIONS.format(cik=cik), headers=hdr, ttl=TTL)
        if not r.ok:
            return None
        try:
            recent = r.json()["filings"]["recent"]
            idx = next(i for i, f in enumerate(recent["form"]) if f == "10-K")
            return recent["accessionNumber"][idx].replace("-", "")
        except (ValueError, KeyError, StopIteration):
            return None

    async def _former_registrant(self, ctx: SourceContext, hdr: dict) -> int | None:
        """A company that filed 10-Ks but is no longer in SEC's ticker list (taken
        private, deregistered, delisted): SEC's company search names one company
        with the organization's name, and its last Exhibit 21 still applies."""
        tries = []
        for name in ctx.org_names[:2]:  # as written first ('Warner Bros. Discovery, Inc.'), then SEC's form
            tries += [(name, name)] + ([(name, search_form(name))] if search_form(name) != name else [])
        for name, query in tries:
            r = await ctx.http.get(COMPANY_SEARCH, headers=hdr, ttl=TTL,
                                   params={"action": "getcompany", "company": query, "type": "10-K",
                                           "owner": "include", "count": "10", "output": "atom"})
            if not r.ok:
                continue
            m = re.search(r"<cik>(\d+)</cik>.*?<conformed-name>([^<]+)</conformed-name>", r.text, re.S)
            if m and "<entry>" in r.text and same_org(htmllib.unescape(m.group(2)), name):
                ctx.notes.append(f"edgar: {htmllib.unescape(m.group(2))}, the registrant with 10-K filings, is not the "
                                 "one in SEC's current ticker list (taken private, deregistered, or replaced by a new "
                                 "holding company): its last Exhibit 21 is used")
                return int(m.group(1))
        return None

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        hdr = {"User-Agent": self.settings.sec_user_agent}
        r = await ctx.http.get(TICKERS, headers=hdr, ttl=TTL)
        if not r.ok:
            ctx.notes.append(f"edgar: ticker list unavailable (HTTP {r.status})")
            return []
        cik = None
        try:
            # "ZyntaraMobil" for "ZYNTARA MOBIL CORP": a name written run together
            # matches the registrant's with its spaces removed.
            joined = {normalize(o).replace(" ", "") for o in ctx.org_names} - {""}
            for row in r.json().values():
                title = sec_title(row.get("title", ""))
                if any(same_org(title, o) for o in ctx.org_names) or normalize(title).replace(" ", "") in joined:
                    cik = int(row["cik_str"])
                    ctx.sec_registrant = title
                    break
        except (ValueError, KeyError, AttributeError):
            return []
        if cik is None:
            cik = await self._former_registrant(ctx, hdr)
        if cik is None:
            # The certificate's or registration's name can be a subsidiary's
            # ('Zyntara Media LLC' on zyntaracorporation.com): the registrant whose own
            # name or ticker is the seed's label.
            held = registrant_for_domain(r.json(), ctx.seed.domain)
            for row in (r.json().values() if held else []):
                if sec_title(row.get("title", "")) == held:
                    cik = int(row["cik_str"])
                    ctx.sec_registrant = held
                    ctx.notes.append(f"edgar: {held}, whose name fits the seed's label (the organization names "
                                     "found match no registrant)")
                    ctx.sec_subsidiaries.append(held)
                    break
        if cik is None:
            ctx.notes.append("edgar: no SEC registrant matches the seed's organization")
            return []
        acc = await self._last_10k(ctx, hdr, cik)
        if acc is None:
            # A new holding company that took over the ticker has filed no 10-K
            # yet: the registrant that did (the name SEC's search finds) still applies.
            older = await self._former_registrant(ctx, hdr)
            if older is not None and older != cik:
                cik, acc = older, await self._last_10k(ctx, hdr, older)
        if acc is None:
            ctx.notes.append("edgar: no 10-K found")
            return []
        base = ARCHIVE.format(cik=cik, acc=acc)
        dashed = f"{acc[:10]}-{acc[10:12]}-{acc[12:]}"
        r = await ctx.http.get(base + "index.json", headers=hdr, ttl=TTL, cache_404=False)
        index_status = r.status
        try:
            items = r.json()["directory"]["item"] if r.ok else []
        except (ValueError, KeyError):
            items = []
        ex21 = [i["name"] for i in items if EX21_NAME.search(i.get("name", ""))]
        if not ex21:  # unusual file name: the filing index declares each document's type
            r = await ctx.http.get(base + f"{dashed}-index.htm", headers=hdr, ttl=TTL)
            ex21 = ex21_from_index(r.text) if r.ok else []
            if not r.ok and index_status != 200:
                ctx.notes.append(f"edgar: filing index unavailable (HTTP {r.status or index_status or r.error})")
                return []
        if not ex21:
            ctx.notes.append(f"edgar: latest 10-K ({dashed}) lists no Exhibit 21 document")
            return []
        r = await ctx.http.get(base + ex21[0], headers=hdr, ttl=TTL)
        if not r.ok:
            return []
        out: dict[str, Candidate] = {}
        for name in subsidiary_names(r.text):
            if name not in ctx.sec_subsidiaries:
                ctx.sec_subsidiaries.append(name)
            for g in guesses(name):
                if g == ctx.seed.domain:
                    continue
                ctx.subsidiary_names.setdefault(g, name)
                out.setdefault(g, Candidate(domain=g, sources={self.name: f"Exhibit 21: {name}"}))
        ctx.notes.append(f"edgar: {len(out)} guesses from CIK {cik} Exhibit 21")
        # Only guesses that exist are worth verifying. Same check as the TLD
        # sweeps: DNS errors are retried, then the registry's delegation asked.
        from .cctld import registered_names
        found = set(await registered_names(ctx, list(out), parallel=8))
        return [c for d, c in out.items() if d in found]


LEGAL_SPELLED = [(r"\bCORP$", "Corporation"), (r"\bINC$", "Inc."), (r"\bCO$", "Company"), (r"\bLTD$", "Limited"),
                 (r"\bHOLDINGS?$", lambda m: m.group(0).title())]


def spelled(name: str) -> str:
    """A name as SEC writes it ('CBS CORP', 'VIACOM INC') with its legal form
    spelled the way certificates write it ('ZDP Corporation', 'QUILLON Inc.');
    crt.sh's organization search matches exactly."""
    # SEC's state of incorporation ('ZYNTARA HOMES INC/MI/', 'QUILLON CORP/FL')
    # is no part of the name.
    n = re.sub(r"\s*/[A-Z]{2}/?$", "", " ".join(name.split()))
    n = re.sub(r"[.,]+$", "", n)
    for pat, rep in LEGAL_SPELLED:
        n2 = re.sub(pat, rep, n, flags=re.I)
        if n2 != n:
            return n2
    return n


async def sec_former_names(http, user_agent: str, org_names: list[str]) -> list[str]:
    """SEC's former names of the registrant the organization is (matched by
    name in the ticker list, else by SEC's company search), newest first,
    spelled as certificates write them. [] when none or SEC is not asked."""
    if not user_agent or not org_names:
        return []
    hdr = {"User-Agent": user_agent}
    cik = None
    try:
        r = await http.get(TICKERS, headers=hdr, ttl=TTL)
        if r.ok:
            for row in r.json().values():
                if any(same_org(sec_title(row.get("title", "")), o) for o in org_names):
                    cik = int(row["cik_str"])
                    break
        for name in ([] if cik else org_names[:2]):
            for query in dict.fromkeys([name, search_form(name)]):
                s = await http.get(COMPANY_SEARCH, headers=hdr, ttl=TTL,
                                   params={"action": "getcompany", "company": query, "type": "10-K",
                                           "owner": "include", "count": "10", "output": "atom"})
                m = re.search(r"<cik>(\d+)</cik>.*?<conformed-name>([^<]+)</conformed-name>", s.text, re.S) \
                    if s.ok else None
                if m and "<entry>" in s.text and same_org(htmllib.unescape(m.group(2)), name):
                    cik = int(m.group(1))
                    break
            if cik:
                break
        if not cik:
            return []
        r = await http.get(SUBMISSIONS.format(cik=cik), headers=hdr, ttl=TTL)
        former = r.json().get("formerNames") or [] if r.ok else []
    except Exception:  # noqa: BLE001 - enrichment never stops a run
        return []
    former = sorted(former, key=lambda f: f.get("to") or "", reverse=True)
    out: list[str] = []
    for f in former:
        n = spelled(f.get("name", ""))
        if n and not any(same_org(n, o) for o in [*org_names, *out]):
            out.append(n)
    return out



async def renamed_into_group(http, user_agent: str, names: list[str], group: list[str]) -> list[str]:
    """Of these names of companies listed with SEC (found on candidates), those
    whose own SEC record lists a former name in the group: the seed's parent
    under its new name ('United Parks & Resorts Inc.', formerly SeaWorld
    Entertainment, which GLEIF still shows). [] when SEC is not asked."""
    if not user_agent or not names or not group:
        return []
    hdr = {"User-Agent": user_agent}
    try:
        r = await http.get(TICKERS, headers=hdr, ttl=TTL)
        by_name = {normalize(sec_title(v.get("title", ""))): int(v["cik_str"]) for v in r.json().values()} if r.ok else {}
    except Exception:  # noqa: BLE001 - enrichment never stops a run
        return []
    out: list[str] = []
    for name in names[:20]:
        cik = by_name.get(normalize(name))
        if not cik:
            continue
        try:
            s = await http.get(SUBMISSIONS.format(cik=cik), headers=hdr, ttl=TTL)
            former = [f.get("name", "") for f in (s.json().get("formerNames") or [])] if s.ok else []
        except Exception:  # noqa: BLE001
            continue
        # A former name that another listed company holds today (a split that
        # handed the old name on, as News Corp's) says nothing of the group.
        former = [f for f in former if f and by_name.get(normalize(sec_title(spelled(f))), cik) == cik
                  and by_name.get(normalize(sec_title(f)), cik) == cik]
        if any(same_org(spelled(f), g) or same_org(f, g) for f in former for g in group):
            out.append(name)
    return out
