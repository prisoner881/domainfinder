"""Organization-name normalization and comparison."""

from __future__ import annotations

import html as htmllib
import re
import unicodedata

LEGAL_SUFFIXES = {
    "inc", "incorporated", "llc", "llp", "lp", "ltd", "limited", "corp", "corporation", "co",
    "company", "gmbh", "mbh", "ag", "kg", "sa", "sas", "sarl", "srl", "spa", "bv", "nv", "plc",
    "pty", "pte", "oy", "oyj", "ab", "as", "asa", "aps", "kk", "kabushiki", "kaisha", "sl",
    "sro", "zoo", "sp", "ltda", "cv", "de", "the", "holdings", "holding", "group", "intl",
    "international", "pvt", "private", "se", "lda", "bhd", "sdn", "tbk",
    "public",  # "public limited company", the long form of plc
}


def normalize(name: str) -> str:
    """'Zyntara Data Processing, Inc.' → 'zyntara data processing'."""
    if not name:
        return ""
    # Registries and certificate tools sometimes hand back HTML-escaped text
    # ("Zyntara &amp; Quillon"); decode it first.
    s = unicodedata.normalize("NFKD", htmllib.unescape(name))
    s = "".join(ch for ch in s if not unicodedata.combining(ch)).lower()
    s = s.replace("&", " and ")
    s = re.sub(r"[^a-z0-9]+", " ", s)
    toks = s.split()
    while toks and toks[-1] in LEGAL_SUFFIXES:
        toks.pop()
    while toks and toks[0] == "the":
        toks.pop(0)
    # 'Board of Regents of the University of Zyntara', 'Trustees of Zyntara
    # College': a governing board's legal form names the body it governs.
    s = " ".join(toks)
    m = GOVERNING_BOARD.match(s)
    return m.group(1) if m else s


GOVERNING_BOARD = re.compile(r"^(?:board of (?:regents|trustees|governors|visitors|supervisors) of|regents of|"
                             r"trustees of|president and fellows of|governors of)(?: the)? (.+)$")


def tokens(name: str) -> list[str]:
    return normalize(name).split()


GOV_OFFICE = re.compile(r"^(?:(?:u s|us|united states|federal)\s+)?((?:department|ministry|office|bureau|secretariat|"
                        r"secretary|directorate|agency|administration|commission|council)\s+(?:of|for)\s.+)$")


def _gov_office(normalized: str) -> str:
    """The office part of a normalized government office name ('department
    of agriculture' for 'u s department of agriculture'), or ""."""
    m = GOV_OFFICE.match(normalized)
    return m.group(1) if m else ""


def same_org(a: str, b: str) -> bool:
    """True when two organization names plausibly name the same company.

    Exact match after normalization, or one name's tokens are a leading run of
    the other's with at least two tokens ("Zyntara Data Processing" vs
    "Zyntara Data Processing Limited"). A single short token ("ZDP") only
    matches exactly, so "ZDP" ≠ "Zone de Plaisance".
    """
    na, nb = normalize(a), normalize(b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    # 'Department of Agriculture' names many governments' departments; as
    # the leading words of 'Department of Agriculture, Fisheries and
    # Forestry' (Australia) it is not the same body. Government office names
    # match only exactly (a leading 'U.S.' or 'United States' ignored).
    ga, gb = _gov_office(na), _gov_office(nb)
    if ga or gb:
        return bool(ga and gb and ga == gb)
    ta, tb = na.split(), nb.split()
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if len(short) < 2 and len("".join(short)) < 10:
        return False
    if long_[: len(short)] != short:
        return False
    # 'American Zyntara Federal Credit Union' or 'Zyntara Employees Association'
    # carries the company's name but is a body of its own (its members' or
    # its staff's), not the company.
    rest = " " + " ".join(long_[len(short):]) + " "
    return not any(f" {w} " in rest for w in SEPARATE_BODIES)


# Words after an organization's name that make the longer name a separate body.
SEPARATE_BODIES = ("credit union", "fcu", "employees", "employee", "retirees", "alumni",
                   # public bodies that share a place name with a company
                   "school district", "public schools", "school board", "independent school district",
                   "isd", "county", "public library", "library district", "township")


def any_match(name: str, names: list[str]) -> str | None:
    for n in names:
        if same_org(name, n):
            return n
    return None


# Placeholder values that certificate tools and registration forms fill in
# when nobody types an organization (OpenSSL's "Internet Widgits Pty Ltd" and
# "Default Company Ltd", "SomeOrganization", "Unspecified", ...), compared
# after normalization.
PLACEHOLDER_ORGS = {
    "none", "n a", "na", "null", "private", "personal", "individual", "unspecified", "unknown",
    "not applicable", "not available", "tbd", "default", "internet widgits", "someorganization",
    "some organization", "organization", "organisation", "my company", "your company", "company name",
    "localhost", "example", "test", "acme",
}


def is_meaningful(name: str) -> bool:
    n = normalize(name)
    return len(n) >= 3 and n not in PLACEHOLDER_ORGS


def brand_fit(org: str, brand: str) -> int:
    """How well an organization name fits a domain label, best first:
    4 = the name is the label ('ZDP Ltd' for zdp), 3 = the name starts with
    the label ('Fresh Monte Produce Inc.' for freshmonte), 2 = its initials
    ('Zyntara Data Processing' for zdp), 1 = the label starts a later word
    or is made of the name's whole words in another order ('Monte Fresh
    Produce N.A.' for freshmonte), 0 = no fit. A hyphenated label is read
    without its hyphens ('Zyntara Data Ltd' is the name of zyntara-data)."""
    brand = re.sub(r"[^a-z0-9]", "", (brand or "").lower())
    toks = normalize(org).split()
    if len(brand) < 3 or not toks:
        return 0
    flat = "".join(toks)
    if flat == brand:
        return 4
    if flat.startswith(brand):
        return 3
    if "".join(t[0] for t in toks) == brand:
        return 2
    starts, i = [], 0
    for t in toks:
        starts.append(i)
        i += len(t)
    if any(flat.startswith(brand, s) for s in starts):
        return 1
    words = {t for t in toks if len(t) >= 2}
    reach = [True] + [False] * len(brand)  # brand[:k] is made of whole words
    for k in range(len(brand)):
        if reach[k]:
            for w in words:
                if brand.startswith(w, k):
                    reach[k + len(w)] = True
    return 1 if reach[-1] else 0


def org_fits_brand(org: str, brand: str) -> bool:
    """Does an organization name plausibly belong to a domain label?

    'Zynta Food Company, Inc.' fits 'zynta' (the label starts a word),
    'Zyntara Data Processing, Inc.' fits 'zdp' (initials), and
    'Quil Lon Fresh Produce N.A., Inc.' fits 'freshquillon' (the label is
    made of whole words of the name, in any order). 'Salesforce, Inc.' does
    not fit 'zyntara', and 'Education Partners' does not fit 'cat' (only
    inside a word)."""
    return brand_fit(org, brand) > 0
