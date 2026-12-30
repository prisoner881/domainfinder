"""[3] Compare a candidate's fingerprint with the seed's and score it.

Every rule appends an Evidence item, so the output always says *why* a
domain was kept, sent to review or rejected. Weights live in WEIGHTS; the
classification rules are in classify().
"""

from __future__ import annotations

import datetime
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from itertools import permutations
from urllib.parse import urlsplit

from .collectors.dnsinfo import rname_domain
from .collectors.rdap import NO_RDAP_SERVICE
from .collectors.web import chain_domains, own_page
from .data import load as load_data
from .domains import is_subdomain_of, label, registrable, url_host
from .entra import tenant_in_url
from .models import Candidate, Classification, Evidence, Fingerprint, Netblock, Result, Strength
from .orgnames import any_match, is_meaningful, normalize, same_org
from .sources.base import CtOrgHit

S, M, W, N, I = Strength.STRONG, Strength.MEDIUM, Strength.WEAK, Strength.NEGATIVE, Strength.INFO

WEIGHTS = {
    "redirect": 60,
    "namespace": 50,
    "namespace_mx": 50,
    "namespace_www": 50,
    "ns_set": 50,
    "ns_pair": 50,
    "ns_set_partial": 25,
    "mail_tenant": 50,
    "mx_host": 45,
    "netblock": 50,
    "netblock_former": 25,
    "netblock_provider": 50,
    "redirect_provider": 60,
    "namespace_provider": 50,
    "mx_provider": 50,
    "www_provider": 50,
    "spf_provider": 35,
    "token": 50,
    "cert_org": 50,
    "cert_org_sub": 50,
    "cert_link": 55,
    "ct_cocert": 50,
    "dmarc_auth": 50,
    "dmarc_vendor": 25,
    "dmarc_to_seed": 10,
    "rdap_org": 60,
    "rdap_org_sub": 60,
    "ct_org_current": 45,
    "ct_org_sub": 45,
    "ct_org_historic": 15,
    "ct_org_acquired": 25,
    "ct_org_acquired_historic": 5,
    "analytics": 25,
    "sso_tenant": 50,
    "spf_seed": 35,
    "spf_shared": 20,
    "soa_rname": 25,
    "soa_provider": 25,
    "mx_placeholder": 25,
    "registrar_region": 10,
    "registrar_brand": 5,
    "whois_email": 50,
    "whois_email_person": 25,
    "whois_email_same": 25,
    "whois_phone": 25,
    "whois_street": 25,
    "held_brand": 55,
    "held": 40,
    "held_brand_registrar": 35,
    "registrar_dns": 25,
    "brand_label": 5,
    "brand_org": 10,
    "subsidiary": 10,
    "seed_link": 5,
    "seed_link_brand": 35,
    "copyright_org": 40,
    "csp_trust": 50,
    "csp_trust_brand": 35,
    "csp_trust_one": 10,
    "parked": -50,
    "different_org_rdap": -40,
    "different_org_cert": -20,
    "foreign_redirect": -10,
}
# Strong evidence that comes from shared *infrastructure* (vs. paperwork).
INFRA_KINDS = {"redirect", "namespace", "namespace_mx", "namespace_www", "ns_set", "ns_pair", "mail_tenant", "mx_host", "netblock", "token", "cert_link",
               "ct_cocert", "dmarc_auth", "sso_tenant"}
# Evidence that the organization controls the domain today: something its
# operator has to set up and an outsider cannot (DNS zone, mail tenant, IP
# space, verification token, certificates issued to the organization for the
# name, authorized DMARC reports, a redirect into its sites) or the registry
# naming the organization itself. "owned" requires at least one; registration
# similarity alone (same registrar and region, brand in the name, certificates
# that have expired, SEC subsidiary names) stops at "needs review".
CONTROL_KINDS = INFRA_KINDS | {"cert_org", "ct_org_current", "rdap_org", "whois_org", "whois_email"}
# Evidence that the domain is registered to, or by, the organization.
REGISTRATION_TIES = {"rdap_org", "rdap_org_sub", "whois_org", "whois_email", "brand_org", "registrar_region",
                     "copyright_org"}
# Registries without RDAP whose WHOIS publishes no registrant to anyone.
REGISTRANT_UNPUBLISHED = {"de", "ch", "li"}
CORE_GENERIC = {"group", "co", "company", "corp", "corporation", "holdings", "holding", "inc", "llc", "ltd", "the",
                "plc", "lp", "international", "global"}


def core_name(name: str) -> str:
    """A company name without its legal form and generic words: 'Sphere
    Entertainment Group, LLC' and 'Sphere Entertainment Co.' both give
    'sphere entertainment'."""
    return " ".join(w for w in normalize(name).split() if w not in CORE_GENERIC)


SAME_CONTACT = {"whois_email_same", "whois_phone", "whois_street"}  # registration contacts equal to the seed's
OWNER_REGISTRATION = {"rdap_org", "rdap_org_sub", "whois_org", "whois_email"}
# Evidence a namesake shows too.
NAME_ONLY_KINDS = {"rdap_org", "whois_org", "copyright_org", "brand_label", "brand_org", "corroboration"}
# For a seed that is itself a cloud, CDN, DNS or hosting provider: its customer
# networks and its DNS service's default SOA contact. They count (its own
# domains use the same services) but are never control evidence, and alone
# they mark a customer of the service, not the organization's own domain.
# The same for pointing at its customer-facing services (its shared DNS,
# mail, SPF or CDN hostnames, which are on the provider lists): every
# customer's nameservers, MX, www CNAME, SPF include or redirect can point
# there once the provider's own service domains are verified.
PROVIDER_KINDS = {"netblock_provider", "soa_provider", "redirect_provider", "namespace_provider", "mx_provider",
                  "www_provider", "spf_provider"}
# Mailboxes that belong to a function, not a person: a registration with one
# at the seed's domain is the organization's own. Anything else at the seed's
# domain may be an employee's or student's personal registration.
#
# A role word may be followed by more role-ish words run together ("ipadmin",
# "domainops", "networksupportteam"), by a separator and anything ("it-ops",
# "corp.domains") or by digits ("dns2"), but not by arbitrary letters: those
# read as names ("ipatel", "itzel", "brian.webb", "tate.brandt"). Only long,
# distinctive role words may have a run-together prefix ("SoCoDNSAdmin",
# "acmehostmaster").
_ROLE_WORDS = (
    r"dns|dnsadmin|hostmaster|hostmasters|domain|domains|domainadmin|domainnames|"
    r"domain-?admin|admins?|administrator|webmaster|webadmin|web|it|itops|noc|netops|network|netadmin|sysadmin|"
    r"legal|trademarks?|brand|brands|brandprotection|ip|intellectualproperty|registrar|registrations?|"
    r"postmaster|abuse|security|infosec|info|contact|marketing|digital|internet|online|ecommerce|nic|"
    r"tech|technical|support|helpdesk|corp|corporate|registrant")
_ROLE_DISTINCT = (
    r"dnsadmins?|dnsmaster|hostmasters?|domainadmins?|domainsadmin|domainnames|webmaster|postmaster|"
    r"netadmin|sysadmin|brandprotection|trademarks")
_ROLE_MORE = (
    _ROLE_WORDS + r"|administration|ops|eng|engineering|team|teams|services?|mgmt|management|manage|manager|master|reg|"
    r"registration|alloc|addr|addressing|dept|adm|orders|desk|group|center|centre|specialist|relations|"
    r"notices|privacy|poc|complaints|reports?|role|contacts|infrastructure|operations|name|names|systems|billing|"
    r"development|maintenance|procurement|compliance|affairs|administration|us|sec|ext|v4|v6|dominios|"
    r"ing|s|e|es|er|ers")
_ROLE_TAIL = r"(?:[._-][a-z0-9._-]*|[0-9]+)?"
ROLE_MAILBOX = re.compile(
    rf"^(?:(?:[a-z0-9]*[._-])?(?:{_ROLE_WORDS})|[a-z0-9]*(?:{_ROLE_DISTINCT}))(?:{_ROLE_MORE})*{_ROLE_TAIL}$",
    re.I)

# Evidence channels. Items in one channel come from one underlying fact (one
# mail setup yields the tenant, the SPF include and the DMARC address; one
# WHOIS record yields the organization, email, phone and street), so they are
# not independent confirmations: after the strongest item of a channel, the
# second counts CHANNEL_SECOND of its points and the rest CHANNEL_REST.
# Different channels are run by different people through different systems
# (registry delegation, zone content, mail tenant, IP space, certificates,
# website, registration), so they add up in full, and agreement of several
# earns a bonus (CORROBORATION_*). A kind missing here is a channel of its own.
CHANNELS = {
    "delegation": ("namespace", "namespace_provider", "ns_set", "ns_pair", "ns_set_partial"),
    "zone": ("soa_rname", "soa_provider", "mx_placeholder"),
    "mail": ("mail_tenant", "mx_host", "namespace_mx", "mx_provider", "spf_seed", "spf_provider", "spf_shared",
             "dmarc_auth", "dmarc_vendor", "dmarc_to_seed"),
    "hosting": ("netblock", "netblock_former", "netblock_provider", "namespace_www", "www_provider"),
    "token": ("token", "sso_tenant"),
    "certificate": ("cert_link", "ct_cocert", "cert_org", "cert_org_sub", "ct_org_sub", "ct_org_current", "ct_org_historic",
                    "ct_org_acquired", "ct_org_acquired_historic"),
    "website": ("redirect", "redirect_provider", "csp_trust", "csp_trust_brand", "csp_trust_one", "analytics",
                "seed_link", "seed_link_brand", "copyright_org"),
    "registration": ("rdap_org", "rdap_org_sub", "whois_org", "whois_email", "whois_email_person", "whois_email_same", "whois_phone",
                     "whois_street",
                     "registrar_region", "registrar_brand", "held_brand", "held", "held_brand_registrar", "brand_org",
                     "registrar_dns"),
    "name": ("brand_label", "subsidiary"),
}
CHANNEL_OF = {k: ch for ch, kinds in CHANNELS.items() for k in kinds}
CHANNEL_SECOND, CHANNEL_REST = 0.5, 0.25
# Corroboration: per independent channel beyond the first that carries medium
# or strong evidence (the name channel never counts), up to the maximum.
CORROBORATION_STEP, CORROBORATION_MAX = 5, 15


def channel_of(kind: str) -> str:
    return CHANNEL_OF.get(kind, kind)


def apply_channels(ev: list[Evidence]) -> None:
    """Discount repeated evidence within a channel and add the corroboration
    bonus, in place, so the evidence points still add up to the score."""
    groups: dict[str, list[Evidence]] = defaultdict(list)
    for e in ev:
        if e.points > 0:
            groups[channel_of(e.kind)].append(e)
    for ch, items in groups.items():
        items.sort(key=lambda e: -e.points)
        for i, e in enumerate(items[1:], 1):
            share = CHANNEL_SECOND if i == 1 else CHANNEL_REST
            e.points = max(1, round(e.points * share))
            e.detail += f" (more {ch} evidence: {share:.0%} counted)"
    agree = sorted(ch for ch, items in groups.items() if ch != "name"
                   and any(e.strength in (Strength.STRONG, Strength.MEDIUM) for e in items))
    if len(agree) >= 2 and any(e.strength is Strength.STRONG for e in ev if e.points > 0):
        bonus = min(CORROBORATION_MAX, CORROBORATION_STEP * (len(agree) - 1))
        ev.append(Evidence("corroboration", Strength.WEAK, bonus,
                           f"{len(agree)} independent kinds of evidence agree ({', '.join(agree)})"))


def infra_channels(ev: list[Evidence]) -> set[str]:
    """Channels with strong infrastructure evidence: independent infrastructure matches."""
    return {channel_of(e.kind) for e in ev if e.strength is Strength.STRONG and e.kind in INFRA_KINDS - {"ns_pair"}}


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def registrar_site(target: str, registrar: str) -> bool:
    """Is `target` the registrar's own website? Derived from the registrar's
    name, not a list: "Markmonitor Inc." → markmonitor.com, "GoDaddy.com, LLC"
    → godaddy.com, "CSC Corporate Domains, Inc." → csc*.com."""
    lab = label(target).lower()
    # "GoDaddy.com" → "godaddy": a trailing ".com" is part of the brand, not a word.
    toks = [t for t in normalize(registrar).split() if t not in ("com", "net", "org", "co", "io")]
    if not lab or not toks:
        return False
    compact = "".join(toks)
    first = toks[0]
    return lab == compact or lab == first or (len(first) >= 3 and lab.startswith(first) and len(toks) > 1
                                              and lab != first and len(lab) <= len(first) + 8)


def initials(name: str) -> str:
    return "".join(t[0] for t in normalize(name).split() if t)


def plausible_org_for_label(org: str, brand: str) -> bool:
    """'Zyntara Data Processing, Inc.' is plausible for 'zdp' (initials)."""
    n = normalize(org).replace(" ", "")
    return bool(brand) and (brand in n or initials(org) == brand or n.startswith(brand))


@dataclass
class SeedProfile:
    fp: Fingerprint
    org_names: list[str]
    brand_labels: list[str]
    infra_orgs: list[str] = field(default_factory=list)
    netblocks: list[Netblock] = field(default_factory=list)
    ns_shared_override: bool = False  # a paid source says the NS set is mass-used

    @classmethod
    def build(cls, fp: Fingerprint, org_names: list[str], brand_labels: list[str]) -> "SeedProfile":
        data = load_data()
        p = cls(fp=fp, org_names=org_names, brand_labels=brand_labels)
        for nb in fp.netblocks:
            if nb.org and not data.is_shared_hosting_net(nb):
                p.netblocks.append(nb)
                if nb.org not in p.infra_orgs:
                    p.infra_orgs.append(nb.org)
            elif nb.org and any_match(nb.org, org_names):
                p.netblocks.append(nb)
        return p


GOV_SUFFIX = re.compile(r"^(?:[a-z0-9-]+\.)*(?:gov|gob|gouv|govt|gv|gc|gub|go)\.[a-z]{2}$")


def foreign_government_suffix(domain: str, seed: str) -> str:
    """The domain's government-only public suffix ('gov.au') when it is not
    the seed's own, or "". Such registries (gov.au, gov.uk, gob.mx, gc.ca, go.jp,
    ...) admit only their country's government bodies, so a seed elsewhere
    cannot own the domain (it may operate it for that government)."""
    from .domains import suffix
    sfx = suffix(domain)
    if not sfx or not GOV_SUFFIX.match(sfx):
        return ""
    return sfx if suffix(seed) != sfx else ""


US_GOVERNMENT = {"gov", "mil"}


def cloudflare_pair(ns: set[str]) -> bool:
    """Two Cloudflare account nameservers (kip.ns.cloudflare.com), not its
    secondary-DNS or custom ones."""
    return len(ns) == 2 and all(re.fullmatch(r"[a-z]+\.ns\.cloudflare\.com", h) for h in ns)


def government_suffix(domain: str) -> str:
    """The domain's government-only public suffix (gov, mil, gov.au), or ""."""
    from .domains import suffix
    sfx = suffix(domain) or ""
    return sfx if sfx.split(".")[-1] in US_GOVERNMENT or GOV_SUFFIX.match(sfx) else ""


# Public suffixes only public bodies hold: schools (sch.uk, k12.<state>.us,
# private schools under pvt.k12.<state>.us), US public libraries and community
# colleges. A company's domain is never under one.
PUBLIC_BODY_ZONE = re.compile(r"(?:^|\.)(?:sch\.uk|k12\.[a-z]{2}\.us|lib\.[a-z]{2}\.us|cc\.[a-z]{2}\.us)$")


# Words that name a separately run business in a copyright notice: practices,
# clinics, pharmacies, realty and property businesses, franchisees. A notice
# naming another business is a sign only with one of these ("Associates"
# alone named a merchandise vendor).
INDEPENDENT_BUSINESS = re.compile(
    r"\b(?:specialists?|clinics?|practice|physicians|medical group|oncology|hematology|urology|"
    r"radiology|radiation|cancer (?:center|centers|care|institute)|dental|dentistry|orthodontics?|pharmacy|"
    r"apotheke|apotheek|veterinary|animal hospital|realty|realtors?|real estate|properties|property|"
    r"apartments|industrial|franchisee|independently owned|"
    # dealers and franchisees (the affiliates and franchise rule): their own
    # business names on their own pages
    r"dealership|dealer group|autohaus|autohauser|autohäuser|autohaeuser|concessionnaire|concesionario|"
    r"concessionaria|car dealer|motor dealer|franchise owner|licensee|owned and operated by)\b")


# A domain named for sending mail on someone's behalf ("acme-email",
# "email-acme", "acmeenews").
SENDING_NAME = re.compile(r"^(?:e|email|info|hello|news|enews|mail|reply|offers|go|click|pages)-|"
                          r"(?:-?e?mails?|-?enews|-news|-service|-info|-notify|-notifications|-communications)$")


def service_domains(fp: Fingerprint) -> set[str]:
    """The domains of the zone's nameservers and mail hosts."""
    return {d for d in (registrable(h.lower().rstrip(".")) for h in [*fp.ns, *fp.mx]) if d}


def soa_of_dns_service(fp: Fingerprint) -> bool:
    """The zone's administrator sits at the same domain as its own nameservers
    (hostmaster at the DNS service that hosts it): the service's default
    contact, not the domain owner's choice. Used only for a provider seed's
    customers; elsewhere an organization's own DNS domain is its own."""
    if not fp.soa_rname or not fp.ns:
        return False
    ns_domains = {registrable(h.lower().rstrip(".")) for h in fp.ns}
    return rname_domain(fp.soa_rname.lower().rstrip("."), fp.domain) in ns_domains


# Hosted sign-in services: a site redirecting its visitors to one says
# nothing about who owns it (like the Entra tenant check, for other providers).
SIGNIN_SERVICES = {"amazoncognito.com", "okta.com", "oktapreview.com", "okta-emea.com", "auth0.com",
                   "onelogin.com", "pingone.com", "pingidentity.com", "b2clogin.com", "microsoftonline.com",
                   "duosecurity.com", "jumpcloud.com"}


# Registries that keep no registrant data: only the registrar's record names one.
THIN_REGISTRY_TLDS = {"com", "net", "cc", "tv", "jobs", "name"}


def public_body_zone(domain: str) -> str:
    """The domain's public suffix when only schools, libraries or community colleges hold it, or ""."""
    from .domains import suffix
    sfx = suffix(domain) or ""
    return sfx if PUBLIC_BODY_ZONE.search(sfx) else ""


def registered_years(fp: Fingerprint) -> float:
    """Years since the domain's registry registration date; 0 when unknown."""
    created = (fp.rdap.created if fp.rdap else "") or ""
    try:
        d = datetime.date.fromisoformat(created[:10])
    except ValueError:
        return 0.0
    return (datetime.date.today() - d).days / 365.25

class Scorer:
    def __init__(
        self,
        seed: SeedProfile,
        high_threshold: int = 70,
        review_threshold: int = 40,
        ct_org_domains: dict[str, CtOrgHit] | None = None,
        subsidiary_names: dict[str, str] | None = None,
        shared_ns_domains: set[str] | None = None,
        ct_cocerts: dict[str, list[list[str]]] | None = None,
    ):
        self.seed = seed
        self.high = high_threshold
        self.review = review_threshold
        self.ct = ct_org_domains or {}
        self.subs = subsidiary_names or {}
        # The seed organization's own names (not its subsidiaries'): set by the
        # pipeline; used to tell a subsidiary-name match from the seed's own.
        self.core_orgs: list[str] | None = None
        # Former legal names (GLEIF): neither the organization's nor another's.
        self.former_orgs: list[str] = []
        self.wikidata_subs: list[str] = []
        self.kept_targets: set[str] = set()  # domains in review in this run: a redirect there is not "unrelated"
        self.other_companies: set[str] = set()  # normalized names of companies listed with SEC (any)
        self.own_group: list[str] = []
        self.other_cores: set[str] = set()  # core names (legal and generic words removed) of listed companies
        self.sec_subs: list[str] = []  # every Exhibit 21 name  # the seed's SEC registrant and GLEIF parents: never "another company"
        self.org_cert_redirect_in: set[str] = set()  # sites that domains with the organization's certificate redirect to
        # A parent organization's name shared by its siblings (a .gov
        # department): neither the seed's nor another's.
        self.parent_orgs: list[str] = []
        self.shared_ns_domains = set(shared_ns_domains or ())
        # Owned domains whose nameservers serve hundreds of domains: the
        # organization's in-house DNS, which may also host others' zones.
        self.inhouse_ns: set[str] = set()
        # Owned domains whose nameservers mostly serve zones registered to
        # other organizations (a hosting business the organization owns):
        # delegation there needs a second tie, like in-house DNS.
        self.hosting_ns: set[str] = set()
        # The seed's Microsoft Entra tenant ID(s): a site that signs visitors
        # in to it is an application the organization registered.
        self.seed_tenants: set[str] = set()
        # domain -> registrar, for every fingerprinted domain (score_all).
        self.registrar_of: dict[str, str] = {}
        self.ct_cocerts = ct_cocerts or {}
        self.data = load_data()
        # public-key fingerprint → domain, for verified domains' certificates
        # (filled by score_all between rounds)
        self.known_keys: dict[str, str] = {}
        # Domains the organization attests it owns: always owned, verified from
        # the first round, and their fingerprints are reference points
        # (anchors) besides the seed's. Discovery never runs from them.
        self.attested: set[str] = set()
        self.anchors: list[Fingerprint] = []
        # The seed is itself a provider (set by the pipeline; None: judge from its names).
        self.provider_seed: bool | None = None

    # ------------------------------------------------------------------ util
    def _provider_seed(self) -> bool:
        """The seed is itself a cloud, CDN, DNS, mail or hosting provider: its
        customers' domains carry its networks and DNS defaults. Decided once
        per run by the pipeline (provider.detect); without that decision, from
        the seed organization's names."""
        if self.provider_seed is not None:
            return self.provider_seed
        names = self.core_orgs if self.core_orgs is not None else self.seed.org_names
        return any(self.data.is_shared_hosting_org(n) for n in names or ())

    def _ours(self, domain: str | None, verified: set[str]) -> bool:
        return bool(domain) and (domain == self.seed.fp.domain or domain in verified)

    def _provider_combo(self, ev: list[Evidence]) -> bool:
        """For a provider seed: DMARC reports addressed to the organization,
        its brand in the name and its hosting/DNS service, all three. Each is
        weak alone (anyone can write a DMARC address or a brand into a name,
        and every customer uses the service), but a customer of the service
        sends its DMARC reports to itself, not to its provider."""
        if not self._provider_seed():
            return False
        have = {e.kind for e in ev if e.points > 0}
        return {"dmarc_to_seed", "brand_label"} <= have and bool(have & PROVIDER_KINDS)

    def _service_host(self, host: str) -> bool:
        """For a provider seed: a host of its customer-facing services (on the
        shared DNS, managed DNS, shared mail or shared SPF list, or under a
        common third-party domain other than the seed itself). Every customer
        of the service points its records at hosts like these."""
        if not self._provider_seed() or not host:
            return False
        data = self.data
        rd = registrable(host)
        if rd == self.seed.fp.domain:
            return False
        return bool(data.is_shared_dns(host) or data.is_selectable_dns(host) or data.is_shared_mail(host)
                    or data.is_shared_spf(host) or (rd and rd in data.common_third_party))

    def _host_ours(self, host: str, verified: set[str], self_domain: str) -> str | None:
        rd = registrable(host)
        if rd and rd != self_domain and self._ours(rd, verified):
            return rd
        return None

    # ----------------------------------------------------------------- rules
    def evidence(self, fp: Fingerprint, cand: Candidate, verified: set[str]) -> tuple[list[Evidence], dict]:
        ev: list[Evidence] = []
        flags = {"parked": False, "held": False, "different_org": "", "registration_match": False,
                 "redirect_target": ""}
        seed = self.seed.fp
        d = fp.domain
        data = self.data

        def add(kind, strength, detail, points=None):
            ev.append(Evidence(kind, strength, WEIGHTS.get(kind, 0) if points is None else points, detail))

        if fp.registered is False:
            add("unregistered", N, "not registered (NXDOMAIN)", 0)
            return ev, flags
        if fp.not_in_dns:
            add("not_in_dns", I, "registered, but DNS says the name does not exist (on hold, or its "
                "delegation removed); only its registration can link it", 0)

        # --- redirects ------------------------------------------------------
        hops = chain_domains(fp.web)
        later = [h for h in hops if h != d]
        ours = [h for h in later if self._ours(h, verified) and not self._service_host(h)]
        service = [h for h in later if self._ours(h, verified) and self._service_host(h)]
        tenant = next((t for t in (tenant_in_url(u) for u in [*fp.web.chain, fp.web.final_url]) if t), "")
        sso = bool(tenant and tenant in self.seed_tenants)
        if sso:
            add("sso_tenant", S, f"sign-in goes to the organization's own Microsoft Entra tenant ({tenant})")
        if ours:
            add("redirect", S, f"redirects to {ours[0]}")
        elif service:
            add("redirect_provider", S, f"redirects to {service[0]}, a service the organization runs for its "
                f"customers (not control evidence)")
        elif later:
            target = later[-1]
            flags["redirect_target"] = target
            if any(data.is_parking_host(h) for h in later):
                pass  # handled by the parking rule
            elif registrar_site(target, fp.rdap.registrar):
                # Registrars park unused client domains by redirecting them to
                # their own site: a holding signal, not an unrelated company.
                flags["registrar_redirect"] = target
                add("registrar_redirect", I, f"redirects to its registrar's own site ({target}): registered, unused", 0)
            elif sso:
                pass  # the organization's own sign-in page, not an unrelated site
            elif target in self.kept_targets:
                add("redirect_review", I, f"redirects to {target}, itself in review in this run", 0)
            elif any(registrable(h) in SIGNIN_SERVICES for h in later):
                add("redirect_signin", I, f"redirects to a hosted sign-in service ({target}): says nothing about "
                    "ownership", 0)
            else:
                add("foreign_redirect", N, f"redirects to unrelated {target}")

        # --- infrastructure in the seed's own namespace ---------------------
        # Either side of the NS records counts: the registry's delegation to
        # the seed's nameservers, or the set the zone itself publishes. A
        # zone served by the seed's DNS may list a CDN's servers inside it.
        def under_seed(hosts, service=False):
            return sorted({r for r in (self._host_ours(h, verified, d) for h in hosts
                                       if self._service_host(h) is service)
                           if r and r not in self.shared_ns_domains})
        ns_ours = under_seed(fp.ns)
        ns_via = ""
        if not ns_ours and fp.delegation_ns:
            ns_ours = under_seed(fp.delegation_ns)
            ns_via = ((" (registry delegation; the zone lists other nameservers)" if fp.ns else
                       " (registry delegation; the zone's nameservers gave no NS answer)") if ns_ours else "")
        # A provider seed's own service hosts (its shared DNS, mail or CDN
        # hostnames) are where every customer points: counted, not control.
        ns_service = [] if ns_ours else under_seed([*fp.ns, *fp.delegation_ns], service=True)
        # "localhost.zdp.com" as MX is a placeholder that says "no mail here",
        # copied into many zones; it is not mail service run by the seed. It
        # does show the zone was set up from the seed's DNS template: medium,
        # zone content, never control on its own (a spun-off business may keep
        # the template it was handed).
        mx_ours = sorted({r for r in (self._host_ours(h, verified, d) for h in fp.mx
                                      if not h.lower().startswith("localhost.") and not self._service_host(h)) if r})
        mx_service = sorted({r for r in (self._host_ours(h, verified, d) for h in fp.mx
                                         if self._service_host(h)) if r})
        mx_placeholder = sorted({r for r in (self._host_ours(h, verified, d) for h in fp.mx
                                             if h.lower().startswith("localhost.")) if r})
        cn_ours = sorted({r for r in (self._host_ours(h, verified, d) for h in fp.www_cname
                                      if not self._service_host(h)) if r})
        cn_service = sorted({r for r in (self._host_ours(h, verified, d) for h in fp.www_cname
                                         if self._service_host(h)) if r})
        nc = " (the organization's service for its customers; not control evidence)"
        if ns_ours:
            add("namespace", S, f"nameservers under {ns_ours[0]}{ns_via}")
            flags["ns_domain"] = ns_ours[0]
            if ns_ours[0] in self.inhouse_ns or ns_ours[0] in self.hosting_ns:
                flags["ns_inhouse"] = ns_ours[0]
        elif ns_service:
            add("namespace_provider", S, f"nameservers under {ns_service[0]}{nc}")
        if mx_ours:
            add("namespace_mx", S, f"MX under {mx_ours[0]}")
        elif mx_placeholder:
            add("mx_placeholder", M, f"MX placeholder localhost.{mx_placeholder[0]}: zone set up from its DNS template")
        elif mx_service:
            add("mx_provider", S, f"MX under {mx_service[0]}{nc}")
        if cn_ours:
            add("namespace_www", S, f"www CNAME to {cn_ours[0]}")
        elif cn_service:
            add("www_provider", S, f"www CNAME to {cn_service[0]}{nc}")

        # --- nameserver set ---------------------------------------------------
        seed_ns, cand_ns = set(seed.ns), set(fp.ns)
        # The registry's delegation and the zone's own set can differ, and a
        # resolver returns either: compare the best-matching pair of the two
        # sides on each end.
        pairs = [(a, b) for a in (set(seed.ns), set(seed.delegation_ns or [])) if a
                 for b in (set(fp.ns), set(fp.delegation_ns or [])) if b]
        if pairs:
            seed_ns, cand_ns = max(pairs, key=lambda p: (jaccard(*p), p[0] == set(seed.ns)))
        if seed_ns and cand_ns and not ns_ours:
            inter = seed_ns & cand_ns
            j = jaccard(seed_ns, cand_ns)
            # Nameservers seen serving very many domains behave like a managed-DNS
            # pool: only the whole set can match.
            pooled = {h for h in inter if registrable(h) in self.shared_ns_domains}
            own = {h for h in inter if not data.is_shared_dns(h) and not data.is_selectable_dns(h)} - pooled
            sel = {h for h in inter if data.is_selectable_dns(h)} | pooled
            if seed_ns == cand_ns and cloudflare_pair(seed_ns):
                # Cloudflare normally gives all zones of an account one pair,
                # out of many thousands (one host alone means nothing). Other
                # accounts can have the same pair, so it counts only next to
                # another tie (see classify()). Only the seed's pair: owned
                # domains' pairs include those of businesses it has sold.
                add("ns_pair", S, f"same Cloudflare nameserver pair as the seed ({', '.join(sorted(seed_ns))}), "
                    "normally one account's")
            elif self.seed.ns_shared_override:
                if inter:
                    add("ns_shared", I, "NS set is used by very many domains (a shared managed-DNS set); ignored", 0)
            elif own and j >= 0.5:
                add("ns_set", S, f"same dedicated nameservers ({len(inter)}/{len(seed_ns)} shared, e.g. {sorted(own)[0]})")
            elif len(sel) >= 3 and j >= 0.75:
                add("ns_set", S, f"same managed-DNS nameserver set ({len(inter)}/{len(seed_ns)} hosts, Jaccard {j:.2f})")
            elif len(sel) >= 3 and j >= 0.5:
                add("ns_set_partial", M, f"overlapping managed-DNS nameserver set (Jaccard {j:.2f})")
            elif inter:
                add("ns_shared", I, f"shares only mass-hosting nameservers ({sorted(inter)[0]}); ignored", 0)

        # --- mail -------------------------------------------------------------
        tenants = set(seed.mail_tenants) & set(fp.mail_tenants)
        if tenants:
            add("mail_tenant", S, f"same mail tenant {sorted(tenants)[0]}")
        else:
            dedicated = {
                h for h in set(seed.mx) & set(fp.mx)
                if not data.is_shared_mail(h) and registrable(h) not in (d,) and not mx_ours
            }
            if dedicated:
                add("mx_host", S, f"same dedicated MX host {sorted(dedicated)[0]}")

        # --- netblocks ----------------------------------------------------------
        for nb in fp.netblocks:
            om = any_match(nb.org, self.seed.org_names) if nb.org else None
            same_handle = any(nb.handle and nb.handle == s.handle and nb.start == s.start for s in self.seed.netblocks)
            infra = any_match(nb.org, self.seed.infra_orgs) if nb.org else None
            if om and data.is_shared_hosting_net(nb):
                # The seed is itself a cloud, CDN or hosting provider, and this
                # is one of the networks it rents to customers: every customer
                # site sits in a network registered to the seed's organization,
                # so the address alone says nothing about who runs the domain.
                # It counts like any network match but is not control evidence:
                # with nothing else, the domain is a customer (see classify()).
                add("netblock_provider", S, f"IP in {nb.label()}, a network the organization's cloud or "
                    f"hosting service shares with its customers (not control evidence)")
                break
            if om:
                add("netblock", S, f"IP in {nb.label()}")
                break
            if not data.is_shared_hosting_net(nb) and (same_handle or infra):
                add("netblock", S, f"IP in seed's netblock {nb.label()}")
                break
            if nb.org and not data.is_shared_hosting_net(nb) and any_match(nb.org, self.former_orgs):
                # A network still registered under the organization's former
                # legal name: probably its own, but networks can go with a
                # business renamed or spun off under the old name. Medium,
                # never control on its own.
                add("netblock_former", M, f"IP in {nb.label()}, registered under a former name of the organization")
                break

        # --- TXT tokens -------------------------------------------------------
        toks = set(seed.verification_tokens) & set(fp.verification_tokens)
        if toks:
            t = sorted(toks)[0]
            add("token", S, f"same TXT verification token {t[:60]}")

        self._anchor_evidence(fp, ev, add)

        # --- organization names -------------------------------------------------
        if fp.cert.subject_org and is_meaningful(fp.cert.subject_org):
            if any_match(fp.cert.subject_org, self.seed.org_names):
                if self._circular_org(fp.cert.subject_org, d, cand):
                    add("cert_org_sub", S, f"TLS certificate O={fp.cert.subject_org} "
                        f"(the subsidiary name it was found from)")
                else:
                    add("cert_org", S, f"TLS certificate O={fp.cert.subject_org}")
            elif self._brand_org(fp.cert.subject_org):
                add("brand_org", W, f"TLS certificate O={fp.cert.subject_org} carries the brand name")
            elif any_match(fp.cert.subject_org, self.parent_orgs):
                add("parent_org", I, f"TLS certificate O={fp.cert.subject_org} is the seed's parent department; "
                    f"not counted either way", 0)
            elif any_match(fp.cert.subject_org, self.former_orgs):
                add("former_org", I, f"TLS certificate O={fp.cert.subject_org} is a former name of the "
                    f"organization; not counted either way", 0)
            elif not cert_covers(fp.cert, d):
                # The server at the domain's address presents a certificate
                # for other names (a recycled cloud address, a default or
                # self-signed certificate): it says who runs that server, not
                # who owns this domain.
                add("cert_elsewhere", I, f"TLS certificate issued to {fp.cert.subject_org} is not valid for {d} "
                    f"(another site on the same server); not counted", 0)
            elif not data.is_shared_hosting_org(fp.cert.subject_org):
                flags["different_org"] = flags["different_org"] or fp.cert.subject_org
                add("different_org_cert", N, f"TLS certificate issued to {fp.cert.subject_org}")
        rorg = fp.rdap.registrant_org
        if rorg and is_meaningful(rorg) and data.is_proxy_registrant(rorg, fp.rdap.registrar):
            add("proxy_registrant", I, f"RDAP registrant '{rorg}' is the registrar or a proxy; ignored", 0)
        elif rorg and is_meaningful(rorg):
            if any_match(rorg, self.seed.org_names):
                if self._circular_org(rorg, d, cand):
                    add("rdap_org_sub", S, f"RDAP registrant {rorg} (the subsidiary name it was found from)")
                else:
                    add("rdap_org", S, f"RDAP registrant {rorg}")
                    flags["registration_match"] = True
            elif self._brand_org(rorg):
                add("brand_org", W, f"RDAP registrant {rorg} carries the brand name")
            elif any_match(rorg, self.parent_orgs):
                add("parent_org", I, f"RDAP registrant {rorg} is the seed's parent department; not counted either way", 0)
            elif any_match(rorg, self.former_orgs):
                add("former_org", I, f"RDAP registrant {rorg} is a former name of the organization; "
                    f"not counted either way", 0)
            elif any_match(rorg, self.wikidata_subs):
                add("wikidata_sub_org", I, f"RDAP registrant {rorg} is a subsidiary in Wikidata; not counted "
                    f"either way (Wikidata may list units since sold)", 0)
            else:
                flags["different_org"] = rorg
                add("different_org_rdap", N, f"RDAP registrant is {rorg}")

        hit = self.ct.get(d)
        if hit and hit.acquired:
            # Certificates in the name of a company learned from one of our
            # domains (an acquisition, but possibly a joint-venture partner or
            # a client): they show that company controls the domain, not us.
            if hit.current:
                add("ct_org_acquired", M, f"CT: {_ct_age(hit.latest_not_after)} O={hit.org}, a name found on {hit.acquired} "
                    f"({_ct_until(hit.latest_not_after)})")
            else:
                add("ct_org_acquired_historic", W, f"CT: only expired certificates O={hit.org}, a name found on "
                    f"{hit.acquired} (last {hit.latest_not_after[:10]})")
        elif hit and not any(e.kind in ("cert_org", "cert_org_sub") for e in ev):
            if hit.current and self._circular_org(hit.org, d, cand):
                add("ct_org_sub", S, f"CT: {_ct_age(hit.latest_not_after)} O={hit.org} ({_ct_until(hit.latest_not_after)}; "
                    f"the subsidiary name it was found from)")
            elif hit.current:
                add("ct_org_current", S, f"CT: {_ct_age(hit.latest_not_after)} O={hit.org} ({_ct_until(hit.latest_not_after)})")
            else:
                add("ct_org_historic", W, f"CT: only expired certificates O={hit.org} (last {hit.latest_not_after[:10]})")

        # --- TLS certificate shared with the seed or a verified domain ------------
        link = self._cert_link(fp, verified)
        if link:
            add("cert_link", S, link)
        else:
            # The same proof from CT logs: a current certificate covering the
            # candidate and the seed. Works without a live connection (holding
            # pages, bot blocking, TLS interception).
            for regs in self.ct_cocerts.get(d, []):
                shared, _ = self._shared_cert(regs, {self.seed.fp.domain, d}, verified)
                if not shared:
                    add("ct_cocert", S, f"a current certificate in CT logs covers both {d} and {self.seed.fp.domain}")
                    break

        # --- DMARC report addresses ------------------------------------------------
        dmarc = self._dmarc(fp, verified)
        if dmarc:
            add(*dmarc)

        # --- the candidate's own Content-Security-Policy ---------------------------
        # A site's CSP lists what its operator trusts. Trusting the seed and
        # other verified domains links the operators; trusting just the seed can
        # also mean "customer embeds the vendor", hence the graded weights.
        # Page evidence counts only when the page is the candidate's own: after a
        # redirect to the seed, the tags and CSP are the seed's page, and counting
        # them would score the redirect twice (a typosquat redirecting to the real
        # site would "inherit" its analytics ID and CSP).
        page_own = own_page(fp.web, d)
        trusted = sorted({x for x in fp.web.csp_domains if x != d and self._ours(x, verified)}) if page_own else []
        if len(trusted) >= 2:
            add("csp_trust", S, f"its Content-Security-Policy trusts {', '.join(trusted[:4])}")
        elif trusted and self._brand_in(d):
            add("csp_trust_brand", M, f"its Content-Security-Policy trusts {trusted[0]} and the name carries the brand")
        elif trusted:
            add("csp_trust_one", W, f"its Content-Security-Policy trusts {trusted[0]}")

        # --- web tags -------------------------------------------------------------
        ids = set(seed.web.analytics_ids) & set(fp.web.analytics_ids) if page_own else set()
        if ids:
            add("analytics", M, f"same analytics/tag ID {sorted(ids)[0]}")

        # --- SPF ------------------------------------------------------------------
        spf_ours = [i for i in fp.spf_includes if self._host_ours(i, verified, d) and not self._service_host(i)]
        spf_service = [i for i in fp.spf_includes if self._host_ours(i, verified, d) and self._service_host(i)]
        if spf_ours:
            add("spf_seed", M, f"SPF includes {spf_ours[0]}")
        elif spf_service:
            add("spf_provider", M, f"SPF includes {spf_service[0]}, the organization's mail service for its "
                f"customers (not control evidence)")
        else:
            common = [
                i for i in set(seed.spf_includes) & set(fp.spf_includes)
                if not data.is_shared_spf(i)
            ]
            if common:
                add("spf_shared", M, f"same org-specific SPF include {sorted(common)[0]}")

        # --- SOA ------------------------------------------------------------------
        rd = rname_domain(fp.soa_rname, fp.domain)
        if rd and rd != d and self._ours(rd, verified):
            if self._provider_seed() and fp.ns and all(
                    data.is_shared_dns(h) or data.is_selectable_dns(h) for h in fp.ns):
                # The seed runs a managed DNS service, which writes its own
                # hostmaster address into every customer zone's SOA.
                # Counted, but not control evidence (see classify()).
                add("soa_provider", M, f"SOA contact is at {rd}, the default the organization's DNS service "
                    f"gives every customer zone (not control evidence)")
            else:
                add("soa_rname", M, f"SOA contact is at {rd}")

        # --- registration -----------------------------------------------------------
        sr, cr = seed.rdap, fp.rdap
        same_registrar = bool(sr.registrar and cr.registrar) and (
            (sr.registrar_iana_id and sr.registrar_iana_id == cr.registrar_iana_id)
            or normalize(sr.registrar) == normalize(cr.registrar)
        )
        # A proxy registrant (CSC's own name, DNStination, ...) comes with the
        # proxy's address, so its region says nothing about the owner.
        same_region = (
            bool(sr.region_key()) and sr.region_key() == cr.region_key()
            and not data.is_proxy_registrant(sr.registrant_org, sr.registrar)
            and not data.is_proxy_registrant(cr.registrant_org, cr.registrar)
        )
        brand_registrar = self.data.is_brand_registrar(cr.registrar)
        region_comparable = (
            bool(sr.region_key() and cr.region_key())
            and not data.is_proxy_registrant(sr.registrant_org, sr.registrar)
            and not data.is_proxy_registrant(cr.registrant_org, cr.registrar)
        )
        holder = self.data.holding_registrar(fp.a, fp.ns)
        registrar_inferred = False
        if not cr.registrar and holder and holder in normalize(sr.registrar).split() and self.data.is_brand_registrar(sr.registrar):
            # No registration data published (many ccTLDs), but the domain is
            # parked on the holding infrastructure of the seed's own
            # brand-protection registrar, which serves only its clients.
            same_registrar = brand_registrar = registrar_inferred = True
        ns_reg = self.registrar_of.get(flags.get("ns_domain", ""), "")
        if (cr.registrar and sr.registrar and not same_registrar and not brand_registrar
                and self.data.is_brand_registrar(sr.registrar) and len(d.rsplit(".", 1)[-1]) > 2
                and not (ns_reg and normalize(ns_reg) == normalize(cr.registrar))):
            # The seed keeps its domains at a brand-protection registrar; this
            # gTLD domain sits at a retail registrar under another account, and
            # not at the registrar of the owned domain its nameservers are
            # under (an acquired business keeps its own registrar for all of
            # its domains).
            # (A ccTLD is often held through the registry or a local agent the
            # corporate registrar uses, under names it does not recognize.)
            flags["retail_registrar"] = cr.registrar
        if same_registrar and same_region:
            flags["registration_match"] = True
            if brand_registrar:
                add("registrar_region", W, f"same registrar ({cr.registrar}) and registrant region ({cr.region_key()})")
            else:
                add("registrar_region", I, f"same registrar ({cr.registrar}) and region ({cr.region_key()}); mass-market registrar", 0)

        held_infra = self.data.is_held(fp.a, fp.aaaa, fp.mx, fp.ns, fp.www_cname)
        if (same_registrar and brand_registrar and not registrar_inferred and not (same_registrar and same_region)
                and not region_comparable and not held_infra):
            # Brand-protection registrars serve corporate clients only. With the
            # registrant region unpublished, or published only for a privacy
            # proxy (redacted registrant), there is nothing to contradict it.
            add("registrar_brand", W, f"same brand-protection registrar ({cr.registrar}); registrant region not published")

        self._whois_contacts(fp, verified, add)

        # --- holding page (registered, unused) ---------------------------------------
        held = held_infra or bool(flags.get("registrar_redirect") and brand_registrar)
        org_label = self._org_name_label(d)
        brand = self._brand_in(d) or org_label
        if held:
            flags["held"] = True
            if flags.get("different_org"):
                # Parked at the same corporate registrar, but the registration
                # names another organization: that registrar's other client.
                add("held_other", I, f"registrar holding page; registered to another organization "
                    f"({flags['different_org']})", 0)
            elif same_registrar and same_region and brand_registrar:
                brand_org = any(e.kind == "brand_org" for e in ev)
                if brand or hit or brand_org:
                    why = ("the seed organization's name" if org_label and not self._brand_in(d)
                           else "brand name" if brand else "past certificates in the seed's name" if hit
                           else "registrant carries the brand name")
                    add("held_brand", S, f"held/inactive at the seed's brand-protection registrar, same registrant region, {why}")
                else:
                    add("held", M, "held/inactive at the seed's brand-protection registrar, same registrant region")
            elif same_registrar and brand_registrar and brand:
                where = (f"on the holding infrastructure of the seed's brand-protection registrar ({sr.registrar}; "
                         "no registration data published)" if registrar_inferred
                         else "at the seed's brand-protection registrar")
                why = ("registrant withheld" if cr.region_key() and cr.region_key() == sr.region_key() else
                       f"registrant region {cr.region_key() or 'unknown'} ≠ {sr.region_key() or 'unknown'}")
                add("held_brand_registrar", M, f"held/inactive {where}, brand name ({why})")
            elif same_registrar and brand_registrar:
                # No brand in the name and no matching region, but parked on the
                # holding infrastructure of the seed's own brand-protection
                # registrar, which serves its corporate clients only: worth what
                # the same registrar's live DNS is worth.
                add("registrar_dns", M, f"held on the holding infrastructure of the seed's brand-protection "
                    f"registrar ({sr.registrar}), a service for its corporate clients only")
            else:
                add("held_other", I, "registrar holding page", 0)
        elif (fp.ns and all(self.data.is_holding_ns(h) for h in fp.ns) and holder
              and holder in normalize(sr.registrar).split() and self.data.is_brand_registrar(sr.registrar)):
            # In use, on the managed DNS of the seed's own brand-protection
            # registrar, which runs DNS for its corporate clients only.
            add("registrar_dns", M, f"DNS run by the seed's brand-protection registrar ({sr.registrar}), "
                "a service for its corporate clients only")

        # --- parking --------------------------------------------------------------------
        park = [h for h in fp.ns if data.is_parking_host(h)]
        park += [h for h in later if data.is_parking_host(h)]
        if not park and fp.web.parking_marker and len(infra_channels(ev)) >= 2:
            # A phrase like "is available for purchase" on a page the seed's own
            # infrastructure serves (a museum gift shop, a product page) is not a
            # parking page: parking shows in nameservers or redirects.
            add("parking_text_ignored", I, f"page text '{fp.web.parking_marker}' ignored: served by the "
                "organization's own infrastructure", 0)
        elif park or fp.web.parking_marker:
            flags["parked"] = True
            why = f"parking/for-sale service {park[0]}" if park else f"parking page ('{fp.web.parking_marker}')"
            add("parked", N, why)

        # --- weak corroboration ------------------------------------------------------------
        if brand:
            add("brand_label", W, "named after the organization" if brand == org_label and not self._brand_in(d)
                else f"brand '{brand}' in name")
        if d in self.subs:
            add("subsidiary", W, f"matches SEC subsidiary {self.subs[d]}")
        if "seed-links" in cand.sources:
            if brand:
                # The seed's own site points at a domain carrying its brand:
                # worth a human look (athletics, campaigns), never enough alone.
                add("seed_link_brand", M, cand.sources["seed-links"] + " and carries the brand")
            else:
                add("seed_link", W, cand.sources["seed-links"])
        # With control evidence of its own (a shared mail tenant, the seed's
        # DNS), a footer naming the subsidiary the domain was guessed from is
        # a real second kind of evidence, not the name counted twice.
        has_control = any(e.kind in CONTROL_KINDS and e.points > 0 for e in ev)
        holder = self._copyright_holder(fp, allow_guessed=has_control)
        if holder:
            # Anyone can type a name into a footer (a reseller, a fan site), so
            # this asks for a human look; it is not control evidence.
            add("copyright_org", M, f"its copyright notice names {holder}")
        for h in cand.hints:
            ev.append(replace(h))  # a copy: scoring adjusts points, and hints are reused every round
            if h.kind == "whois_org":  # an exact current registrant match is a registration match
                flags["registration_match"] = True
        return ev, flags

    def _dmarc(self, fp: Fingerprint, verified: set[str]):
        """Best DMARC evidence: reports addressed to the seed (or a verified
        domain) *and* specifically authorized in that domain's own DNS (strong:
        only the seed's DNS owner can publish it); addressed there without
        specific authorization (weak: anyone can write the address); or the
        same customer-specific address at a DMARC vendor as the seed (medium)."""
        import re

        d = fp.domain
        best = None
        for addr in fp.dmarc_addresses:
            host = addr.split("@", 1)[1]
            rd = registrable(host)
            if not rd or rd == d:
                continue
            if self._ours(rd, verified):
                if fp.dmarc_auth.get(host) == "specific":
                    return ("dmarc_auth", S, f"DMARC reports go to {addr}, and {rd} specifically authorizes them")
                why = ("authorizes every domain (wildcard)" if fp.dmarc_auth.get(host) == "wildcard"
                       else "does not authorize them")
                best = best or ("dmarc_to_seed", W, f"DMARC reports addressed to {addr}, but {rd} {why}")
            elif addr in self.seed.fp.dmarc_addresses:
                local = addr.split("@", 1)[0]
                # Only a customer-specific mailbox (a long token with digits)
                # links two domains; "rua@vendor" is shared by every customer.
                if re.search(r"(?=[a-z0-9]*\d)[a-z0-9]{8,}", local):
                    best = ("dmarc_vendor", M, f"same DMARC reporting address as {self.seed.fp.domain}: {addr}")
        return best

    def _shared_cert(self, sans: list[str], exclude: set[str], verified: set[str]) -> tuple[bool, list[str]]:
        """A certificate covering many unrelated registrable domains is a
        shared hosting/CDN certificate. Returns (shared, our domains on it)."""
        others = sorted({r for r in (registrable(x) for x in sans) if r and r not in exclude})
        ours = [x for x in others if self._ours(x, verified)]
        shared = len(others) > 3 and len(ours) < len(others) / 2
        return shared, ours

    def _cert_link(self, fp: Fingerprint, verified: set[str]) -> str:
        """Evidence that one operator controls the candidate and the seed (or a
        verified domain) from their live TLS certificates. Only certificates
        that carry CT timestamps count (TLS interception mints certificates
        without them), and only certificates that cover the name they were
        served for (a server's default certificate for a name pointed at it
        by someone else's DNS proves nothing)."""
        from .collectors.tls import covers

        d = fp.domain
        seed = self.seed.fp.cert
        cert = fp.cert
        seed_ok = seed.fetched and seed.has_scts
        cand_ok = cert.fetched and cert.has_scts and (covers(cert.sans, d) or covers(cert.sans, "www." + d))
        parts: list[str] = []
        if cand_ok:
            if seed_ok and cert.sha256 and cert.sha256 == seed.sha256:
                parts.append(f"serves the same TLS certificate as {self.seed.fp.domain}")
            else:
                shared, ours = self._shared_cert(cert.sans, {d}, verified)
                if ours and not shared:
                    parts.append(f"its TLS certificate also covers {', '.join(ours[:3])}")
                key_owner = None
                if shared:  # a shared certificate's key is the host's, not the owner's
                    pass
                elif (seed_ok and cert.spki_sha256 and cert.spki_sha256 == seed.spki_sha256
                        and not self._shared_cert(seed.sans, {self.seed.fp.domain}, verified)[0]):
                    key_owner = self.seed.fp.domain
                elif cert.spki_sha256 and self.known_keys.get(cert.spki_sha256, d) != d:
                    key_owner = self.known_keys[cert.spki_sha256]
                if key_owner:
                    parts.append(f"its TLS certificate uses the same public key as {key_owner}'s")
        if seed_ok and not any("same TLS certificate" in p for p in parts) and covers(seed.sans, d):
            shared, _ = self._shared_cert(seed.sans, {self.seed.fp.domain, d}, verified)
            if not shared:
                parts.append(f"{self.seed.fp.domain}'s TLS certificate also covers it")
        return "; ".join(parts)

    def _whois_contacts(self, fp: Fingerprint, verified: set[str], add) -> None:
        """Published WHOIS/RDAP contact data points (most are redacted).

        - A registrant/admin/tech/billing email at the seed's domain (or a
          verified one): strong, and evidence of control. For gTLDs, ICANN
          requires registrars to verify the registrant's email address, and an
          outsider cannot receive mail at the seed's domain. Only for a role
          mailbox (1.9.9): a person's own mailbox there is medium, unless the
          registration also repeats the seed's registrant phone number and
          street address (1.9.11), when it is staff registering for the
          organization.
        - The same email address, phone number or street address as the seed's
          registrant/admin contact: medium. Supporting only: such details can be
          shared (a law firm, an agency, a parent company's office).
        The registrar's own contact data (registrar, abuse, reseller entities in
        either record) is shared by all its customers and never counts; nor do
        technical contacts for the "same as the seed" rules, as they are often
        the registrar or DNS provider. Evidence text names no address or number.
        """
        sr, cr = self.seed.fp.rdap, fp.rdap
        if not cr.contacts:
            return
        shared = set(sr.registrar_contacts) | set(cr.registrar_contacts)
        owner_roles = ("registrant", "administrative")
        mine = [c for c in cr.contacts if c["role"] in owner_roles]
        seeds = [c for c in sr.contacts if c["role"] in owner_roles]
        same: dict[str, dict] = {}  # attr -> the candidate contact repeating the seed's value
        if mine and seeds:
            for attr in ("email", "phone", "street"):
                seed_values = {c[attr] for c in seeds if c.get(attr)} - shared
                if attr == "email":  # an email at the seed's domain is handled below
                    seed_values = {v for v in seed_values
                                   if not self._ours(registrable(v.split("@", 1)[1]), verified)
                                   # a registrar's privacy mailbox, the same for all its customers
                                   and not self.data.is_privacy_proxy(v)}
                hit = next((c for c in mine if c.get(attr) in seed_values), None)
                if hit:
                    same[attr] = hit
        for c in cr.contacts:
            e = c.get("email")
            if not e or e in shared:
                continue
            dom = registrable(e.split("@", 1)[1])
            if dom and dom != fp.domain and self._ours(dom, verified):
                if ROLE_MAILBOX.match(e.split("@", 1)[0]):
                    add("whois_email", Strength.STRONG, f"WHOIS {c['role']} contact email is at {dom}")
                elif "phone" in same and "street" in same:
                    # A staff mailbox on a registration that repeats the seed's
                    # own registrant phone number and street address: someone
                    # registering for the organization, not for themselves.
                    add("whois_email", Strength.STRONG,
                        f"WHOIS {c['role']} contact email is a staff mailbox at {dom}, "
                        f"with {self.seed.fp.domain}'s registrant phone and street address")
                else:
                    # A person's own mailbox: staff and students can register
                    # domains of their own with their work or school address.
                    add("whois_email_person", Strength.MEDIUM,
                        f"WHOIS {c['role']} contact email is a person's mailbox at {dom}")
                break
        for attr, kind, what in (("email", "whois_email_same", "contact email address"),
                                  ("phone", "whois_phone", "phone number"),
                                  ("street", "whois_street", "street address")):
            hit = same.get(attr)
            if hit:
                add(kind, Strength.MEDIUM, f"same WHOIS {hit['role']} {what} as {self.seed.fp.domain}'s")

    def _brand_org(self, org: str) -> bool:
        """'ZDP, Inc.' / 'ZDP France' for brand 'zdp': likely the seed's own
        entity under its short name. Neither a match nor a conflict — 'Groupe ZDP'
        or 'Zone de Plaisance' do not start with the brand and stay conflicts."""
        toks = normalize(org.replace("&", " ")).split()
        # 'Quillon D&B SA' → 'quillon d b sa': brand 'quillondb' is its first
        # words run together. Whole words only, never part of one.
        heads = {"".join(toks[:k]) for k in range(1, min(len(toks), 4) + 1)}
        # 'ZYNTA Group, Inc.' for brand 'zyntagroup': normalizing drops words
        # such as 'Group' or 'Holdings' as legal suffixes, but the domain's
        # label may include them. The leading words as written count too.
        raw = re.sub(r"[^a-z0-9 ]+", " ", org.lower().replace("&", " ")).split()
        heads |= {"".join(raw[:k]) for k in range(1, min(len(raw), 4) + 1)}
        # 'Monte Fresh Produce (HK) Ltd' for brand 'freshmonte': the leading
        # words, all of them and each once, spell the brand in another order
        # (a regional sibling of 'Monte Fresh Produce N.A., Inc.').
        heads |= {"".join(p) for k in range(2, min(len(toks), 4) + 1) for p in permutations(toks[:k])}
        labels = {b.replace("-", "") for b in self.seed.brand_labels}  # zyntara-data → zyntaradata
        return bool(toks) and any(len(b) >= 3 and b in heads for b in labels)

    def _circular_org(self, org: str, d: str, cand: Candidate) -> bool:
        """A certificate or registrant organization that matches only because
        it repeats the SEC subsidiary name the domain was guessed from (and
        nothing else found it): a same-named unrelated business looks the same,
        so it scores as before but is not control evidence. The seed's own name
        is never circular."""
        guessed = self.subs.get(d)
        if not guessed or set(cand.sources) - {"edgar"} or not same_org(org, guessed):
            return False
        core = self.core_orgs if self.core_orgs is not None else self.seed.org_names[:1]
        return not any_match(org, core)

    def _copyright_holder(self, fp: Fingerprint, allow_guessed: bool = False) -> str:
        """The seed's organization, as named in the candidate's own page's
        copyright notice (not a redirect target's page)."""
        if not own_page(fp.web, fp.domain):
            return ""
        guessed_from = "" if allow_guessed else self.subs.get(fp.domain, "")
        for name in fp.web.copyright_orgs:
            if not is_meaningful(name) or not any_match(name, self.seed.org_names):
                continue
            # A domain guessed from an SEC subsidiary's name whose footer names
            # that same subsidiary says the name twice, not who runs the site
            # (a same-named business would look identical).
            if guessed_from and same_org(name, guessed_from):
                continue
            return name
        return ""

    def _org_name_label(self, domain: str) -> str:
        """The domain is exactly the seed organization's name run together
        (zyntaradataprocessing.com for 'Zyntara Data Processing, Inc.')."""
        lab = label(domain)
        for o in self.seed.org_names:
            slug = "".join(normalize(o).split())
            if len(slug) >= 6 and slug.isalnum() and lab == slug:
                return slug
        return ""

    def _registration_consulted(self, fp: Fingerprint) -> bool:
        """Was the record that names the registrant actually read: the
        registrar's RDAP or WHOIS (or a registry that publishes registrants)?
        Without it, "no registration tie" only means "not asked"."""
        r = fp.rdap
        if r and not r.available and r.error == NO_RDAP_SERVICE:
            # No RDAP service and a registry whose WHOIS publishes no
            # registrant: there is nothing more to ask.
            return fp.domain.rsplit(".", 1)[-1] in REGISTRANT_UNPUBLISHED
        if not r or not r.available:
            return False
        if r.registrant_org or r.registrant_name or r.region_key() or r.contacts:
            return True
        if len(set(r.sources)) >= 2 or "whois" in r.sources:
            return True
        # A thick registry (most country codes) answers for the registrant
        # itself: when it publishes none (DENIC), there is nothing more to ask.
        return fp.domain.rsplit(".", 1)[-1] not in THIN_REGISTRY_TLDS

    def _brand_site_ties(self, fp: Fingerprint) -> bool:
        """The site is bound into the organization's own brand sites: its
        certificate also covers a brand domain AND its page trusts one (CSP)
        or redirects to one. A host for clients can share a certificate with
        its own domains; it does not also bind the page to them."""
        sans = {registrable(n.removeprefix("*.")) or "" for n in (fp.cert.sans or [])}
        cert_brand = any(d and d != fp.domain and self._brand_in(d) for d in sans)
        if not cert_brand:
            return False
        csp = any(self._brand_in(d) for d in (fp.web.csp_domains or []))
        target = registrable(url_host(fp.web.final_url)) if fp.web.final_url else ""
        return csp or bool(target and target != fp.domain and self._brand_in(target))

    def _other_listed_company(self, fp: Fingerprint, ev: list[Evidence]) -> str:
        """The name on the domain's live certificate, its own page's copyright
        notice or its registration, when that is a different company listed
        with SEC (a brand licensee such as a timeshare business, a company
        spun off): independently owned, whatever DNS or hosting it shares.
        Not when the registration ties the domain to the organization, nor for
        the organization's own, former or subsidiary names. "" otherwise."""
        if not self.other_companies or self._provider_seed():
            return ""
        mine = [*self.seed.org_names, *self.former_orgs, *self.wikidata_subs, *self.parent_orgs, *self.own_group,
                *self.subs.values(), *self.sec_subs]
        brands = {b for b in self.seed.brand_labels if b and len(b) >= 3}

        def maybe_self(name: str) -> bool:
            # The seed's own listed company is unknown (no SEC registrant, no
            # GLEIF parents): one carrying the seed's brand as a word may be
            # the seed itself ('Zyntara Sports Corp.' for zyntarasports.com,
            # 'Quillon Communications' for quillon.com). Hold back.
            return not self.own_group and bool(brands & set(core_name(name).split()))
        # Only a registration naming the organization (or its contact at the
        # organization) ties it: a name that carries the brand, or the same
        # brand-protection registrar, is what a licensee shows too.
        if any(e.kind in OWNER_REGISTRATION and e.points > 0 or e.kind == "wikidata_sub_org" for e in ev):
            reg = fp.rdap.registrant_org
            if self.own_group and (
                    (reg and any_match(reg, self.own_group))
                    or (not reg and any(e.kind in SAME_CONTACT | {"whois_email"} and e.points > 0 for e in ev))):
                # The seed's registered group is known, and the registrant
                # names that group itself (not merely a holding name the seed
                # shares with sister companies), or no registrant is published
                # and the contacts equal the seed's: registered to the company
                # means owned, even for a client's site an agency registered.
                return ""
            # Even then, the domain's own page naming a different listed
            # company (by its core name: 'Sphere Entertainment Group, LLC' for
            # Sphere Entertainment Co.) outweighs a registrant shared by
            # separate companies, or an agency that registered a client's site.
            if own_page(fp.web, fp.domain) and self.other_cores:
                for name in fp.web.copyright_orgs:
                    c = core_name(name)
                    if len(c.split()) >= 2 and c in self.other_cores and not any_match(name, mine) \
                            and not any(core_name(m) == c for m in mine) and not maybe_self(name):
                        return name
            return ""
        # A certificate for other names (a CDN's default one) says who runs
        # the server, not who owns the domain.
        names = [fp.cert.subject_org if cert_covers(fp.cert, fp.domain) else "", fp.rdap.registrant_org]
        if own_page(fp.web, fp.domain):
            names += list(fp.web.copyright_orgs)
        names = [n for n in names if n and not (self.data.is_shared_hosting_org(n) or self.data.is_brand_registrar(n)
                                                or self.data.is_privacy_proxy(n))]
        for name in names:
            n = normalize(name)
            # One word ('Skydance') is a brand many companies use: too
            # ambiguous to say whose it is.
            if not name or not is_meaningful(name) or len(n.split()) < 2 or n not in self.other_companies:
                continue
            if any_match(name, mine) or maybe_self(name):
                continue
            return name
        return ""

    def _dealer_platform(self, fp: Fingerprint, ev: list[Evidence]) -> str:
        """The site runs on a website service made for independent dealers
        (www CNAME or final page there), and nothing in its registration ties
        it to the organization: a dealer's own site. "" otherwise."""
        if self._provider_seed() or any(e.kind in REGISTRATION_TIES and e.points > 0 or e.kind == "wikidata_sub_org"
                                        for e in ev):
            return ""
        if fp.domain in self.org_cert_redirect_in or self._brand_site_ties(fp):
            return ""
        hosts = [*(fp.www_cname or []), url_host(fp.web.final_url) if fp.web.final_url else ""]
        hit = next((h for h in hosts if h and (registrable(h.rstrip(".")) or "") in self.data.dealer_platforms), "")
        return f"its website runs on {registrable(hit.rstrip('.'))}, a website service for dealers" if hit else ""

    def _independent_business(self, fp: Fingerprint, ev: list[Evidence]) -> str:
        """The business the domain's own page names in its copyright notice,
        when that is neither the organization (nor any name it uses) nor
        carries its brand, its name says it is a practice, clinic, pharmacy,
        realty or property business, and the registration, once read, ties
        nothing to the organization. "" otherwise. A positive sign is needed:
        a hidden registrant or a missing notice never makes a domain someone
        else's."""
        if not own_page(fp.web, fp.domain) or self._provider_seed():
            return ""
        if any(e.kind in REGISTRATION_TIES and e.points > 0 or e.kind == "wikidata_sub_org" for e in ev):
            return ""
        if self._brand_site_ties(fp):
            return ""
        if fp.domain in self.org_cert_redirect_in:
            return ""  # a domain with the organization's certificate redirects here (a renamed business)
        brands = [b for b in self.seed.brand_labels if b and len(b) >= 3]
        own = [normalize(o) for o in self.seed.org_names]
        for name in fp.web.copyright_orgs:
            n = normalize(name)
            if not is_meaningful(name) or "__" in name or not re.search(r"[a-z]{3}", n):
                continue
            if any_match(name, self.seed.org_names) or any_match(name, self.former_orgs):
                continue
            if any(b in n.replace(" ", "") for b in brands) or self.data.is_shared_hosting_org(name) \
                    or self.data.is_brand_registrar(name) or self.data.is_privacy_proxy(name):
                continue
            # The organization's own name inside a longer legal form is the organization.
            if any(len(o.split()) >= 2 and f" {o} " in f" {n} " for o in own):
                continue
            if not INDEPENDENT_BUSINESS.search(n):
                continue
            return name
        return ""

    def _brand_in(self, domain: str) -> str:
        lab = label(domain)
        for b in self.seed.brand_labels:
            if b and len(b) >= 3 and b in lab:
                return b
        return ""

    # ------------------------------------------------------------ classify
    def classify(self, fp: Fingerprint, ev: list[Evidence], flags: dict) -> tuple[int, Classification, str]:
        status = self.status(fp, flags)
        if fp.registered is False:
            return 0, Classification.REJECTED, status
        strong = {e.kind for e in ev if e.strength is Strength.STRONG}
        infra = infra_channels(ev)
        if flags["different_org"] and len(infra) >= 2:
            # Two independent infrastructure matches outweigh a different legal
            # name: acquisitions keep their old registrant and certificate names.
            for e in ev:
                if e.kind.startswith("different_org"):
                    e.strength, e.points = Strength.INFO, 0
                    e.detail += " (likely subsidiary/acquisition: infrastructure matches)"
        if any(e.kind == "ct_org_current" and e.points > 0 for e in ev):
            # A current certificate in the organization's name outweighs a live
            # one naming someone else (an edge still serving an acquired
            # company's older certificate): neutral, not against.
            for e in ev:
                if e.kind == "different_org_cert" and e.points < 0:
                    e.strength, e.points = Strength.INFO, 0
                    e.detail += " (a current certificate names the organization: not counted)"
        apply_channels(ev)
        raw = sum(e.points for e in ev)
        score = max(0, min(100, raw))

        provider_combo = self._provider_combo(ev)
        if provider_combo:
            ev.append(Evidence("provider_combo", Strength.INFO, 0,
                               "DMARC reports to the organization + its brand in the name + its hosting/DNS service: "
                               "together control evidence (a customer sends its DMARC reports elsewhere)"))
        elif self._provider_seed() and any(e.kind in PROVIDER_KINDS and e.points > 0 for e in ev) and not any(
                e.points > 0 and e.kind not in PROVIDER_KINDS | {"brand_label", "corroboration"}
                and (e.strength is not Strength.WEAK or e.kind == "dmarc_to_seed") for e in ev):
            # Only the provider's network, its DNS service's default SOA
            # contact or its other customer-facing services link the domain to
            # the seed (plus, at most, weak hints such as one trusted CSP
            # source): every customer of the service has those. Something the
            # organization itself sets up (a redirect, a token, its
            # certificate or registration, DMARC reports to it) is needed.
            ev.append(Evidence("provider_customer", Strength.INFO, 0,
                               "only the organization's hosting/DNS service links it (a customer of the service)"))
            return min(score, self.review - 1), Classification.REJECTED, status

        customer_kinds = PROVIDER_KINDS | ({"soa_rname"} if soa_of_dns_service(fp) else set())
        if any(e.kind == "namespace_provider" and e.points > 0 for e in ev):
            # A zone on the provider's customer DNS service: the provider's own
            # certificate and mail include there come with the service.
            customer_kinds |= {"cert_org", "ct_org_current", "spf_seed"}
        service_labels = {label(d) for d in service_domains(fp)}
        if self._provider_seed() and any(e.kind in PROVIDER_KINDS and e.points > 0 for e in ev) and not any(
                e.points > 0 and e.kind not in customer_kinds and channel_of(e.kind) not in (
                    "registration", "corroboration", "name") and e.kind != "ct_org_historic" for e in ev) \
                and not self._brand_in(fp.domain) \
                and not any(len(sl) >= 5 and sl in label(fp.domain).replace("-", "") for sl in service_labels):
            # Only the provider's customer services link it, plus a registration
            # in the provider's name: providers register their customers'
            # sending domains (maintainer's rule, 2026-12-24: rejected once shown
            # to be a customer's, review when unclear). A sending name for
            # someone else ("acme-email.com") shows it.
            if SENDING_NAME.search(label(fp.domain)):
                ev.append(Evidence("provider_customer_registered", Strength.INFO, 0,
                                   "a sending domain for a customer of the organization's service, registered by "
                                   "the organization: the customer's, not the organization's"))
                return min(score, self.review - 1), Classification.REJECTED, status
            ev.append(Evidence("provider_customer_registered", Strength.INFO, 0,
                               "only the organization's customer services and its registration link it, and it "
                               "carries none of its brands: possibly a customer's domain it registered"))
            return min(score, self.high - 1), Classification.REVIEW, status

        if any(e.kind == "ns_pair" for e in ev) and not any(e.points > 0 and e.kind != "ns_pair" for e in ev):
            ev.append(Evidence("ns_pair_only", Strength.INFO, 0,
                               "only the Cloudflare nameserver pair links it (other accounts can have the same pair)"))
            return min(score, self.review - 1), Classification.REJECTED, status

        if flags["parked"]:
            # Parked yet registered like the seed (e.g. a defensive registration
            # pointed at a marketplace) → a human should look; otherwise reject.
            if flags["registration_match"] or infra:
                return max(min(score, self.high - 1), self.review), Classification.REVIEW, status
            return min(score, self.review - 1), Classification.REJECTED, status

        gov_sfx = government_suffix(fp.domain)
        if gov_sfx and not government_suffix(self.seed.fp.domain) and not any(
                e.points > 0 and e.strength is not Strength.WEAK and channel_of(e.kind) != "certificate" for e in ev):
            # Only government bodies can register there, and only
            # certificates link it: a contractor ran a host under it.
            ev.append(Evidence("government_domain", Strength.INFO, 0,
                               f"under .{gov_sfx}, which only government bodies can register; only certificates link "
                               "it (a contractor's service there)"))
            return min(score, self.review - 1), Classification.REJECTED, status

        zone = public_body_zone(fp.domain)
        seed_d = self.seed.fp.domain
        if zone and not (government_suffix(seed_d) or public_body_zone(seed_d) or seed_d.endswith(".edu")) and not any(
                e.kind in ("rdap_org", "rdap_org_sub", "whois_org", "whois_email") and e.points > 0 for e in ev):
            # A school's, library's or college's own zone: not a company's
            # domain, whatever DNS or names it shares (a customer whose DNS
            # the company runs, a body sharing its place name).
            ev.append(Evidence("public_body_zone", Strength.INFO, 0,
                               f"under .{zone}, which only schools, libraries or colleges hold; nothing registers it "
                               "to the organization"))
            return min(score, self.review - 1), Classification.REJECTED, status

        foreign = any(e.kind == "foreign_redirect" for e in ev) and flags["redirect_target"]
        if (flags["different_org"] or foreign) and self._provider_seed() and any(
                e.kind in PROVIDER_KINDS and e.points > 0 for e in ev) and not any(
                e.kind in CONTROL_KINDS and e.points > 0 for e in ev) and "provider_combo" not in {e.kind for e in ev}:
            # Negative evidence on a provider seed's candidate linked only by
            # the provider's services (plus website references or registration
            # hints): registered or certified to another organization, or its
            # site redirects to an unrelated organization's. A customer of the
            # service, not the provider's own domain.
            why = (f"names another organization ({flags['different_org']})" if flags["different_org"]
                   else f"redirects to unrelated {flags['redirect_target']}")
            ev.append(Evidence("provider_customer", Strength.INFO, 0,
                               f"{why}, and only the organization's services link it (a customer of the service)"))
            return min(score, self.review - 1), Classification.REJECTED, status

        if flags["different_org"] and len(infra) < 2:
            # Names another organization: never auto-accept without two
            # independent infrastructure matches (acquisitions keep old names).
            kinds = {e.kind for e in ev}
            if {"different_org_rdap", "different_org_cert"} <= kinds and not any(
                    e.points > 0 and e.strength is Strength.STRONG and not e.kind.startswith("ct_org") for e in ev):
                # Its registration and its live certificate both name another
                # organization, and only certificate history (a certificate in
                # the seed's name for some host under it) links the seed: the
                # seed ran a service there, the domain is the other's.
                ev.append(Evidence("other_org_domain", Strength.INFO, 0,
                                   "registration and current certificate name another organization; only certificate "
                                   "history in the seed's name (a host it ran there)"))
                return min(score, self.review - 1), Classification.REJECTED, status
            if infra or strong:
                # Strong evidence for the seed *and* another organization's
                # name: a person should decide (acquisitions keep old names).
                return max(min(score, self.high - 1), self.review), Classification.REVIEW, status
            return min(score, self.review - 1), Classification.REJECTED, status

        control_kinds = {e.kind for e in ev if e.kind in CONTROL_KINDS and e.points > 0}
        if provider_combo:
            control_kinds.add("provider_combo")
        control = bool(control_kinds)
        if control_kinds == {"redirect"} and not any(
                e.points > 0 and channel_of(e.kind) not in ("website", "name", "corroboration") for e in ev):
            # Anyone can register a name and redirect it to the seed (typosquats
            # and domain investors do): a redirect proves control only together
            # with evidence from another channel, never with the name alone.
            # Except the exact name of a subsidiary the organization lists in
            # its own SEC filing (Exhibit 21) on a domain registered at least
            # two years ago: a squatter's redirect is recent, while the
            # organization keeps its subsidiaries' names for years.
            if score >= self.high and strong and not (
                    any(e.kind == "subsidiary" and e.points > 0 for e in ev) and registered_years(fp) >= 2):
                ev.append(Evidence("redirect_only", Strength.INFO, 0,
                                   "only a redirect and the name link it to the seed (anyone can redirect a domain)"))
                return min(score, self.high - 1), Classification.REVIEW, status
        if control_kinds == {"namespace"} and (flags.get("ns_inhouse") or flags.get("retail_registrar")) and not any(
                e.points > 0 and (channel_of(e.kind) in ("registration", "certificate", "mail", "token", "hosting")
                                  or e.kind in ("redirect", "analytics")) for e in ev):
            # Delegated to the organization's in-house DNS, which serves
            # hundreds of zones: a company can host others' zones there
            # (clients, partners). A second, independent tie is needed.
            if flags.get("ns_inhouse") in self.hosting_ns:
                why = (f"only delegation to {flags['ns_inhouse']}'s nameservers links it, and most of the zones "
                       f"they serve are registered to other organizations (a hosting service)")
            elif flags.get("ns_inhouse"):
                why = f"only delegation to {flags['ns_inhouse']}'s in-house DNS (which serves many zones) links it"
            else:
                why = (f"only delegation to the organization's DNS links it, and it is registered at a retail "
                       f"registrar ({flags['retail_registrar']}), not the seed's brand-protection registrar: "
                       f"possibly a zone the organization hosts for someone else")
            ev.append(Evidence("inhouse_ns_only", Strength.INFO, 0, f"{why}; no second independent tie"))
            if score >= self.review:
                return min(score, self.high - 1), Classification.REVIEW, status
            return score, Classification.REJECTED, status
        ct = self.ct.get(fp.domain)
        valid_ct = (ct is not None and not _ct_expired(ct.latest_not_after) and not self._provider_seed()
                    and any(e.kind == "ct_org_current" and e.points > 0 for e in ev)
                    and not any(e.strength is Strength.NEGATIVE for e in ev))
        if self.review <= score < self.high and not flags["different_org"] and any(
                e.kind == "subsidiary" and e.points > 0 for e in ev) and valid_ct:
            # The exact name of a subsidiary the organization lists in its own
            # SEC filing, with a still valid certificate a CA issued to the
            # organization. Not an expired one: a sold subsidiary keeps its
            # name and leaves the seller's old certificates in the logs.
            bonus = self.high - score
            ev.append(Evidence("subsidiary_cert", Strength.WEAK, bonus,
                               "a subsidiary the organization lists in its SEC filing, with a valid certificate "
                               "issued to the organization"))
            score += bonus
        if self.review <= score < self.high and not flags["different_org"] and any(
                e.kind == "subsidiary" and e.points > 0 for e in ev) and any(
                (e.kind in INFRA_KINDS and e.kind != "redirect" and e.strength is Strength.STRONG
                 or e.kind == "spf_seed") and e.points > 0
                for e in ev):
            # The domain carries the exact name of a subsidiary the
            # organization lists in its own SEC filing (Exhibit 21), and runs
            # on the organization's own infrastructure (its mail tenant, DNS,
            # network or verification token): two independent sources, one of
            # them the organization's own word. A redirect alone does not
            # count here: anyone can point a name at the seed. Its SPF record
            # including the organization's own (its mail is sent by the
            # organization's servers) counts as infrastructure here (S4).
            bonus = self.high - score
            ev.append(Evidence("subsidiary_infra", Strength.WEAK, bonus,
                               "a subsidiary the organization lists in its SEC filing, on the organization's "
                               "own infrastructure"))
            score += bonus
            if not strong:
                # Only the SPF include ties it (medium alone): with the filing's
                # word it is the pair that decides, so the pair counts as the
                # strong, controlling evidence.
                strong = {"subsidiary_infra"}
                control = True
        if self.review <= score < self.high and not flags["different_org"] and (valid_ct or any(
                e.kind == "cert_org" and e.points > 0 for e in ev)) and any(
                e.kind in ("registrar_brand", "registrar_region") and e.points > 0 for e in ev):
            # The site serves a certificate a CA issued to the organization
            # (it validated the organization and its control of the domain),
            # and the domain is held at the seed's own corporate registrar
            # account type (a brand-protection registrar, which serves
            # corporations only). Two independent organization-only acts.
            # The same for a still valid certificate seen only in CT logs (the
            # domain has no website, or a CDN serves another one) when nothing
            # speaks against it; not for an expired one: a manager of other
            # owners' sites leaves those behind.
            bonus = self.high - score
            ev.append(Evidence("cert_registrar", Strength.WEAK, bonus,
                               "a certificate issued to the organization, at the seed's brand-protection registrar"))
            score += bonus
        if self.review <= score < self.high and not flags["different_org"] and any(
                e.kind in ("rdap_org", "whois_org") and e.points > 0 for e in ev) and any(
                e.kind in ("registrar_brand", "registrar_region") and e.points > 0 for e in ev):
            # The registry names the organization itself as registrant, and the
            # domain sits at the seed's brand-protection registrar: its
            # corporate account, not a namesake's registration at a retail
            # registrar.
            bonus = self.high - score
            ev.append(Evidence("registrant_registrar", Strength.WEAK, bonus,
                               "registered to the organization, at the seed's brand-protection registrar"))
            score += bonus
        clean = (not flags["different_org"] and not self._provider_seed()
                 and not any(e.strength is Strength.NEGATIVE or e.kind.startswith("ct_org_acquired") for e in ev))
        corporate = any(e.kind in ("registrar_brand", "registrar_region") and e.points > 0 for e in ev)
        if self.review <= score < self.high and clean and corporate and any(
                (e.kind == "ns_set" or e.kind == "namespace" and not flags.get("ns_inhouse")) and e.points > 0
                for e in ev):
            # The seed's whole managed-DNS set (one DNS account), or
            # nameservers of its own (not ones serving other organizations'
            # zones), at the seed's brand-protection registrar: two corporate
            # accounts agree.
            # Not with a certificate in another organization's name: a former
            # parent or sister company can still share both.
            bonus = self.high - score
            ev.append(Evidence("ns_registrar", Strength.WEAK, bonus,
                               "the organization's nameservers, at the seed's brand-protection registrar"))
            score += bonus
        if score < self.review and clean and corporate and any(
                e.kind == "ct_org_historic" and e.points > 0 for e in ev):
            # A CA once issued it a certificate in the organization's name, and
            # it is still at the seed's brand-protection registrar: worth a
            # human look, never more (a sold business can look the same).
            ev.append(Evidence("past_cert_registrar", Strength.WEAK, self.review - score,
                               "past certificates in the organization's name, still at the seed's "
                               "brand-protection registrar"))
            return self.review, Classification.REVIEW, status
        run_by = next((e.kind for e in ev if e.kind in ("soa_rname", "dmarc_vendor") and e.points > 0), None)
        if fp.brand_label in self.seed.brand_labels and len(fp.brand_label) >= 3 and \
                run_by and not any(e.strength is Strength.NEGATIVE for e in ev):
            # Exactly the organization's brand under another TLD, in a zone
            # whose administrator is at the organization's own domain: it
            # runs the zone (a squatter's zone names the squatter or a DNS
            # service), and nothing points to anyone else. Not for a DNS
            # provider's default contact (soa_provider). Likewise when its
            # mail reports go to the organization's own account at a DMARC
            # service: a squatter would be reporting itself to the brand.
            # Applied even when the score already reaches the threshold (more
            # evidence, such as an old certificate, must not take it away).
            ev.append(Evidence("brand_zone", Strength.STRONG, max(0, self.high - score),
                               "exactly the organization's brand, " + (
                                   "in a zone the organization administers" if run_by == "soa_rname" else
                                   "reporting to the organization's own account at its DMARC service")))
            return max(score, self.high), Classification.OWNED, status
        brand = self._brand_in(fp.domain)
        if score < self.high and brand and (len(brand) >= 5 or label(fp.domain) == brand) and \
                any(e.kind == "netblock" and e.points > 0 for e in ev) and not self._provider_seed() and \
                not any(e.strength is Strength.NEGATIVE for e in ev):
            # It carries the organization's brand and is served from the
            # organization's own registered network (not a cloud's or a
            # host's): a squatter cannot put a site there. Not for a seed
            # that hosts others (a provider's network carries its customers),
            # and a short brand must be the whole name ('zdp' is in 'zdpx').
            ev.append(Evidence("brand_network", Strength.STRONG, self.high - score,
                               "the organization's brand, served from the organization's own network"))
            return self.high, Classification.OWNED, status
        brand_here = self._brand_in(fp.domain)
        negatives = [e for e in ev if e.strength is Strength.NEGATIVE]
        if score < self.high and flags.get("ns_domain") == self.seed.fp.domain and not self._provider_seed() and \
                (brand_here or any(e.kind == "seed_link" for e in ev)) and \
                all(e.kind == "foreign_redirect" and any(b in e.detail.lower() for b in self.seed.brand_labels if b)
                    for e in negatives):
            # Delegated to nameservers under the seed's own domain (its own DNS,
            # not a provider's) and carrying its brand or linked from its
            # homepage: the organization runs it. A redirect to another domain
            # carrying the brand is no evidence against that. (A seed whose DNS
            # flattens CNAMEs loses its 'www CNAME to the seed' evidence.)
            ev.append(Evidence("own_dns_brand", Strength.STRONG, self.high - score,
                               "on the organization's own nameservers, under its own domain, and "
                               + ("carrying its brand" if brand_here else "linked from its homepage")))
            return self.high, Classification.OWNED, status
        if score >= self.high and strong and control:
            gov = foreign_government_suffix(fp.domain, self.seed.fp.domain)
            if gov:
                # gov.au, gov.uk, gov.in, ...: that country's registry lets
                # only its own government bodies register there.
                ev.append(Evidence("foreign_government", Strength.INFO, 0,
                                   f"under {gov}, which only that country's government can register"))
                return min(score, self.high - 1), Classification.REVIEW, status
            if {e.kind for e in ev if e.points > 0} <= NAME_ONLY_KINDS:
                # The registrant and the footer carry the name, and nothing
                # else links the domain: a namesake (a gym of the same name in
                # another country) looks exactly the same.
                ev.append(Evidence("name_only", Strength.INFO, 0,
                                   "only names link it (registrant, copyright notice): possibly a namesake"))
                return min(score, self.high - 1), Classification.REVIEW, status
            client = self._operated_for_client(fp, ev, control_kinds)
            if client:
                ev.append(Evidence("operated_for_client", Strength.INFO, 0, client))
                return min(score, self.high - 1), Classification.REVIEW, status
            listed = self._other_listed_company(fp, ev)
            if listed:
                ev.append(Evidence("other_listed_company", Strength.INFO, 0,
                                   f"it names {listed}, a different company listed with SEC, and its registration "
                                   "does not name the organization: independently owned (a licensee, a spin-off)?"))
                return min(score, self.high - 1), Classification.REVIEW, status
            holder = self._independent_business(fp, ev)
            other = f"its own site's copyright notice names {holder}" if holder else self._dealer_platform(fp, ev)
            if other and self._registration_consulted(fp):
                # Affiliates, practices, franchises and clients' properties are
                # independently owned and operated (maintainer's rule,
                # 2026-12-24): not the organization's, even on its DNS, mail or
                # hosting, unless registered to it or a subsidiary.
                ev.append(Evidence("independent_business", Strength.INFO, 0,
                                   f"{other}, and its registration names "
                                   "neither the organization nor a subsidiary: an independently owned business "
                                   "(affiliate, practice, franchise, client property)?"))
                return min(score, self.high - 1), Classification.REVIEW, status
            if other:
                ev.append(Evidence("registrar_not_asked", Strength.INFO, 0,
                                   f"{other}, but the registrant was not "
                                   "read (registrar not asked or not answering): kept owned"))
            return score, Classification.OWNED, status
        if strong and not control and score >= self.review:
            # Association without control: probable, not proven. Automated
            # consumers treat "owned" as near-certain.
            chans = {channel_of(e.kind) for e in ev if e.strength is Strength.STRONG and e.points > 0}
            if chans <= {"registration"}:
                ev.append(Evidence("registration_only", Strength.INFO, 0,
                                   "no evidence that the organization operates it (registration similarity only)"))
            else:
                what = {"website": "links, Content-Security-Policy or tags on its website",
                        "registration": "registration similarity"}
                found = ", ".join(what.get(c, f"{c} evidence") for c in sorted(chans))
                ev.append(Evidence("no_control", Strength.INFO, 0,
                                   f"no evidence that the organization operates it (only {found})"))
        if score >= self.high and strong:
            return min(score, self.high - 1), Classification.REVIEW, status
        if score >= self.review and (strong or any(e.strength is Strength.MEDIUM for e in ev)):
            return min(score, self.high - 1), Classification.REVIEW, status
        return min(score, self.review - 1), Classification.REJECTED, status

    def _operated_for_client(self, fp: Fingerprint, ev: list[Evidence], control_kinds: set[str]) -> str:
        """A site the seed hosts for someone else: the seed's certificate (and
        services such as its mail relay) on a domain registered by another
        party. Returns the reason, or "" when it does not apply.

        Applies only when the seed's certificate is the only evidence of
        control, nothing ties the domain's DNS, network, inbound mail,
        verification tokens or registration to the seed, the registration is
        published, and it is at a different registrar than the seed's. A
        domain carrying the seed's brand or the name of its subsidiary is
        exempt: clients don't name their domains after their vendor."""
        if not control_kinds or not control_kinds <= {"cert_org", "ct_org_current"}:
            return ""
        if any(e.points > 0 and channel_of(e.kind) in ("delegation", "zone", "hosting", "token", "registration")
               for e in ev):
            return ""
        if any(e.kind in ("brand_label", "subsidiary_cert") for e in ev):
            return ""
        sr, cr = self.seed.fp.rdap, fp.rdap
        if not (cr.available and cr.registrar and sr.registrar):
            return ""
        fam = self.data.registrar_family(sr.registrar)
        same = (sr.registrar_iana_id and sr.registrar_iana_id == cr.registrar_iana_id) or (
            normalize(sr.registrar) == normalize(cr.registrar)) or (
            fam and fam == self.data.registrar_family(cr.registrar))  # one provider's regional entities
        if same:
            return ""
        return (f"likely a site the organization runs for a client: its certificate, but registered by someone else "
                f"at {cr.registrar} (the seed uses {sr.registrar}) with no DNS, network or registration link")

    def _attested(self, fp: Fingerprint, ev: list[Evidence], flags: dict):
        """The organization's word makes it owned; what the evidence says
        against it becomes a warning (typos, lapsed or sold domains)."""
        warn = []
        if fp.registered is False:
            warn.append("the domain is not registered (anyone could register it)")
        elif flags.get("parked"):
            warn.append("it is parked or offered for sale (lapsed or sold?)")
        elif flags.get("different_org") and any(e.kind.startswith("different_org") and e.points < 0 for e in ev):
            warn.append(f"its registration or certificate names {flags['different_org']}")
        ev = ([Evidence("attested", Strength.STRONG, 0, "attested by the organization")] + ev
              + [Evidence("attested_warning", Strength.INFO, 0, "attested, but " + w) for w in warn])
        return ev, 100, Classification.OWNED

    def _anchor_evidence(self, fp: Fingerprint, ev: list[Evidence], add) -> None:
        """The infrastructure comparisons made with the seed, made with each
        attested domain too, when the seed gave no such evidence: same
        dedicated nameservers, mail tenant, verification token, network and
        analytics ID. The evidence names the attested domain."""
        if not self.anchors:
            return
        have = {e.kind for e in ev}
        page_own = own_page(fp.web, fp.domain)
        for a in self.anchors:
            if a.domain == fp.domain:
                continue
            if not have & {"ns_set", "namespace"}:
                m = self._ns_match(set(a.ns), set(fp.ns))
                if m:
                    add("ns_set", Strength.STRONG, f"{m} as attested {a.domain}")
                    have.add("ns_set")
            if "mail_tenant" not in have:
                t = set(a.mail_tenants) & set(fp.mail_tenants)
                if t:
                    add("mail_tenant", Strength.STRONG, f"same mail tenant {sorted(t)[0]} as attested {a.domain}")
                    have.add("mail_tenant")
            if "token" not in have:
                t = set(a.verification_tokens) & set(fp.verification_tokens)
                if t:
                    add("token", Strength.STRONG, f"same TXT verification token {sorted(t)[0][:60]} as attested {a.domain}")
                    have.add("token")
            if "netblock" not in have:
                for nb in fp.netblocks:
                    same = any(nb.handle and nb.handle == x.handle and nb.start == x.start for x in a.netblocks)
                    if same and not self.data.is_shared_hosting_net(nb):
                        add("netblock", Strength.STRONG, f"IP in {nb.label()}, the network of attested {a.domain}")
                        have.add("netblock")
                        break
            if "analytics" not in have and page_own and own_page(a.web, a.domain):
                ids = set(a.web.analytics_ids) & set(fp.web.analytics_ids)
                if ids:
                    add("analytics", Strength.MEDIUM, f"same analytics/tag ID {sorted(ids)[0]} as attested {a.domain}")
                    have.add("analytics")

    def _ns_match(self, ref: set[str], cand: set[str]) -> str:
        """A dedicated or whole managed-DNS nameserver set shared with `ref`
        (the same rules as the comparison with the seed's set)."""
        inter = ref & cand
        if not inter or self.seed.ns_shared_override:
            return ""
        j = jaccard(ref, cand)
        pooled = {h for h in inter if registrable(h) in self.shared_ns_domains}
        own = {h for h in inter if not self.data.is_shared_dns(h) and not self.data.is_selectable_dns(h)} - pooled
        sel = {h for h in inter if self.data.is_selectable_dns(h)} | pooled
        if own and j >= 0.5:
            return f"same dedicated nameservers ({len(inter)}/{len(ref)} shared, e.g. {sorted(own)[0]})"
        if len(sel) >= 3 and j >= 0.75:
            return f"same managed-DNS nameserver set ({len(inter)}/{len(ref)} hosts, Jaccard {j:.2f})"
        return ""

    def status(self, fp: Fingerprint, flags: dict) -> str:
        if fp.registered is False:
            return "unregistered"
        if fp.not_in_dns:
            return "registered, not in DNS"
        if flags.get("parked"):
            return "parked"
        if flags.get("held"):
            return "held/inactive"
        hops = chain_domains(fp.web)
        later = [h for h in hops if h != fp.domain]
        if later:
            return f"redirects to {later[-1]}"
        if fp.web.fetched and fp.web.status:
            return f"active (HTTP {fp.web.status})"
        if fp.a or fp.aaaa:
            return "resolves, no web response"
        if fp.mx:
            return "mail only"
        return "registered, no web/mail"

    def score(self, fp: Fingerprint, cand: Candidate, verified: set[str]) -> Result:
        ev, flags = self.evidence(fp, cand, verified)
        score, cls, status = self.classify(fp, ev, flags)
        if fp.domain in self.attested:
            ev, score, cls = self._attested(fp, ev, flags)
        return Result(
            domain=fp.domain, score=score, classification=cls, status=status,
            evidence=ev, sources=dict(cand.sources), fingerprint=fp,
        )



def _ct_expired(not_after: str) -> bool:
    try:
        return datetime.date.fromisoformat(not_after[:10]) < datetime.date.today()
    except ValueError:
        return False


def _ct_age(not_after: str) -> str:
    """CT hits count as current when they expired within the last 400 days
    (renewals in progress); say which it is."""
    return "recently expired certificate" if _ct_expired(not_after) else "current certificate"


def _ct_until(not_after: str) -> str:
    return f"{'expired' if _ct_expired(not_after) else 'valid to'} {not_after[:10]}"

def cert_covers(cert, domain: str) -> bool:
    """Whether a certificate names `domain` or a host under it (SANs, else
    CN). A certificate that publishes no names at all is assumed to cover it."""
    names = [n.lower().rstrip(".") for n in (cert.sans or ([cert.subject_cn] if cert.subject_cn else [])) if n]
    if not names:
        return True
    d = domain.lower().rstrip(".")
    return any(n.removeprefix("*.") == d or n.endswith("." + d) for n in names)


def score_all(scorer: Scorer, items: list[tuple[Fingerprint, Candidate]], max_rounds: int = 4) -> list[Result]:
    """Score everything, then re-score with newly verified domains until stable.

    "Redirects to a verified domain" and "NS under a verified domain" only
    become visible once the target itself is verified.
    """
    verified: set[str] = set(scorer.attested)  # attested domains count as verified from the start
    scorer.org_cert_redirect_in = set()
    for fp, _ in items:
        t = registrable(url_host(fp.web.final_url)) if fp.web and fp.web.final_url else ""
        if t and t != fp.domain and ((fp.cert.subject_org and any_match(fp.cert.subject_org, scorer.seed.org_names))
                                     or scorer.ct.get(fp.domain)):
            scorer.org_cert_redirect_in.add(t)
    scorer.registrar_of.update({fp.domain: fp.rdap.registrar for fp, _ in items if fp.rdap and fp.rdap.registrar})
    results: list[Result] = []
    for _ in range(max_rounds):
        results = [scorer.score(fp, c, verified - {fp.domain}) for fp, c in items]
        now = {r.domain for r in results if r.classification is Classification.OWNED} | scorer.attested
        if now == verified:
            break
        verified = now
        scorer.known_keys = usable_keys(scorer, [fp for fp, _ in items], verified)
    return results


def usable_keys(scorer: Scorer, fps: list[Fingerprint], verified: set[str]) -> dict[str, str]:
    """Public keys of verified domains' (publicly trusted) certificates that
    can link other domains to them. A key is left out when its certificate is
    a shared one (mostly other organizations' names on it), or when the key
    is served for many domains that are mostly not ours: a hosting provider
    that reuses one key across its customers' certificates."""
    users: dict[str, set[str]] = {}
    for fp in fps:
        if fp.cert.has_scts and fp.cert.spki_sha256:
            users.setdefault(fp.cert.spki_sha256, set()).add(fp.domain)
    keys: dict[str, str] = {}
    for fp in sorted(fps, key=lambda f: f.domain):
        key = fp.cert.spki_sha256
        if fp.domain not in verified or not fp.cert.has_scts or not key or key in keys:
            continue
        if scorer._shared_cert(fp.cert.sans, {fp.domain}, verified)[0]:
            continue
        others = users[key] - {fp.domain}
        ours = [d for d in others if scorer._ours(d, verified)]
        if len(others) > 3 and len(ours) < len(others) / 2:
            continue
        keys[key] = fp.domain
    return keys
