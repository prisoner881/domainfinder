"""Editable reference lists (shared providers, parking services, ccTLDs...)."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources


def _read_lines(name: str) -> list[str]:
    text = resources.files(__package__).joinpath(name).read_text(encoding="utf-8")
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line.lower())
    return out


def _host_matches(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        if any(ch in p for ch in "*?["):
            if fnmatch.fnmatch(host, p):
                return True
        elif host == p or host.endswith("." + p):
            return True
    return False


@dataclass(frozen=True)
class ReferenceData:
    cctlds: tuple[str, ...]
    gtlds: tuple[str, ...]
    shared_dns: tuple[str, ...]
    selectable_dns: tuple[str, ...]
    shared_mail: tuple[str, ...]
    shared_spf: tuple[str, ...]
    shared_hosting_orgs: tuple[str, ...]
    parking: tuple[str, ...]
    parking_markers: tuple[str, ...]
    holding_ips: frozenset[str]
    holding_ns: tuple[str, ...]
    brand_registrars: tuple[str, ...]
    privacy_proxies: tuple[str, ...]
    registrar_families: tuple[tuple[str, str], ...] = ()
    common_third_party: frozenset[str] = frozenset()
    dealer_platforms: frozenset[str] = frozenset()
    holding_registrars: dict[str, str] = field(default_factory=dict)  # holding IP / NS domain -> registrar
    _org_res: tuple[re.Pattern, ...] = field(default=(), repr=False)

    def is_shared_dns(self, host: str) -> bool:
        return _host_matches(host, list(self.shared_dns))

    def is_selectable_dns(self, host: str) -> bool:
        return _host_matches(host, list(self.selectable_dns))

    def is_shared_mail(self, host: str) -> bool:
        return _host_matches(host, list(self.shared_mail))

    def is_shared_spf(self, host: str) -> bool:
        return _host_matches(host, list(self.shared_spf))

    def is_parking_host(self, host: str) -> bool:
        return _host_matches(host, list(self.parking))

    def is_holding_ns(self, host: str) -> bool:
        return _host_matches(host, list(self.holding_ns))

    def is_held(self, a: list[str], aaaa: list[str], mx: list[str], ns: list[str],
                www_cname: list[str] | None = None) -> bool:
        """Registered but unused: on a registrar's holding page address, or on
        its holding nameservers with nothing published (no website, no mail).
        Brand-protection registrars also run live DNS for their clients'
        active domains on the same nameservers, so the nameservers alone don't
        make a domain held: one that resolves to its own servers or receives
        mail is in use."""
        if set(a) & self.holding_ips:
            return True
        on_holding_ns = bool(ns) and all(self.is_holding_ns(h) for h in ns)
        return on_holding_ns and not (a or aaaa or mx or www_cname)

    def holding_registrar(self, ips: list[str], ns: list[str]) -> str:
        """The registrar whose holding infrastructure parks a domain ("" if none)."""
        for ip in ips:
            if ip in self.holding_registrars:
                return self.holding_registrars[ip]
        if ns and all(self.is_holding_ns(h) for h in ns):
            for dom in self.holding_ns:
                if _host_matches(ns[0], [dom]):
                    return self.holding_registrars.get(dom, "")
        return ""

    def is_shared_hosting_org(self, org: str) -> bool:
        org = (org or "").lower()
        return any(r.search(org) for r in self._org_res)

    def is_shared_hosting_net(self, nb) -> bool:
        """A netblock run by a shared-hosting provider, judged by its
        organization or its name: some registries return the maintainer
        ('EPMaintainer') as the organization, while the network's name
        ('SE-EPISERVER-STOCKHOLM') names the provider."""
        if nb is None:
            return False
        name = (getattr(nb, "name", "") or "").replace("-", " ").replace("_", " ")
        return self.is_shared_hosting_org(getattr(nb, "org", "")) or bool(name and self.is_shared_hosting_org(name))

    def registrar_family(self, registrar: str) -> str:
        """The brand-protection provider a registrar entity belongs to, or ""."""
        r = (registrar or "").lower()
        return next((fam for fam, k in self.registrar_families if k in r), "")

    def is_brand_registrar(self, registrar: str) -> bool:
        r = (registrar or "").lower()
        return any(k in r for k in self.brand_registrars)

    def is_privacy_proxy(self, name: str) -> bool:
        n = (name or "").lower()
        return any(k in n for k in self.privacy_proxies)

    def is_proxy_registrant(self, org: str, registrar: str = "") -> bool:
        """A registrant name that is not the real owner: a privacy service, the
        registrar's own name (CSC writes "CSC Corporate Domains, Inc." into the
        registrant field of domains it manages), or any brand-protection
        registrar's name."""
        if not org:
            return False
        if self.is_privacy_proxy(org) or self.is_brand_registrar(org):
            return True
        if registrar:
            from ..orgnames import same_org

            return same_org(org, registrar)
        return False

    def has_parking_marker(self, html: str) -> str | None:
        h = (html or "").lower()
        for m in self.parking_markers:
            if m in h:
                return m
        return None


@lru_cache(maxsize=1)
def load() -> ReferenceData:
    holding = _read_lines("holding_pages.txt")
    orgs = _read_lines("shared_hosting_orgs.txt")
    return ReferenceData(
        cctlds=tuple(_read_lines("cctlds.txt")),
        gtlds=tuple(_read_lines("gtlds.txt")),
        shared_dns=tuple(_read_lines("shared_dns_providers.txt")),
        selectable_dns=tuple(_read_lines("selectable_dns_providers.txt")),
        shared_mail=tuple(_read_lines("shared_mail_providers.txt")),
        shared_spf=tuple(_read_lines("shared_spf_includes.txt")),
        shared_hosting_orgs=tuple(orgs),
        parking=tuple(_read_lines("parking_providers.txt")),
        parking_markers=tuple(_read_lines("parking_markers.txt")),
        holding_ips=frozenset(h[3:].split()[0] for h in holding if h.startswith("ip:")),
        holding_ns=tuple(h[3:].split()[0] for h in holding if h.startswith("ns:")),
        holding_registrars={h[3:].split()[0]: h.split()[1] for h in holding
                            if h[:3] in ("ip:", "ns:") and len(h.split()) > 1},
        brand_registrars=tuple(_read_lines("brand_protection_registrars.txt")),
        registrar_families=tuple(tuple(line.split(" ", 1)) for line in _read_lines("registrar_families.txt")),
        privacy_proxies=tuple(_read_lines("privacy_proxies.txt")),
        common_third_party=frozenset(_read_lines("common_third_party.txt")),
        dealer_platforms=frozenset(_read_lines("dealer_platforms.txt")),
        _org_res=tuple(re.compile(r"(?<![a-z0-9])" + re.escape(o) + r"(?![a-z0-9])") for o in orgs),
    )
