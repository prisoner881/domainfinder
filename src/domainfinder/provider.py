"""Provider seeds: the seed's organization is itself a cloud, CDN, DNS, mail or
hosting provider, or a service whose domain is on the common third-party list.

Such a seed is special twice over. Its own service domains are on the lists
that keep other organizations' candidates clean (common third-party domains,
shared DNS, shared mail), so they must not be dropped for it. And its
customers' domains carry its networks and its DNS service's defaults, so those
signals cannot tell its own domains from its customers'.
"""

from __future__ import annotations

import re
from contextvars import ContextVar
from dataclasses import dataclass, field

from .data import load as load_data
from .domains import label, registrable

_ALNUM = re.compile(r"[^a-z0-9]")


def _squash(s: str) -> str:
    return _ALNUM.sub("", (s or "").lower())


@dataclass
class ProviderSeed:
    active: bool = False
    reasons: list[str] = field(default_factory=list)
    # Provider keywords: the shared-hosting entries that matched the seed's
    # names, and the seed's own label. A listed domain whose label contains one
    # is the provider's own service domain (an 'example' seed keeps
    # 'examplecloud.com'), not someone else's.
    keywords: list[str] = field(default_factory=list)
    # Registrable domains the seed itself points at: its NS, MX and SPF hosts,
    # its Content-Security-Policy and its live certificate's names.
    refs: set[str] = field(default_factory=set)

    def keeps(self, domain: str) -> bool:
        """Keep a domain on the common third-party list as a candidate."""
        if not self.active or not domain:
            return False
        if domain in self.refs:
            return True
        lab = _squash(label(domain))
        return any(k in lab for k in self.keywords)

    def note(self) -> str:
        if not self.active:
            return ""
        return (f"provider seed: {'; '.join(self.reasons)}. Listed service domains carrying "
                f"{', '.join(repr(k) for k in self.keywords)} or referenced by the seed are candidates; "
                f"its customer networks and DNS defaults are not control evidence")


def matched_hosting_entries(names: list[str], data=None) -> list[str]:
    """The shared-hosting list entries that match any of these organization names."""
    data = data or load_data()
    out: list[str] = []
    for n in names or ():
        low = (n or "").lower()
        for entry, rx in zip(data.shared_hosting_orgs, data._org_res):
            if rx.search(low) and entry not in out:
                out.append(entry)
    return out


def detect(seed_fp, org_names: list[str], data=None) -> ProviderSeed:
    """Is the seed a provider? Decided from its organization's own names (not
    its subsidiaries') and from its domain."""
    data = data or load_data()
    seed = seed_fp.domain
    p = ProviderSeed()
    hits = matched_hosting_entries(org_names, data)
    if hits:
        p.reasons.append(f"organization name matches the shared-hosting list ({', '.join(hits)})")
    if seed in data.common_third_party:
        p.reasons.append(f"{seed} is on the common third-party list")
    for what, test in (("shared DNS", data.is_shared_dns), ("managed DNS", data.is_selectable_dns),
                       ("shared mail", data.is_shared_mail)):
        if test(seed):
            p.reasons.append(f"{seed} is on the {what} list")
    if not p.reasons:
        return p
    p.active = True
    for k in [*hits, label(seed)]:
        k = _squash(k)
        if len(k) >= 3 and k not in p.keywords:
            p.keywords.append(k)
    hosts = [*seed_fp.ns, *seed_fp.mx, *seed_fp.spf_includes, *seed_fp.web.csp_domains, *seed_fp.cert.sans]
    for h in hosts:
        rd = registrable(h.lstrip("*.")) if h else None
        if rd and rd != seed:
            p.refs.add(rd)
    return p


def infra_domains(seed_fp, data=None, cap: int = 20) -> list[str]:
    """Registrable domains of the seed's own NS, MX and SPF hosts that are on a
    provider list: for a provider seed, its own service infrastructure."""
    data = data or load_data()
    out: list[str] = []
    for h in [*seed_fp.ns, *seed_fp.mx, *seed_fp.spf_includes]:
        rd = registrable(h)
        if not rd or rd == seed_fp.domain or rd in out:
            continue
        if (data.is_shared_dns(h) or data.is_selectable_dns(h) or data.is_shared_mail(h) or data.is_shared_spf(h)
                or rd in data.common_third_party):
            out.append(rd)
        if len(out) >= cap:
            break
    return out


#: The current run's provider-seed decision (None outside a run, or not decided yet).
CURRENT: ContextVar[ProviderSeed | None] = ContextVar("provider_seed", default=None)
