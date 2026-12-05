"""A provider seed's own service infrastructure: the domains of its own
nameservers, mail servers and SPF includes that the provider lists hold."""

from __future__ import annotations

from ..models import Candidate
from ..provider import CURRENT as PROVIDER
from ..provider import infra_domains
from .base import Source, SourceContext, make_candidates


class ProviderInfraSource(Source):
    name = "provider-infra"
    description = ("for a seed that is itself a cloud, DNS, mail or hosting provider: the domains of its own "
                   "NS, MX and SPF hosts that are on the provider lists")

    async def candidates(self, ctx: SourceContext) -> list[Candidate]:
        prov = PROVIDER.get()
        if not (prov and prov.active):
            return []
        doms = infra_domains(ctx.seed)
        if doms:
            ctx.notes.append(f"{self.name}: {len(doms)} of the seed's own NS/MX/SPF domain(s) on provider lists: "
                             f"{', '.join(doms)}")
        return make_candidates(doms, self.name, ctx.seed.domain, "the seed's own NS, MX or SPF host")
