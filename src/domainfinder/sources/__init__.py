"""Candidate sources. Add a new one by subclassing Source and listing it here."""

from __future__ import annotations

from .base import Source, SourceContext
from .cctld import CcTldSource, GTldSource, OrgNameSource
from .crtsh import CrtshDomainSource, CrtshOrgSource
from .edgar import EdgarSource
from .links import SeedLinkSource
from .paid import DomainToolsSource, SecurityTrailsSource
from .provider_infra import ProviderInfraSource
from .whoisxml import WhoisXmlSource
from .wikidata import WikidataSource
from .reverse_ns import HackerTargetReverseIpSource, HackerTargetSource, ViewDnsSource

ALL_SOURCES: list[type[Source]] = [
    CrtshOrgSource,
    CrtshDomainSource,
    CcTldSource,
    GTldSource,
    OrgNameSource,
    SeedLinkSource,
    ProviderInfraSource,
    EdgarSource,
    WikidataSource,
    HackerTargetSource,
    HackerTargetReverseIpSource,
    ViewDnsSource,
    SecurityTrailsSource,
    WhoisXmlSource,
    DomainToolsSource,
]

__all__ = ["ALL_SOURCES", "Source", "SourceContext"]
