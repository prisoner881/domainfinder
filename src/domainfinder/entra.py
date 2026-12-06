"""Microsoft Entra ID (Azure AD) tenants: the seed's own, and the one a site's
sign-in redirect goes to.

A site whose root sends visitors straight to a sign-in page of a specific
Entra tenant is an application registered in that tenant: only the tenant's
administrators can set that up. When the tenant is the seed's own (looked up
from the seed domain's public OpenID configuration), the organization runs
the site.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .http import Http

SIGNIN_HOSTS = {"login.microsoftonline.com", "login.microsoft.com", "login.windows.net",
                "login.microsoftonline.us", "login.partner.microsoftonline.cn"}
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def tenant_in_url(url: str) -> str:
    """The tenant ID of an Entra sign-in URL (first path segment), or ""."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if (parts.hostname or "").lower() not in SIGNIN_HOSTS:
        return ""
    first = parts.path.lstrip("/").split("/", 1)[0].lower()
    return first if GUID.fullmatch(first) else ""


async def domain_tenant(http: Http, domain: str) -> str:
    """The Entra tenant ID a domain is verified in, from the public OpenID
    configuration; "" when the domain is in no tenant or the lookup fails."""
    try:
        r = await http.get(f"https://login.microsoftonline.com/{domain}/.well-known/openid-configuration",
                           retries=1, timeout=15)
    except Exception:  # noqa: BLE001 - an optional lookup never stops a run
        return ""
    if r.status != 200 or not r.text:
        return ""
    try:
        issuer = str(json.loads(r.text).get("issuer") or "")
    except (ValueError, AttributeError):
        return ""
    m = GUID.search(issuer.lower())
    return m.group(0) if m else ""
