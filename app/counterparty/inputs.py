"""Input handling for Counterparty Check. Pure, no network.

The privacy rule lives here: when the input is an email address, everything up
to and including the last "@" is discarded in the first statement that touches
it. Only the host part continues, so the local part can never reach a lookup, a
cache key, a log line or a response. The browser does the same before sending,
and the MCP tool calls the same route, so all three paths share this function.
"""
from __future__ import annotations

import ipaddress

from app.asm import blocklist
from app.scanner.scope import registrable
from app.utils.domain import normalize_domain

# Display names for the providers people most often see. Anything else on the
# freemail list is named by its domain.
_PROVIDER_NAMES = {
    "gmail.com": "Gmail", "googlemail.com": "Gmail",
    "outlook.com": "Outlook.com", "hotmail.com": "Outlook.com", "live.com": "Outlook.com",
    "msn.com": "Outlook.com",
    "yahoo.com": "Yahoo Mail", "ymail.com": "Yahoo Mail", "yahoo.com.ph": "Yahoo Mail",
    "icloud.com": "iCloud Mail", "me.com": "iCloud Mail", "mac.com": "iCloud Mail",
    "proton.me": "Proton Mail", "protonmail.com": "Proton Mail", "pm.me": "Proton Mail",
    "aol.com": "AOL Mail", "gmx.com": "GMX", "gmx.net": "GMX", "yandex.com": "Yandex Mail",
    "zoho.com": "Zoho Mail", "mail.com": "mail.com",
}

MAX_INPUT_LEN = 512


def provider_name(domain: str) -> str:
    return _PROVIDER_NAMES.get(domain, domain)


def parse_input(raw: str) -> dict:
    """Normalise an email address, domain or URL to a registrable domain.

    Returns {"domain": str, "kind": "email"|"domain"|"url", "consumer": bool,
    "provider": str} or {"error": str}. Never returns or echoes the local part.
    """
    text = (raw or "").strip()[:MAX_INPUT_LEN]
    kind = "domain"
    if "@" in text:
        # The privacy rule: keep only what follows the last "@". The local part
        # is not assigned to any name and goes out of scope here.
        text = text.rsplit("@", 1)[1]
        kind = "email"
    if text.lower().startswith("mailto:"):
        text = text[7:]
    if "://" in text:
        kind = "url" if kind == "domain" else kind
    text = text.strip().strip("<>").strip()
    if not text:
        return {"error": "Enter an email address, a domain or a URL."}

    # An IP literal is not an organisation's domain.
    host_only = text.split("/")[0].split("?")[0].strip("[]")
    try:
        ipaddress.ip_address(host_only.split(":")[0] if host_only.count(":") == 1 else host_only)
        return {"error": "That is an IP address. Enter the organisation's domain instead."}
    except ValueError:
        pass

    host = normalize_domain(text)
    if not host:
        return {"error": "That is not a valid email address, domain or URL."}
    if blocklist.is_icann_public_suffix(host):
        return {"error": f"{host} is a public suffix, not an organisation's domain. "
                         "Enter the full domain, for example supplier.com.ph."}

    domain = registrable(host)
    if not domain or domain == host and "." not in domain:
        return {"error": "That is not a valid email address, domain or URL."}
    if blocklist.is_icann_public_suffix(domain):
        return {"error": f"{host} is not under a registrable domain."}

    if blocklist.is_freemail(domain):
        return {"domain": domain, "kind": kind, "consumer": True,
                "provider": provider_name(domain)}

    # A host under a shared platform (foo.github.io) has no registration of its
    # own: RDAP would describe the platform, not the organisation.
    if blocklist.is_platform_apex(domain):
        if host != domain:
            return {"error": f"{host} is on a shared platform ({domain}). Its registration "
                             "belongs to the platform, not to the organisation, so there is "
                             "nothing to check here."}
        return {"error": f"{domain} is a shared platform, not an organisation's domain."}

    return {"domain": domain, "kind": kind, "consumer": False, "provider": ""}
