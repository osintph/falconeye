"""
The single list of upstreams an IP lookup consults.

Before v3.33.4 this was written out by hand in four places and had drifted: the
tab intro named five sources, the in-tab privacy note named nine, the home page
feature card said "Shodan and GreyNoise", and the privacy policy table named
nine in a different order. A visitor could not tell from the page where their
IP was actually sent, which is precisely what a privacy note is for.

Both the tab copy and the privacy policy are now rendered from this list, so
they cannot disagree. Adding a source means adding it here and nowhere else.

A source that is switched off on this instance is left out of the privacy copy,
because the visitor's IP is never sent to it. That is what `enabled` is for; a
source without one is always on.
"""
from app import config

# The keyed sources that produce the consensus verdict. Order matches
# app.ip_sources.reputation._NAMES.
#
# Censys used to be in here. It votes on nothing (see reputation.py) and its
# lookup is credit-metered, so from v3.34.0 it sits below with the other
# enrichment upstreams.
REPUTATION_SOURCES = (
    {"key": "abuseipdb", "label": "AbuseIPDB", "env": "ABUSEIPDB_KEY"},
    {"key": "virustotal", "label": "VirusTotal", "env": "VT_KEY"},
    {"key": "otx", "label": "AlienVault OTX", "env": "OTX_API_KEY"},
    {"key": "threatfox", "label": "ThreatFox", "env": "ABUSECH_AUTH_KEY"},
)

# Upstreams the same lookup also queries for enrichment. They do not vote on the
# verdict, but the IP is still sent to them, so the privacy note must say so.
SUPPORTING_SOURCES = (
    {"key": "shodan", "label": "Shodan InternetDB / CVEDB", "env": None},
    {"key": "greynoise", "label": "GreyNoise", "env": "GREYNOISE_API_KEY"},
    {"key": "ripestat", "label": "RIPEstat", "env": None},
    {"key": "urlhaus", "label": "URLhaus", "env": "ABUSECH_AUTH_KEY"},
    {"key": "censys", "label": "Censys", "env": "CENSYS_PAT",
     "enabled": lambda: config.CENSYS_ENABLED},
)

ALL_SOURCES = REPUTATION_SOURCES + SUPPORTING_SOURCES


def _is_enabled(source: dict) -> bool:
    gate = source.get("enabled")
    if gate is None:
        return True
    try:
        return bool(gate())
    except Exception:  # noqa: BLE001 - a broken gate must not blank the page
        return True


def active_sources() -> tuple:
    """Every upstream this instance actually sends the IP to."""
    return tuple(s for s in ALL_SOURCES if _is_enabled(s))


def _join(labels) -> str:
    """"a, b and c", the way the page reads it."""
    labels = list(labels)
    if len(labels) <= 1:
        return labels[0] if labels else ""
    return ", ".join(labels[:-1]) + " and " + labels[-1]


def reputation_labels() -> str:
    """The verdict sources, for the tab intro."""
    return _join(s["label"] for s in REPUTATION_SOURCES)


def all_labels() -> str:
    """Every upstream the IP is sent to, for the privacy copy."""
    return _join(s["label"] for s in active_sources())


# ---- Counterparty Check and Case File (v3.40.0) ----
#
# Same rule as above: the tab intro, the privacy policy and the help text are
# rendered from these lists, so they cannot disagree. "sent" says exactly what
# leaves the server for each one. The local part of an email address is never
# sent anywhere: it is dropped before any of these is contacted.

COUNTERPARTY_SOURCES = (
    {"key": "rdap", "label": "the registry RDAP servers (found through the IANA bootstrap)",
     "sent": "the domain"},
    {"key": "dns", "label": "public DNS", "sent": "the domain, its _dmarc name and four common "
     "DKIM selector names"},
    {"key": "wayback", "label": "the Internet Archive Wayback Machine",
     "sent": "the domain (two index requests and up to three archived pages)"},
    {"key": "microsoft", "label": "Microsoft's public sign-in discovery endpoint "
     "(login.microsoftonline.com)", "sent": "the domain, only when its mail is on Microsoft 365"},
    {"key": "website", "label": "the domain's own website",
     "sent": "ordinary page requests for its home page and up to two contact pages"},
    {"key": "ripestat", "label": "RIPEstat", "sent": "the website's IP address"},
    {"key": "candidates", "label": "up to 50 similarly named domains",
     "sent": "a DNS lookup each, and a home page request to those that resolve"},
)


def _tsa_label() -> str:
    from urllib.parse import urlparse
    host = (urlparse(config.TSA_URL or "").hostname or "").lower()
    if host in ("freetsa.org", "www.freetsa.org"):
        return "FreeTSA (freetsa.org)"
    return host or "no time-stamp authority"


CASE_SOURCES = (
    {"key": "tsa", "label": _tsa_label, "sent": "the case manifest's SHA-256 only, never content",
     "enabled": lambda: config.CASE_TIMESTAMP_ENABLED and bool(config.TSA_URL)},
    {"key": "anthropic", "label": "Anthropic (Claude Haiku 4.5)",
     "sent": "the contents of your pins, only when you press the summary button",
     "enabled": lambda: config.LLM_CASE_SUMMARY_ENABLED},
)


def _label(source: dict) -> str:
    lab = source["label"]
    return lab() if callable(lab) else lab


def counterparty_labels() -> str:
    return _join(_label(s) for s in COUNTERPARTY_SOURCES if _is_enabled(s))


def counterparty_sent() -> str:
    """One line per upstream, for the privacy policy table."""
    return "; ".join(f"{_label(s)}: {s['sent']}" for s in COUNTERPARTY_SOURCES if _is_enabled(s))


def case_labels() -> str:
    labels = [_label(s) for s in CASE_SOURCES if _is_enabled(s)]
    return _join(labels) if labels else "no third party"


def case_sent() -> str:
    rows = [f"{_label(s)}: {s['sent']}" for s in CASE_SOURCES if _is_enabled(s)]
    return "; ".join(rows) if rows else "nothing"
