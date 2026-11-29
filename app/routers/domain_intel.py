import asyncio
import json
import logging
import socket
import sqlite3
import subprocess
import time
from datetime import datetime, timezone, timedelta

import dns.resolver
import dns.reversename
import asyncio
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from slowapi import Limiter

from app.config import DB_PATH, OPERATOR_CONTACT_UA
from app.database import get_db
from app.hudsonrock import client as hudsonrock
from app.logic_versions import DOMAIN_INTEL_LOGIC_VERSION
from app.utils import cache
from app.utils.client_ip import get_client_ip, get_client_ip_key
from app.utils.domain import normalize_domain, extract_tld
from app.utils.logsafe import tag

router = APIRouter(prefix="/api/domain", tags=["domain"])
limiter = Limiter(key_func=get_client_ip_key)
log = logging.getLogger("falconeye.domain")

CACHE_TTL_HOURS = 6
RDAP_TIMEOUT = 10.0
CT_TIMEOUT = 20.0
RIPESTAT_TIMEOUT = 8.0
DNS_TIMEOUT = 5.0
WHOIS_TIMEOUT = 10.0

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"]


# ---- Cache table ----
# Self-initialised at import like every other router: without this the tab 500s
# on a database that was created fresh rather than migrated in place. The
# failures column is added to an existing table by the guarded ALTER below,
# which is a no-op once it is there.

def _init_cache() -> None:
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS domain_intel_cache (
                domain TEXT PRIMARY KEY,
                rdap_json TEXT,
                whois_text TEXT,
                dns_json TEXT,
                ct_json TEXT,
                network_json TEXT,
                failures_json TEXT,
                fetched_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_domain_cache_fetched ON domain_intel_cache(fetched_at)")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(domain_intel_cache)")}
        if "failures_json" not in cols:
            conn.execute("ALTER TABLE domain_intel_cache ADD COLUMN failures_json TEXT")
        conn.commit()
    finally:
        conn.close()


try:
    _init_cache()
except Exception as _exc:  # noqa: BLE001 - import must not fail on an unwritable data dir
    log.warning("domain_intel cache table not initialised at import: %s", _exc)


# ---- Which parts of one lookup can fail, for the negative cache ----
#
# A failed component used to be stored as NULL, which reads back exactly like
# "this domain has no such data", so the failure was served for the full six
# hours. Each component now reports failure distinguishably:
#   rdap    - None (transport) or {"error": "rdap_error"}; a 404 not_found is a
#             real answer about the domain and is NOT a failure
#   whois   - None, but only when it was actually attempted
#   dns     - {"error": ...} from the resolver wrapper
#   ct      - {"error": ...} after both crt.sh and Certspotter failed
#   network - no attribution for IPs that DNS did resolve
COMPONENTS = ("rdap", "whois", "dns", "ct", "network")


def _rdap_failed(rdap: dict | None) -> bool:
    if rdap is None:
        return True
    return bool(rdap.get("error")) and rdap.get("error") != "not_found"


def _failed_components(rdap, whois_text, dns_data, ct, network) -> list:
    failed = []
    rdap_bad = _rdap_failed(rdap)
    if rdap_bad:
        failed.append("rdap")
        # WHOIS is the fallback for exactly that case, so it is only a failure
        # when it was asked and had nothing to say.
        if not whois_text:
            failed.append("whois")
    if isinstance(dns_data, dict) and dns_data.get("error"):
        failed.append("dns")
    if isinstance(ct, dict) and ct.get("error"):
        failed.append("ct")
    resolved = (dns_data or {}).get("resolved_ips") or []
    if resolved and not ((network or {}).get("ips") or []):
        failed.append("network")
    return failed


def cache_key(domain: str) -> str:
    """The row key: the logic version, then the domain (v3.40.3). A row written
    by another version never matches, so an upgrade never serves old results."""
    return f"v{DOMAIN_INTEL_LOGIC_VERSION}|{domain}"


def sweep_cache() -> int:
    """Delete rows past the TTL and rows of any other logic version. Run by the
    15-minute sweep (app/sweep.py)."""
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.execute(
            "DELETE FROM domain_intel_cache WHERE substr(domain, 1, ?) != ? "
            "OR fetched_at <= datetime('now', ?)",
            (len(cache_key("")), cache_key(""), f"-{float(CACHE_TTL_HOURS)} hours"))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def get_cached(db: sqlite3.Connection, domain: str) -> dict | None:
    row = db.execute(
        "SELECT * FROM domain_intel_cache WHERE domain = ?", (cache_key(domain),)
    ).fetchone()
    if not row:
        return None
    fetched = datetime.fromisoformat(row["fetched_at"])
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) - fetched > timedelta(hours=CACHE_TTL_HOURS):
        return None
    keys = row.keys()
    failures = {}
    if "failures_json" in keys and row["failures_json"]:
        try:
            failures = json.loads(row["failures_json"]) or {}
        except (ValueError, TypeError):
            failures = {}
    return {
        "rdap": json.loads(row["rdap_json"]) if row["rdap_json"] else None,
        "whois_text": row["whois_text"],
        "dns": json.loads(row["dns_json"]) if row["dns_json"] else None,
        "ct": json.loads(row["ct_json"]) if row["ct_json"] else None,
        "network": json.loads(row["network_json"]) if row["network_json"] else None,
        "fetched_at": row["fetched_at"],
        "cache_hit": True,
        "_failures": failures if isinstance(failures, dict) else {},
    }


def store_cache(
    db: sqlite3.Connection,
    domain: str,
    rdap: dict | None,
    whois_text: str | None,
    dns_data: dict | None,
    ct: list | None,
    network: dict | None,
    failures: dict | None = None,
) -> None:
    db.execute(
        """
        INSERT OR REPLACE INTO domain_intel_cache
            (domain, rdap_json, whois_text, dns_json, ct_json, network_json,
             failures_json, fetched_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        """,
        (
            cache_key(domain),
            json.dumps(rdap) if rdap else None,
            whois_text,
            json.dumps(dns_data) if dns_data else None,
            json.dumps(ct) if ct else None,
            json.dumps(network) if network else None,
            json.dumps(failures) if failures else None,
        ),
    )
    db.commit()


def update_cached(
    db: sqlite3.Connection,
    domain: str,
    rdap: dict | None,
    whois_text: str | None,
    dns_data: dict | None,
    ct: list | None,
    network: dict | None,
    failures: dict | None = None,
) -> None:
    """Rewrite a row after a partial retry, WITHOUT touching fetched_at.

    If a retry reset the age, a component that keeps failing would keep
    extending the six hour window and the row would never expire.
    """
    db.execute(
        """
        UPDATE domain_intel_cache
           SET rdap_json = ?, whois_text = ?, dns_json = ?, ct_json = ?,
               network_json = ?, failures_json = ?
         WHERE domain = ?
        """,
        (
            json.dumps(rdap) if rdap else None,
            whois_text,
            json.dumps(dns_data) if dns_data else None,
            json.dumps(ct) if ct else None,
            json.dumps(network) if network else None,
            json.dumps(failures) if failures else None,
            cache_key(domain),
        ),
    )
    db.commit()


# ---- RDAP ----

async def fetch_rdap(client: httpx.AsyncClient, domain: str) -> dict | None:
    """
    Query rdap.org universal proxy. It follows IANA bootstrap and redirects
    to the authoritative registry RDAP server.
    """
    try:
        r = await client.get(
            f"https://rdap.org/domain/{domain}",
            headers={
                "User-Agent": f"FalconEye/3.0 ({OPERATOR_CONTACT_UA}; OSINT research)",
                "Accept": "application/rdap+json, application/json",
            },
            follow_redirects=True,
            timeout=RDAP_TIMEOUT,
        )
        if r.status_code == 200:
            return r.json()
        if r.status_code == 404:
            log.info(f"RDAP: domain not found for {tag(domain)}")
            return {"error": "not_found", "status_code": 404}
        log.warning(f"RDAP returned {r.status_code} for {tag(domain)}")
        return {"error": "rdap_error", "status_code": r.status_code}
    except Exception as e:
        log.warning(f"RDAP exception for {tag(domain)}: {e}")
        return None


def parse_rdap(rdap_raw: dict | None) -> dict | None:
    """Extract the operationally useful fields from a raw RDAP response."""
    if not rdap_raw or rdap_raw.get("error"):
        return rdap_raw

    result = {
        "handle": rdap_raw.get("handle"),
        "ldh_name": rdap_raw.get("ldhName"),
        "status": rdap_raw.get("status", []),
        "nameservers": [],
        "events": {},
        # Every event in server order (v3.40.0). The dict above keeps one date per
        # action, so a second transfer would overwrite the first; Counterparty
        # Check needs them all. Additive: no existing caller reads this key.
        "event_list": [],
        "registrar": None,
        "registrant": None,
        "abuse_contact": None,
        "secure_dns": rdap_raw.get("secureDNS", {}),
    }

    # Nameservers
    for ns in rdap_raw.get("nameservers", []):
        result["nameservers"].append(ns.get("ldhName", "").lower())

    # Events (registration, expiration, last changed)
    for event in rdap_raw.get("events", []):
        action = event.get("eventAction")
        date = event.get("eventDate")
        if action and date:
            result["events"][action] = date
            result["event_list"].append({"action": action, "date": date,
                                         "actor": event.get("eventActor")})

    # Entities (registrar, registrant, abuse contact)
    for entity in rdap_raw.get("entities", []):
        roles = entity.get("roles", [])
        vcard = entity.get("vcardArray", [None, []])
        vcard_props = vcard[1] if len(vcard) > 1 else []

        contact = {"handle": entity.get("handle"), "name": None, "email": None, "phone": None}
        for prop in vcard_props:
            if not isinstance(prop, list) or len(prop) < 4:
                continue
            field_name = prop[0]
            field_value = prop[3]
            if field_name == "fn":
                contact["name"] = field_value
            elif field_name == "email":
                contact["email"] = field_value
            elif field_name == "tel":
                contact["phone"] = field_value

        if "registrar" in roles:
            result["registrar"] = contact
            # The registrar abuse contact is usually a sub-entity of the registrar
            # entity, not a top-level one; descend to find its email.
            sub = _abuse_from_entities(entity.get("entities", []))
            if sub:
                result["abuse_contact"] = sub
        if "registrant" in roles:
            result["registrant"] = contact
        if "abuse" in roles and not result.get("abuse_contact"):
            result["abuse_contact"] = contact

    return result


def _abuse_from_entities(entities: list) -> dict | None:
    """Find an abuse-role contact nested within a registrar entity's sub-entities."""
    for entity in entities or []:
        if "abuse" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray", [None, []])
        props = vcard[1] if len(vcard) > 1 else []
        contact = {"handle": entity.get("handle"), "name": None, "email": None, "phone": None}
        for prop in props:
            if isinstance(prop, list) and len(prop) >= 4:
                if prop[0] == "email":
                    contact["email"] = prop[3]
                elif prop[0] == "fn":
                    contact["name"] = prop[3]
                elif prop[0] == "tel":
                    contact["phone"] = prop[3]
        if contact["email"]:
            return contact
    return None


# ---- WHOIS fallback (only for TLDs without RDAP) ----

async def fetch_whois(domain: str) -> str | None:
    """
    Run system whois as fallback. Used only when RDAP returns nothing useful.
    Capped at 10 seconds via subprocess timeout.
    """
    try:
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(
            None,
            lambda: subprocess.run(
                ["whois", domain],
                capture_output=True,
                text=True,
                timeout=WHOIS_TIMEOUT,
            ),
        )
        if result.returncode == 0:
            return result.stdout[:8000]
        return None
    except Exception as e:
        log.warning(f"WHOIS exception for {tag(domain)}: {e}")
        return None


# ---- DNS ----

def fetch_dns_sync(domain: str) -> dict:
    """Synchronous DNS resolution wrapped in executor by caller."""
    result = {rt: [] for rt in DNS_RECORD_TYPES}
    result["resolved_ips"] = []
    result["ptr_records"] = {}

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    resolver.timeout = DNS_TIMEOUT

    for record_type in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, record_type)
            for rdata in answers:
                result[record_type].append(str(rdata).strip('"'))
        except Exception:
            continue

    # Collect resolved IPs from A and AAAA records
    result["resolved_ips"] = result.get("A", []) + result.get("AAAA", [])

    # Reverse DNS for resolved IPs
    for ip in result["resolved_ips"][:5]:  # cap at 5 to keep things fast
        try:
            rev = dns.reversename.from_address(ip)
            ptr = resolver.resolve(rev, "PTR")
            result["ptr_records"][ip] = [str(r).rstrip(".") for r in ptr]
        except Exception:
            result["ptr_records"][ip] = []

    return result


async def fetch_dns(domain: str) -> dict:
    loop = asyncio.get_event_loop()
    try:
        return await loop.run_in_executor(None, fetch_dns_sync, domain)
    except Exception as e:
        log.warning(f"DNS resolution failed for {tag(domain)}: {e}")
        # Marked as a failure, not as "this domain has no records". The two are
        # indistinguishable in the shape below, and the cache has to tell them
        # apart or a resolver blip is served for six hours.
        return {rt: [] for rt in DNS_RECORD_TYPES} | {
            "resolved_ips": [], "ptr_records": {}, "error": "DNS resolution failed"}


# ---- Certificate Transparency ----

async def fetch_ct_crtsh(client: httpx.AsyncClient, domain: str) -> dict | None:
    """
    Primary CT source: crt.sh. Returns None on failure (caller falls back to Google CT).
    Includes one retry with backoff for transient 502s.
    """
    for attempt in range(2):
        try:
            r = await client.get(
                f"https://crt.sh/?q={domain}&output=json",
                timeout=CT_TIMEOUT,
                headers={"User-Agent": f"FalconEye/3.0 ({OPERATOR_CONTACT_UA})"},
            )
            if r.status_code == 200 and "json" in r.headers.get("content-type", "").lower():
                try:
                    return {"raw": r.json(), "source": "crt.sh"}
                except Exception as e:
                    log.warning(f"crt.sh JSON parse failed for {tag(domain)}: {e}")
                    return None
            elif r.status_code == 200:
                # 200 with HTML body, error page
                log.warning(f"crt.sh returned 200 with non-JSON content for {tag(domain)}")
                if attempt == 0:
                    await asyncio.sleep(3)
                    continue
                return None
            else:
                log.warning(f"crt.sh returned {r.status_code} for {tag(domain)} (attempt {attempt + 1})")
                if attempt == 0 and r.status_code in (500, 502, 503, 504):
                    await asyncio.sleep(3)
                    continue
                return None
        except Exception as e:
            log.warning(f"crt.sh exception for {tag(domain)} attempt {attempt + 1}: {e}")
            if attempt == 0:
                await asyncio.sleep(2)
                continue
            return None
    return None


async def fetch_ct_certspotter(client: httpx.AsyncClient, domain: str) -> dict | None:
    """
    Fallback CT source: Certspotter by SSLMate (api.certspotter.com).
    Free tier, no key required, returns up to 100 issuances per query.

    The expand parameter MUST include every field we want returned. Without
    it, the API returns only the default minimal fields (id, sha256 hashes,
    not_before, not_after, revoked).
    """
    try:
        r = await client.get(
            "https://api.certspotter.com/v1/issuances",
            params=[
                ("domain", domain),
                ("include_subdomains", "true"),
                ("expand", "dns_names"),
                ("expand", "issuer"),
            ],
            timeout=CT_TIMEOUT,
            headers={"User-Agent": f"FalconEye/3.0 ({OPERATOR_CONTACT_UA})"},
        )
        if r.status_code != 200:
            log.warning(f"Certspotter returned {r.status_code} for {tag(domain)}")
            return None

        data = r.json()
        if not isinstance(data, list):
            log.warning(f"Certspotter unexpected response shape for {tag(domain)}")
            return None

        normalized = []
        for entry in data[:300]:
            dns_names = entry.get("dns_names") or []
            issuer_obj = entry.get("issuer") or {}

            issuer_label = (
                issuer_obj.get("friendly_name")
                or issuer_obj.get("name")
                or ""
            )

            normalized.append({
                "serial": entry.get("id"),
                "issuer": issuer_label,
                "common_name": dns_names[0] if dns_names else "",
                "sans": dns_names[:20],
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
            })

        return {"raw_normalized": normalized, "source": "certspotter"}
    except Exception as e:
        log.warning(f"Certspotter exception for {tag(domain)}: {e}")
        return None


async def fetch_ct(client: httpx.AsyncClient, domain: str) -> dict:
    """
    Query CT sources with fallback. Returns a dict with certificates, subdomains,
    source attribution, and an error field if all sources failed.
    """
    primary = await fetch_ct_crtsh(client, domain)

    if primary:
        raw_certs = primary["raw"]
        source = primary["source"]
    else:
        log.info(f"Falling back to Certspotter for {tag(domain)}")
        fallback = await fetch_ct_certspotter(client, domain)
        if fallback:
            return _normalize_google_ct(fallback, domain)
        else:
            return {
                "certificates": [],
                "subdomains": [],
                "source": None,
                "error": "All CT sources unavailable. crt.sh and Certspotter both failed. Try again in a few minutes.",
            }

    # Normalize crt.sh response
    seen = {}
    all_sans = set()

    for cert in raw_certs[:300]:
        serial = cert.get("serial_number")
        if serial and serial in seen:
            continue
        not_before = cert.get("not_before")
        not_after = cert.get("not_after")
        issuer = cert.get("issuer_name", "")
        common_name = cert.get("common_name", "")
        name_value = cert.get("name_value", "")

        sans = [s.strip() for s in name_value.split("\n") if s.strip()]
        all_sans.update(sans)

        seen[serial or f"{not_before}_{common_name}"] = {
            "serial": serial,
            "issuer": issuer,
            "common_name": common_name,
            "sans": sans[:20],
            "not_before": not_before,
            "not_after": not_after,
        }

    certs = sorted(seen.values(), key=lambda c: c.get("not_before") or "", reverse=True)
    subdomains = sorted(set(
        s.lower() for s in all_sans
        if s.endswith(f".{domain}") or s == domain
    ))

    return {
        "certificates": certs[:100],
        "subdomains": subdomains,
        "source": source,
        "error": None,
    }


def _normalize_google_ct(fallback: dict, domain: str) -> dict:
    """Convert Google CT normalized entries into the standard FalconEye CT response."""
    certs_in = fallback["raw_normalized"]
    all_sans = set()
    for c in certs_in:
        for san in c.get("sans", []):
            if san:
                all_sans.add(san)

    subdomains = sorted(set(
        s.lower() for s in all_sans
        if s.endswith(f".{domain}") or s == domain
    ))

    certs = sorted(certs_in, key=lambda c: c.get("not_before") or "", reverse=True)

    return {
        "certificates": certs[:100],
        "subdomains": subdomains,
        "source": "certspotter",
        "error": None,
    }


# ---- Network attribution (ASN / hosting) ----

# RIPEstat usage (stat.ripe.net/docs/data-api/ripestat-data-api, read 2026-11-29):
# no request cap, at most 8 concurrent requests per IP address, registration asked
# above 1000 requests a day, and a "sourceapp" identifier recommended for regular
# use. Nothing is said about retries. v3.40.2 retries once, after a short pause,
# on a timeout, a connection error, HTTP 429 or a 5xx: two of seven live checks
# on 3.40.1 lost RIPEstat to an exception with an empty message, which is how an
# httpx timeout prints, against a measured answer time of about half a second. Our use stays far inside the concurrency limit (at most
# two RIPEstat requests in flight per lookup).
RIPESTAT_SOURCEAPP = "falconeye"
RIPESTAT_RETRY_DELAY = 1.5
_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


async def ripestat_get(client: httpx.AsyncClient, endpoint: str, resource: str,
                       *, delay: float | None = None) -> httpx.Response | None:
    """GET one RIPEstat data call, with one retry. None when both attempts fail."""
    url = f"https://stat.ripe.net/data/{endpoint}/data.json"
    params = {"resource": resource, "sourceapp": RIPESTAT_SOURCEAPP}
    headers = {"User-Agent": f"FalconEye/3.0 ({OPERATOR_CONTACT_UA})"}
    last = ""
    for attempt in (1, 2):
        try:
            r = await client.get(url, params=params, timeout=RIPESTAT_TIMEOUT, headers=headers)
            if r.status_code not in _RETRYABLE_STATUS:
                return r
            last = f"HTTP {r.status_code}"
        except (httpx.TimeoutException, httpx.TransportError) as e:
            last = type(e).__name__
        if attempt == 1:
            log.info("RIPEstat %s for %s: %s, retrying once", endpoint, tag(resource), last)
            await asyncio.sleep(RIPESTAT_RETRY_DELAY if delay is None else delay)
    log.warning("RIPEstat %s for %s failed twice: %s", endpoint, tag(resource), last)
    return None


async def fetch_network(client: httpx.AsyncClient, ip: str) -> dict | None:
    """RIPEstat network info for an IP, then ASN holder details."""
    try:
        r = await ripestat_get(client, "network-info", ip)
        if r is None or r.status_code != 200:
            return None
        net_data = r.json().get("data", {})
        asns = net_data.get("asns", [])
        prefix = net_data.get("prefix")

        result = {
            "ip": ip,
            "prefix": prefix,
            "asn": asns[0] if asns else None,
            "asn_holder": None,
            "asn_country": None,
        }

        # Get ASN overview for the first ASN
        if asns:
            asn_r = await ripestat_get(client, "as-overview", f"AS{asns[0]}")
            if asn_r is not None and asn_r.status_code == 200:
                asn_data = asn_r.json().get("data", {})
                result["asn_holder"] = asn_data.get("holder")
        return result
    except Exception as e:
        log.warning("RIPEstat exception for %s: %s %s", tag(ip), type(e).__name__, e)
        return None


# ---- Partial retry of a cached lookup ----

async def _network_for(client: httpx.AsyncClient, dns_data: dict) -> dict:
    """ASN attribution for the first two resolved IPs, as the main path does."""
    network_data = {"ips": []}
    for ip in ((dns_data or {}).get("resolved_ips") or [])[:2]:
        net = await fetch_network(client, ip)
        if net:
            network_data["ips"].append(net)
    return network_data


async def _retry_components(db: sqlite3.Connection, domain: str, cached: dict,
                            failures: dict, stale: list) -> dict:
    """Re-attempt the components that failed, and only those.

    RDAP, CT and DNS are unmetered but slow, so re-running all of them because
    one failed would turn a cache hit into a full lookup. The components that
    answered are left exactly as they were cached.
    """
    rdap = cached.get("rdap")
    whois_text = cached.get("whois_text")
    dns_data = cached.get("dns")
    ct = cached.get("ct")
    network = cached.get("network")

    async with httpx.AsyncClient(follow_redirects=True) as client:
        if "rdap" in stale or "whois" in stale:
            try:
                rdap = await fetch_rdap(client, domain)
            except Exception as exc:  # noqa: BLE001 - a retry must never 500 the tab
                log.warning("RDAP retry failed for %s: %s", tag(domain), exc)
                rdap = None
            if _rdap_failed(rdap):
                try:
                    whois_text = await fetch_whois(domain)
                except Exception as exc:  # noqa: BLE001
                    log.warning("WHOIS retry failed for %s: %s", tag(domain), exc)
            else:
                whois_text = None

        if "ct" in stale:
            try:
                ct = await fetch_ct(client, domain)
            except Exception as exc:  # noqa: BLE001
                log.warning("CT retry failed for %s: %s", tag(domain), exc)

        if "dns" in stale:
            try:
                dns_data = await fetch_dns(domain)
            except Exception as exc:  # noqa: BLE001
                log.warning("DNS retry failed for %s: %s", tag(domain), exc)
            # Attribution follows the addresses, so a fresh DNS answer means a
            # fresh network block.
            network = await _network_for(client, dns_data)
        elif "network" in stale:
            network = await _network_for(client, dns_data)

    # Stamp what is still failing. A failure that was not retried keeps its
    # original stamp, so each component's window runs on its own clock.
    still = _failed_components(rdap, whois_text, dns_data, ct, network)
    new_failures = {name: when for name, when in failures.items()
                    if name in still and name not in stale}
    now = time.time()
    for name in still:
        new_failures.setdefault(name, now)

    update_cached(db, domain, rdap, whois_text, dns_data, ct, network, new_failures)
    cached.update({"rdap": rdap, "whois_text": whois_text, "dns": dns_data,
                   "ct": ct, "network": network})
    return cached


# ---- Main endpoint ----

@router.get("/lookup/{domain}")
@limiter.limit("20/minute")
async def lookup_domain(request: Request, domain: str, refresh: bool = False,
                        db: sqlite3.Connection = Depends(get_db)):
    normalized = normalize_domain(domain)
    if not normalized:
        raise HTTPException(
            status_code=400,
            detail="Invalid domain format. Provide a hostname like example.com (no protocol or path).",
        )

    # Hudson Rock keeps its own cache and its own per-IP cap, so it is resolved
    # on both the cached and uncached paths below. It returns None whenever it
    # is disabled, over quota, or upstream is unhappy, and every caller treats
    # None as "this source has nothing", never as an error.
    hudsonrock_data = await hudsonrock.lookup_domain(normalized, get_client_ip(request))

    # Cache check. refresh=1 bypasses it and replaces the row; same endpoint,
    # same limiter, so a refresh costs a lookup.
    cached = None if refresh else get_cached(db, normalized)
    if cached:
        # A component that failed is not an answer: it carries a stamp and is
        # re-attempted once that stamp is older than the negative window, rather
        # than being served as "no data" for the rest of the six hours.
        failures = cached.pop("_failures", {}) or {}
        stale = cache.stale_failures(failures)
        if stale:
            log.info("event=domain_cache_retry target=%s parts=%s",
                     tag(normalized), ",".join(sorted(stale)))
            cached = await _retry_components(db, normalized, cached, failures, stale)
        return {
            "domain": normalized,
            "rdap": parse_rdap(cached.get("rdap")) if cached.get("rdap") else None,
            "rdap_raw": cached.get("rdap"),
            "whois_text": cached.get("whois_text"),
            "dns": cached.get("dns"),
            "ct": cached.get("ct"),
            "network": cached.get("network"),
            "cache_hit": True,
            "fetched_at": cached["fetched_at"],
            "hudsonrock": hudsonrock_data,
        }

    # Parallel fetches
    async with httpx.AsyncClient(follow_redirects=True) as client:
        rdap_task = fetch_rdap(client, normalized)
        ct_task = fetch_ct(client, normalized)
        dns_task = fetch_dns(normalized)

        rdap_raw, ct_data, dns_data = await asyncio.gather(
            rdap_task, ct_task, dns_task, return_exceptions=True
        )

        # Coerce exceptions to None
        if isinstance(rdap_raw, Exception):
            rdap_raw = None
        if isinstance(ct_data, Exception):
            ct_data = {"certificates": [], "subdomains": []}
        if isinstance(dns_data, Exception):
            dns_data = {rt: [] for rt in DNS_RECORD_TYPES}

        # WHOIS fallback if RDAP returned nothing useful
        whois_text = None
        rdap_useful = rdap_raw and not rdap_raw.get("error")
        if not rdap_useful:
            whois_text = await fetch_whois(normalized)

        # Network attribution for resolved IPs (max 2 to keep things snappy)
        network_data = {"ips": []}
        for ip in (dns_data.get("resolved_ips") or [])[:2]:
            net = await fetch_network(client, ip)
            if net:
                network_data["ips"].append(net)

    # Store cache, with a stamp on anything that failed so the next lookup
    # re-attempts it rather than being served this failure for six hours.
    failures = {}
    now = time.time()
    for name in _failed_components(rdap_raw, whois_text, dns_data, ct_data, network_data):
        failures[name] = now
    store_cache(db, normalized, rdap_raw, whois_text, dns_data, ct_data, network_data,
                failures)

    return {
        "domain": normalized,
        "rdap": parse_rdap(rdap_raw),
        "rdap_raw": rdap_raw,
        "whois_text": whois_text,
        "dns": dns_data,
        "ct": ct_data,
        "network": network_data,
        "cache_hit": False,
        "hudsonrock": hudsonrock_data,
    }
