"""Every outbound call Counterparty Check makes, behind one interface.

LiveSources does the network work. RecordingSources wraps it and keeps every
answer, which is how the ground-truth fixtures in tests/fixtures/counterparty
were captured once from the VPS. FixtureSources replays them, so the unit tests
make no network call at all, and CountingSources lets a test prove that a path
(the consumer mailbox) makes none.

Only the domain ever reaches this module. HTTP goes through safe_fetch with a
size cap and the operator contact user agent; the website fetch is locked to the
submitted registrable domain (scope_registrable), so a redirect to another
domain is recorded and never followed. RDAP uses the Hunt RDAP client (IANA
bootstrap, per-server limits, 429 retry, 24h cache, whois fallback) and ASN
attribution uses the existing RIPEstat helper.

Endpoints, verified against live documentation on 2026-11-29:
  Wayback CDX     https://web.archive.org/cdx/search/cdx (output=json, fl,
                  collapse=field:N, filter, limit), internetarchive/wayback
                  wayback-cdx-server/README.md
  Wayback replay  https://web.archive.org/web/<timestamp>/<original>, the
                  snapshot URL form on archive.org/help/wayback_api.php
  Microsoft       https://login.microsoftonline.com/<domain>/v2.0/.well-known/
                  openid-configuration, learn.microsoft.com v2-protocols-oidc;
                  the issuer carries the tenant GUID. Tenant ID only.

urlscan.io identifier search is not used: the only documented field for page text
(text.content) is a paid-plan field, and it could not be verified on this
instance's key. The Internet Archive documents no rate limit, but refused
connections after a burst during testing on 2026-11-29, so Wayback requests are
spaced host-wide (WAYBACK_MIN_INTERVAL, app/utils/host_gate.py) and skipped for
WAYBACK_BACKOFF_SECONDS after a refused connection.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from urllib.parse import quote

import dns.exception
import dns.resolver
import httpx

from app import config
from app.config import OPERATOR_CONTACT_UA
from app.utils.logsafe import tag
from app.utils.safe_fetch import SafeFetchError, safe_fetch
from app.version import VERSION

log = logging.getLogger("falconeye.counterparty")

UA = f"FalconEye/{VERSION} ({OPERATOR_CONTACT_UA}; counterparty check)"
CDX_URL = "https://web.archive.org/cdx/search/cdx"
WAYBACK_REPLAY = "https://web.archive.org/web/"
MS_OIDC = "https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration"
WAYBACK_MIN_INTERVAL = 3.0      # seconds between web.archive.org requests, host-wide
WAYBACK_BACKOFF_SECONDS = 600    # skip Wayback this long after it refused a connection

PAGE_MAX_BYTES = 2_000_000       # one HTML page
CDX_MAX_BYTES = 2_000_000        # one CDX response
OIDC_MAX_BYTES = 100_000
SITE_TIMEOUT = 12.0
CDX_TIMEOUT = 25.0
SNAPSHOT_TIMEOUT = 25.0
CANDIDATE_TIMEOUT = 8.0
DNS_TIMEOUT = 5.0
CDX_MONTH_LIMIT = 1200           # one row per month: a century of captures

_GUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_SCRIPT_RE = re.compile(r"<script\b(?![^>]*application/ld\+json)[^>]*>.*?</script\s*>", re.I | re.S)
_STYLE_RE = re.compile(r"<(style|svg|noscript)\b.*?</\1\s*>", re.I | re.S)


def slim_html(body: str) -> str:
    """Drop scripts (keeping JSON-LD), styles and inline SVG, and collapse space.

    Everything identity extraction reads (title, meta, JSON-LD, links, text)
    survives. Applied to every page at fetch time, so the live path and the
    recorded fixtures see exactly the same input.
    """
    body = _SCRIPT_RE.sub(" ", body or "")
    body = _STYLE_RE.sub(" ", body)
    return re.sub(r"\s+", " ", body)[:400_000]


class LiveSources:
    """The real network. One instance per check."""

    def __init__(self):
        self.calls = 0
        self._http = None

    async def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=15.0)
        return self._http

    async def aclose(self):
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    # ---- RDAP ----
    async def rdap(self, domain: str) -> dict:
        self.calls += 1
        from app.hunt import rdap as hunt_rdap
        try:
            parsed = await hunt_rdap.lookup(await self._client(), domain)
        except Exception as exc:  # noqa: BLE001
            log.info("counterparty rdap failed for %s: %s", tag(domain), type(exc).__name__)
            parsed = None
        if not parsed:
            return {"ok": False, "error": "no RDAP or whois answer"}
        return {"ok": True, "parsed": parsed}

    # ---- DNS ----
    async def dns(self, domain: str) -> dict:
        self.calls += 1
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, _dns_sync, domain)

    async def mail_auth(self, domain: str) -> dict:
        """SPF, DMARC and common DKIM selectors, through the Email Header helpers."""
        self.calls += 1
        from app.routers import email_header as eh
        spf, dmarc = await asyncio.gather(eh._lookup_spf(domain), eh._lookup_dmarc(domain))
        dkim = await asyncio.gather(*(eh._lookup_dkim_selector(domain, s) for s in DKIM_SELECTORS))
        return {"ok": True, "spf": spf, "dmarc": dmarc, "dkim": list(dkim)}

    # ---- Microsoft ----
    async def oidc(self, domain: str) -> dict:
        self.calls += 1
        url = MS_OIDC.format(domain=quote(domain, safe=".-"))
        try:
            r = await safe_fetch(url, headers={"User-Agent": UA, "Accept": "application/json"},
                                 timeout=10.0, max_bytes=OIDC_MAX_BYTES, max_redirects=0,
                                 allow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": type(exc).__name__}
        try:
            body = json.loads(r.get("body") or "{}")
        except ValueError:
            return {"ok": False, "status": r.get("status"), "error": "not JSON"}
        issuer = body.get("issuer") or ""
        m = _GUID_RE.search(issuer)
        if r.get("status") == 200 and m:
            return {"ok": True, "status": 200, "issuer": issuer, "tenant_id": m.group(0).lower(),
                    "tenant_region_scope": body.get("tenant_region_scope")}
        err = body.get("error_description") or ""
        code = re.search(r"AADSTS\d+", err)
        # AADSTS90002 is Microsoft's answer "no such tenant": a definitive answer.
        return {"ok": r.get("status") in (400, 404), "status": r.get("status"),
                "tenant_id": None, "error_code": code.group(0) if code else body.get("error")}

    # ---- Wayback ----
    async def _wayback_slot(self) -> str | None:
        """Wait for a host-wide Wayback slot. Returns an error string when the
        archive must not be called now, else None."""
        from app.utils import host_gate
        try:
            await host_gate.wait("wayback", WAYBACK_MIN_INTERVAL)
        except host_gate.GateBlocked:
            return "the Wayback Machine refused this server recently, so it was not queried"
        except host_gate.GateBusy:
            return "too many archive requests are queued; not queried"
        return None

    def _wayback_refused(self, exc: Exception) -> None:
        if "Could not connect" in str(exc):
            from app.utils import host_gate
            host_gate.block("wayback", WAYBACK_BACKOFF_SECONDS)

    async def _cdx(self, params: list) -> dict:
        self.calls += 1
        url = CDX_URL + "?" + "&".join(f"{k}={quote(str(v), safe=':,!.*')}" for k, v in params)
        busy = await self._wayback_slot()
        if busy:
            return {"ok": False, "error": busy, "request": url}
        try:
            r = await safe_fetch(url, headers={"User-Agent": UA}, timeout=CDX_TIMEOUT,
                                 max_bytes=CDX_MAX_BYTES)
        except Exception as exc:  # noqa: BLE001
            self._wayback_refused(exc)
            return {"ok": False, "error": type(exc).__name__, "request": url}
        if r.get("status") != 200:
            return {"ok": False, "status": r.get("status"), "request": url}
        try:
            rows = json.loads(r.get("body") or "[]")
        except ValueError:
            return {"ok": False, "error": "not JSON", "request": url}
        return {"ok": True, "rows": rows, "request": url}

    async def cdx_summary(self, domain: str) -> dict:
        """Request 1 of 2: which months have any capture, all statuses."""
        return await self._cdx([("url", domain), ("output", "json"),
                                ("fl", "timestamp,statuscode"), ("collapse", "timestamp:6"),
                                ("limit", CDX_MONTH_LIMIT)])

    async def cdx_listing(self, domain: str) -> dict:
        """Request 2 of 2: one HTML 200 capture per month, with its original URL,
        from which the earliest, latest and after-gap snapshots are chosen."""
        return await self._cdx([("url", domain), ("output", "json"),
                                ("fl", "timestamp,original,statuscode,mimetype"),
                                ("collapse", "timestamp:6"), ("filter", "statuscode:200"),
                                ("filter", "mimetype:text/html"), ("limit", CDX_MONTH_LIMIT)])

    async def snapshot(self, timestamp: str, original: str) -> dict:
        url = WAYBACK_REPLAY + f"{timestamp}/{original}"
        busy = await self._wayback_slot()
        if busy:
            return {"ok": False, "url": url, "error": busy}
        r = await self.fetch(url, scope="archive.org", timeout=SNAPSHOT_TIMEOUT)
        if not r.get("ok") and "Could not connect" in str(r.get("error", "")):
            from app.utils import host_gate
            host_gate.block("wayback", WAYBACK_BACKOFF_SECONDS)
        return r

    # ---- HTTP ----
    async def fetch(self, url: str, scope: str, timeout: float = SITE_TIMEOUT) -> dict:
        self.calls += 1
        try:
            r = await safe_fetch(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"},
                                 timeout=timeout, max_redirects=5, scope_registrable=scope,
                                 max_bytes=PAGE_MAX_BYTES)
        except SafeFetchError as exc:
            msg = str(exc)
            m = re.search(r"sent the fetch to (\S+), outside", msg)
            if m:
                return {"ok": True, "status": None, "left_scope_to": m.group(1).rstrip(","),
                        "url": url, "error": "redirect to another domain, not followed"}
            return {"ok": False, "url": url, "error": msg[:200]}
        except httpx.TimeoutException:
            return {"ok": False, "url": url, "error": "timeout"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "url": url, "error": type(exc).__name__}
        ctype = (r.get("headers") or {}).get("content-type", "")
        body = r.get("body") or ""
        if "html" not in ctype.lower() and not body.lstrip()[:200].lower().startswith(("<!doc", "<html")):
            body = ""
        return {"ok": True, "status": r.get("status"), "url": url, "url_final": r.get("url_final"),
                "redirect_chain": [{"url": h.get("url"), "status": h.get("status"),
                                    "location": h.get("location")}
                                   for h in (r.get("redirect_chain") or [])],
                "body": slim_html(body)}

    async def network(self, ip: str) -> dict:
        self.calls += 1
        from app.routers import domain_intel
        net = await domain_intel.fetch_network(await self._client(), ip)
        return {"ok": bool(net), **(net or {})}

    # ---- collision candidates ----
    async def permutations(self, domain: str, brand: str) -> list:
        from app.hunt import sources as hunt_sources
        return sorted(hunt_sources._permutations(domain, brand))

    async def resolve(self, host: str) -> dict:
        self.calls += 1
        from app.hunt import candidate
        try:
            r = await asyncio.wait_for(candidate.resolve(host), timeout=DNS_TIMEOUT * 2)
        except Exception:  # noqa: BLE001
            return {"resolves": False}
        return {"resolves": bool(r.get("resolves")), "ips": r.get("ips", [])[:4],
                "cname": r.get("cname", "")}



DKIM_SELECTORS = ("selector1", "selector2", "google", "default")


def _dns_sync(domain: str) -> dict:
    """MX, A, AAAA, TXT and NS, telling "no such record" (an answer) from a
    resolver failure (no answer). Only failures make the DNS source fail."""
    res = dns.resolver.Resolver()
    res.lifetime = DNS_TIMEOUT
    res.timeout = DNS_TIMEOUT
    out = {"ok": True, "nxdomain": False, "failed_types": [],
           "MX": [], "A": [], "AAAA": [], "TXT": [], "NS": []}
    for rt in ("MX", "A", "AAAA", "TXT", "NS"):
        try:
            ans = res.resolve(domain, rt)
        except dns.resolver.NXDOMAIN:
            out["nxdomain"] = True
            continue
        except (dns.resolver.NoAnswer, dns.resolver.NoMetaqueries):
            continue
        except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout):
            out["failed_types"].append(rt)
            continue
        except Exception:  # noqa: BLE001
            out["failed_types"].append(rt)
            continue
        for rd in ans:
            if rt == "MX":
                out["MX"].append([int(rd.preference), str(rd.exchange).rstrip(".").lower()])
            elif rt == "TXT":
                out["TXT"].append(b"".join(rd.strings).decode("utf-8", "replace"))
            else:
                out[rt].append(str(rd).rstrip(".").lower())
    if "MX" in out["failed_types"] and "A" in out["failed_types"]:
        out["ok"] = False
    out["MX"].sort()
    return out


# ---- recording and replay -------------------------------------------------

_METHODS = ("rdap", "dns", "mail_auth", "oidc", "cdx_summary", "cdx_listing", "snapshot",
            "fetch", "network", "permutations", "resolve")


def _key(name: str, args: tuple) -> str:
    return name + "|" + "|".join(str(a) for a in args)


class RecordingSources:
    """Wraps another sources object and keeps every answer, keyed by call."""

    def __init__(self, inner):
        self.inner = inner
        self.tape: dict = {}

    def __getattr__(self, name):
        if name not in _METHODS:
            return getattr(self.inner, name)
        fn = getattr(self.inner, name)

        async def wrapper(*args, **kwargs):
            result = await fn(*args, **kwargs)
            self.tape[_key(name, args)] = result
            return result
        return wrapper


class FixtureSources:
    """Replays a recorded tape. A call that was not recorded fails cleanly, the
    way a source that did not answer fails."""

    def __init__(self, tape: dict):
        self.tape = tape
        self.calls = 0

    def __getattr__(self, name):
        if name not in _METHODS:
            raise AttributeError(name)

        async def replay(*args, **kwargs):
            self.calls += 1
            key = _key(name, args)
            if key in self.tape:
                return self.tape[key]
            if name == "permutations":
                return []
            if name == "resolve":
                return {"resolves": False}
            return {"ok": False, "error": "not recorded"}
        return replay

    async def aclose(self):
        return None
