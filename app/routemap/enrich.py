"""
What a located route says beyond its places (v3.42.0), from the engine's own
functions and the offline DB-IP ASN file. Nothing here contacts the network.

Added to every Route Map result (analyze, Atlas, upload, and so the MCP tool,
the JSON export and the Case File pin):

  hops[].asn, as_org, as_network   DB-IP Lite ASN (routemap_engine.osint.enrich_offline);
                                   as_network is the database range, not the BGP prefix
  hops[].rtt_floor_ms              the lowest RTT the placement allows: distance / 100 km per ms
  as_path                          routemap_engine.osint.as_path
  countries                        routemap_engine.osint.jurisdictions
  loss                             routemap_engine.geo.loss_verdict
  anycast                          the engine's own sentence for a hop it placed as anycast
  databases                        {"city": "2026-12" | None, "asn": "2026-12" | None}
  attribution                      the DB-IP and GeoNames credits, when a DB-IP file was used
  sources                          what placed this route, for the Case File pin

No sentence is composed here: the wording is the engine's. Values that come
from a database file are bounded and typed before they leave the server; the
page escapes every one again where it shows them.
"""
from __future__ import annotations

import ipaddress
import logging
import re

from routemap_engine import geo as _geo
from routemap_engine import osint

from app.routemap import dbip

log = logging.getLogger("falconeye.routemap.enrich")

MAX_ORG = 200
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean_org(value) -> str:
    return _CONTROL.sub(" ", str(value or ""))[:MAX_ORG].strip()


def _clean_network(value) -> str | None:
    try:
        return str(ipaddress.ip_network(str(value), strict=False))
    except ValueError:
        return None


def _asns(body: dict) -> None:
    reader = dbip.reader("asn")
    if reader is None:
        return
    try:
        osint.enrich_offline(body, reader)
    except Exception as exc:  # noqa: BLE001 - ASNs are extra; the route stands without them
        log.warning("event=routemap_asn_failed error=%s", type(exc).__name__)
    for hop in body.get("hops") or []:
        if "asn" not in hop:
            continue
        try:
            hop["asn"] = int(hop["asn"])
        except (TypeError, ValueError):
            for k in ("asn", "as_org", "as_network", "asn_source"):
                hop.pop(k, None)
            continue
        hop["as_org"] = _clean_org(hop.get("as_org"))
        hop["as_network"] = _clean_network(hop.get("as_network"))


def _anycast(hops: list[dict]) -> str | None:
    answered = [h for h in hops if h.get("min_rtt_ms") is not None]
    if answered and answered[-1].get("source") == _geo.SOURCE_ANYCAST:
        return answered[-1].get("reason") or None
    return None


def _sources(body: dict, databases: dict) -> list[str]:
    used = {h.get("source") for h in body.get("hops") or []}
    providers = {h.get("ip_provider") for h in body.get("hops") or []}
    out = []
    if _geo.SOURCE_HOIHO in used:
        out.append("CAIDA Hoiho (router hostnames)")
    if _geo.SOURCE_SITE_CODE in used:
        out.append("Carrier site codes")
    if databases.get("city"):
        out.append(f"DB-IP Lite City {databases['city']}")
    if databases.get("asn"):
        out.append(f"DB-IP Lite ASN {databases['asn']}")
    if "ripestat" in providers:
        out.append("RIPEstat (IP geolocation)")
    return out


def enrich(body: dict) -> dict:
    """Add the v3.42.0 fields to a ``Route.to_dict()`` answer, in place. Never raises."""
    hops = body.get("hops") or []
    try:
        _asns(body)
        for hop in hops:
            d = hop.get("distance_km")
            hop["rtt_floor_ms"] = (round(d / _geo.KM_PER_MS_ROUND_TRIP, 1)
                                   if isinstance(d, (int, float)) else None)
        body["as_path"] = [{"asn": p["asn"], "org": _clean_org(p.get("org")), "hops": p["hops"]}
                           for p in osint.as_path(body)]
        body["countries"] = osint.jurisdictions(body)
        body["loss"] = _geo.loss_verdict(hops)
        body["anycast"] = _anycast(hops)
    except Exception as exc:  # noqa: BLE001 - the placed route is the answer; this is extra
        log.warning("event=routemap_enrich_failed error=%s", type(exc).__name__)
        body.setdefault("as_path", [])
        body.setdefault("countries", [])
        body.setdefault("loss", None)
        body.setdefault("anycast", None)
    databases = dbip.status()
    body["databases"] = databases
    body["attribution"] = dbip.attribution() if any(databases.values()) else []
    body["sources"] = _sources(body, databases)
    return body
