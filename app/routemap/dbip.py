"""
The DB-IP Lite databases this instance places hops with (v3.42.0).

Two files, both CC BY 4.0 (https://db-ip.com/db/lite.php), in ROUTEMAP_DBIP_DIR:

  dbip-city-lite-YYYY-MM.mmdb   address -> city, country, coordinates
  dbip-asn-lite-YYYY-MM.mmdb    address -> AS number, AS organisation

They are downloaded and checked by app/routemap/dbip_fetch.py (provision.sh,
upgrade.sh and the monthly falconeye-dbip.timer), never by a request. This
module only opens what is there, with the engine's own readers
(``routemap_engine.offline``), and notices when the timer has installed a newer
month: the next trace opens it, with no restart.

A missing, unreadable or damaged file is never an error for a trace. The City
file missing means every public hop address goes to RIPEstat, as it did up to
v3.41.0; the ASN file missing means hops have no AS number.

Attribution, required by the licence and shown wherever a result is: "IP
Geolocation by DB-IP" linking to https://db-ip.com. DB-IP's terms
(https://db-ip.com/tos.php) say part of the data comes from GeoNames under
CC BY 3.0, so GeoNames is credited next to it.
"""
from __future__ import annotations

import logging
import os
import re
import threading
from pathlib import Path

from app.config import ROUTEMAP_DBIP_DIR, ROUTEMAP_DBIP_ENABLED

log = logging.getLogger("falconeye.routemap.dbip")

KINDS = ("city", "asn")
FILE_RE = re.compile(r"^dbip-(city|asn)-lite-(\d{4}-(?:0[1-9]|1[0-2]))\.mmdb$")
LICENCE = "CC BY 4.0"
ATTRIBUTION_URL = "https://db-ip.com"
GEONAMES_URL = "https://www.geonames.org"
ATTRIBUTION = f"IP Geolocation by DB-IP ({ATTRIBUTION_URL}), {LICENCE}"
GEONAMES_ATTRIBUTION = f"Includes data from GeoNames ({GEONAMES_URL}), CC BY 3.0"
LABEL = {"city": "DB-IP Lite City", "asn": "DB-IP Lite ASN"}

_lock = threading.Lock()
# kind -> {"path": str, "reader": object} for the file currently open
_open: dict[str, dict] = {}
# kind -> (path, mtime) of a file that failed to open, so it is not retried on
# every trace; a new file (or a new mtime) is tried again.
_failed: dict[str, tuple[str, float]] = {}


def directory() -> Path:
    return Path(ROUTEMAP_DBIP_DIR)


def installed(kind: str, where: Path | None = None) -> list[tuple[str, Path]]:
    """[(month, path)] of the *kind* files in the directory, newest first."""
    where = where or directory()
    found = []
    try:
        entries = list(os.scandir(where))
    except OSError:
        return []
    for entry in entries:
        m = FILE_RE.match(entry.name)
        if m and m.group(1) == kind and entry.is_file():
            found.append((m.group(2), Path(entry.path)))
    return sorted(found, reverse=True)


def _reader_class(kind: str):
    from routemap_engine import offline
    return offline.OfflineCity if kind == "city" else offline.OfflineAsn


def reader(kind: str):
    """The engine reader for the newest *kind* file, or None. Never raises."""
    if not ROUTEMAP_DBIP_ENABLED:
        return None
    files = installed(kind)
    if not files:
        return None
    month, path = files[0]
    with _lock:
        current = _open.get(kind)
        if current and current["path"] == str(path):
            return current["reader"]
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return current["reader"] if current else None
        if _failed.get(kind) == (str(path), mtime):
            return current["reader"] if current else None
        try:
            opened = _reader_class(kind)(path)
        except Exception as exc:  # noqa: BLE001 - a bad file is "no file", never a failed trace
            _failed[kind] = (str(path), mtime)
            log.warning("event=routemap_dbip_open_failed kind=%s month=%s error=%s",
                        kind, month, type(exc).__name__)
            return current["reader"] if current else None
        _open[kind] = {"path": str(path), "reader": opened, "month": month}
        log.info("event=routemap_dbip_opened kind=%s month=%s", kind, month)
        return opened


def month_of(kind: str) -> str | None:
    """The month of the file in use for *kind* (opening it if need be), or None."""
    current = reader(kind)
    entry = _open.get(kind)
    return entry["month"] if current is not None and entry and entry["reader"] is current else None


def status() -> dict:
    """{"city": "2026-12" | None, "asn": "2026-12" | None} for the files in use."""
    return {kind: month_of(kind) for kind in KINDS}


def attribution() -> list[str]:
    return [ATTRIBUTION, GEONAMES_ATTRIBUTION]


def _reset_for_tests() -> None:
    with _lock:
        _open.clear()
        _failed.clear()
