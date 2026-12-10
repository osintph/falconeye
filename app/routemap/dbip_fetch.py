"""
Download and check the DB-IP Lite databases (v3.42.0).

    python -m app.routemap.dbip_fetch

Run by provision.sh, upgrade.sh and falconeye-dbip.timer (the 3rd of each
month). For each of City and ASN it tries this month's file, then last month's
(DB-IP publishes on the 1st), skips the download when that month is already
installed, and installs a new file only after every check below passes. A file
that fails a check is deleted and the file already installed stays in use, so a
bad month never replaces a good one.

THE CHECKS
----------
DB-IP shows an MD5 and a SHA1 only on its HTML download page, with no file to
fetch them from and no word on whether they cover the .gz or the unpacked
file, so they are not used. Instead:

  1. HTTPS to download.db-ip.com only; a redirect is followed only to https
     on db-ip.com, at most three times.
  2. Size ceilings: MAX_PACKED_BYTES downloaded, MAX_UNPACKED_BYTES unpacked
     (December 2026: City 59.5 MB packed, about 120 MB unpacked; ASN 5.3 MB),
     so a misbehaving server or a gzip bomb cannot fill the disk.
  3. The gzip stream must be complete: a truncated file or a bad CRC fails.
  4. The file must open as a MaxMind DB whose database_type is DB-IP's own
     (DBIP-City-Lite, or DBIP-ASN-Lite with or without a suffix).
  5. Its build date must be within ROUTEMAP_DBIP_MAX_AGE_DAYS (75) and not in
     the future.
  6. Known addresses must give the known answer (KNOWN below): countries only
     for City, because DB-IP moves anycast resolvers between cities.

Exit status: 0 when both kinds have a usable file afterwards (new or already
installed), 1 otherwise, so the timer's unit shows failed and upgrade.sh warns.
Licence: CC BY 4.0, "IP Geolocation by DB-IP" (https://db-ip.com).
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import fcntl
import gzip
import logging
import os
import sys
import zlib
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from app.config import (OPERATOR_CONTACT_UA, ROUTEMAP_DBIP_DIR, ROUTEMAP_DBIP_ENABLED,
                        ROUTEMAP_DBIP_MAX_AGE_DAYS)
from app.routemap.dbip import FILE_RE, KINDS, installed

log = logging.getLogger("falconeye.routemap.dbip_fetch")

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
ALLOWED_HOST_SUFFIX = "db-ip.com"
MAX_REDIRECTS = 3
TIMEOUT = httpx.Timeout(30.0, read=120.0)
MAX_PACKED_BYTES = 250_000_000
MAX_UNPACKED_BYTES = 500_000_000
CHUNK = 1 << 20
KEEP = 2                       # newest files kept per kind: this month and the last
USER_AGENT = f"FalconEye ({OPERATOR_CONTACT_UA}; DB-IP Lite monthly download)"
DATABASE_TYPE = {"city": "DBIP-City-Lite", "asn": "DBIP-ASN-Lite"}
# Addresses whose answer has not changed in DB-IP for years. City: country.
# ASN: AS number. Checked against the 2026-10 and 2026-12 files.
KNOWN = {
    "city": {"8.8.8.8": "US", "1.1.1.1": "AU"},
    "asn": {"8.8.8.8": 15169, "1.1.1.1": 13335},
}


class CheckFailed(Exception):
    """A download or a file that must not be installed. The message says why."""


def months(now: _dt.datetime) -> list[str]:
    """This month and the one before, newest first: ["2026-12", "2026-11"]."""
    first = now.replace(day=1)
    prev = (first - _dt.timedelta(days=1)).replace(day=1)
    return [first.strftime("%Y-%m"), prev.strftime("%Y-%m")]


def _allowed(url: str) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and (host == ALLOWED_HOST_SUFFIX
                                        or host.endswith("." + ALLOWED_HOST_SUFFIX))


def download(client: httpx.Client, url: str, dest: Path) -> int:
    """Stream *url* to *dest*; returns bytes written. 404 raises FileNotFoundError."""
    for _ in range(MAX_REDIRECTS + 1):
        if not _allowed(url):
            raise CheckFailed(f"refused to fetch {url}: only https on {ALLOWED_HOST_SUFFIX}")
        with client.stream("GET", url) as response:
            if response.status_code in (301, 302, 303, 307, 308):
                url = str(response.url.join(response.headers.get("location", "")))
                continue
            if response.status_code == 404:
                raise FileNotFoundError(url)
            if response.status_code != 200:
                raise CheckFailed(f"{url} answered HTTP {response.status_code}")
            declared = response.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > MAX_PACKED_BYTES:
                raise CheckFailed(f"{url} is {int(declared):,} bytes, over the {MAX_PACKED_BYTES:,} ceiling")
            written = 0
            with open(dest, "wb") as out:
                for chunk in response.iter_bytes(CHUNK):
                    written += len(chunk)
                    if written > MAX_PACKED_BYTES:
                        raise CheckFailed(f"download passed the {MAX_PACKED_BYTES:,} byte ceiling")
                    out.write(chunk)
            return written
    raise CheckFailed(f"more than {MAX_REDIRECTS} redirects")


def gunzip(packed: Path, dest: Path) -> int:
    """Unpack *packed* to *dest*, whole or not at all; returns bytes written."""
    written = 0
    try:
        with gzip.open(packed, "rb") as src, open(dest, "wb") as out:
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_UNPACKED_BYTES:
                    raise CheckFailed(f"unpacked size passed the {MAX_UNPACKED_BYTES:,} byte ceiling")
                out.write(chunk)
    except (EOFError, gzip.BadGzipFile, zlib.error, OSError) as exc:
        if isinstance(exc, CheckFailed):
            raise
        raise CheckFailed(f"the gzip file is incomplete or damaged ({type(exc).__name__})") from exc
    if written == 0:
        raise CheckFailed("the gzip file unpacked to nothing")
    return written


def verify(path: Path, kind: str, now: _dt.datetime,
           max_age_days: int = ROUTEMAP_DBIP_MAX_AGE_DAYS) -> str:
    """Raise CheckFailed unless *path* is a current DB-IP *kind* file. Returns
    its build date (YYYY-MM-DD)."""
    try:
        import maxminddb
        db = maxminddb.open_database(str(path))
    except Exception as exc:  # noqa: BLE001
        raise CheckFailed(f"not a readable MaxMind DB file ({type(exc).__name__})") from exc
    try:
        meta = db.metadata()
        dtype = str(meta.database_type or "")
        if not dtype.startswith(DATABASE_TYPE[kind]):
            raise CheckFailed(f"database type is {dtype[:60]!r}, expected {DATABASE_TYPE[kind]}")
        built = _dt.datetime.fromtimestamp(int(meta.build_epoch), _dt.timezone.utc)
        age = (now - built).days
        if age > max_age_days:
            raise CheckFailed(f"built {built:%Y-%m-%d}, {age} days ago, over the {max_age_days} day limit")
        if built - now > _dt.timedelta(days=2):
            raise CheckFailed(f"build date {built:%Y-%m-%d} is in the future")
        for addr, want in KNOWN[kind].items():
            try:
                rec = db.get(addr) or {}
            except Exception as exc:  # noqa: BLE001
                raise CheckFailed(f"lookup of {addr} failed ({type(exc).__name__})") from exc
            got = ((rec.get("country") or {}).get("iso_code") if kind == "city"
                   else rec.get("autonomous_system_number"))
            if got != want:
                raise CheckFailed(f"{addr} gave {got!r}, expected {want!r}")
        return built.strftime("%Y-%m-%d")
    finally:
        db.close()


def prune(where: Path, kind: str, keep: int = KEEP) -> list[Path]:
    """Delete all but the newest *keep* files of *kind*; returns what was deleted."""
    gone = []
    for _, path in installed(kind, where)[keep:]:
        with contextlib.suppress(OSError):
            path.unlink()
            gone.append(path)
    return gone


def _say(message: str) -> None:
    print(message, flush=True)


def ensure(kind: str, client: httpx.Client, where: Path, now: _dt.datetime) -> bool:
    """Make sure a current *kind* file is installed. True when a usable file exists."""
    have = installed(kind, where)
    newest = have[0][0] if have else None
    for month in months(now):
        if newest and newest >= month:
            _say(f"{kind}: {newest} is installed and current")
            return True
        url = URL.format(kind=kind, month=month)
        packed = where / f".dbip-{kind}-lite-{month}.mmdb.gz.part"
        unpacked = where / f".dbip-{kind}-lite-{month}.mmdb.part"
        try:
            size = download(client, url, packed)
            unpacked_size = gunzip(packed, unpacked)
            built = verify(unpacked, kind, now)
            final = where / f"dbip-{kind}-lite-{month}.mmdb"
            os.chmod(unpacked, 0o644)
            os.replace(unpacked, final)
            _say(f"{kind}: installed {final.name} ({size:,} bytes packed, {unpacked_size:,} unpacked, built {built})")
            for old in prune(where, kind):
                _say(f"{kind}: removed {old.name}")
            return True
        except FileNotFoundError:
            _say(f"{kind}: {month} is not published yet")
            continue
        except CheckFailed as exc:
            _say(f"{kind}: {month} refused: {exc}")
            break
        except httpx.HTTPError as exc:
            _say(f"{kind}: {month} download failed ({type(exc).__name__})")
            break
        finally:
            for tmp in (packed, unpacked):
                with contextlib.suppress(OSError):
                    tmp.unlink()
    if have:
        _say(f"{kind}: keeping {have[0][1].name}")
        return True
    _say(f"{kind}: no usable file; IP database placements fall back to RIPEstat")
    return False


def run(client: httpx.Client | None = None, where: Path | None = None,
        now: _dt.datetime | None = None) -> int:
    if not ROUTEMAP_DBIP_ENABLED:
        _say("ROUTEMAP_DBIP_ENABLED=false: nothing to do")
        return 0
    where = Path(where or ROUTEMAP_DBIP_DIR)
    now = now or _dt.datetime.now(_dt.timezone.utc)
    where.mkdir(parents=True, exist_ok=True)
    own_client = client is None
    client = client or httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                                    headers={"User-Agent": USER_AGENT})
    try:
        with open(where / ".dbip-fetch.lock", "w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                _say("another DB-IP download is running; leaving it to finish")
                return 0
            ok = [ensure(kind, client, where, now) for kind in KINDS]
    finally:
        if own_client:
            client.close()
    return 0 if all(ok) else 1


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    return run()


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["CheckFailed", "FILE_RE", "KNOWN", "download", "ensure", "gunzip", "months",
           "prune", "run", "verify"]
