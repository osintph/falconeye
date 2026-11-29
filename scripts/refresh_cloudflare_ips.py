#!/usr/bin/env python3
"""Refresh Cloudflare's edge ranges for nginx and the app (v3.40.2).

Run daily as root by falconeye-cf-ips.timer, and once by provision.sh and
upgrade.sh. One list feeds both consumers:

  1. Fetch https://api.cloudflare.com/client/v4/ips (public, no key).
  2. Validate it: both families present, every entry a public CIDR no broader
     than /8 (IPv4) or /12 (IPv6), and at least 75% as many ranges as the last
     good list. Anything else is rejected and the last good list is kept.
  3. Write the list the app trusts (cloudflare-ips.txt next to the database).
  4. Render /etc/nginx/snippets/cloudflare-origin-allow.conf from the same list.
     If it changed: back up the old file, write the new one, run "nginx -t",
     restore the backup if the test fails, and reload nginx only if it passes.

It never touches a firewall, SSH or Cloudflare settings. CLOUDFLARE_IPS_REFRESH=false
in .env (a deployment not behind Cloudflare that keeps its own ranges in the
snippet) makes it do nothing. Exit status: 0 done
(changed or not), 2 download rejected (last good list kept), 3 nginx -t failed
(old snippet restored).
"""
import argparse
import json
import logging
import os
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.utils import cloudflare_ips as C  # noqa: E402

log = logging.getLogger("refresh-cloudflare-ips")


def fetch(url: str, timeout: float = 20.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "FalconEye-cf-ips/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https URL
        if r.status != 200:
            raise ValueError(f"HTTP {r.status}")
        return json.loads(r.read(1_000_000))


def from_api(doc: dict) -> tuple[list, list, str]:
    if not isinstance(doc, dict) or doc.get("success") is not True:
        raise ValueError("the API did not report success")
    res = doc.get("result") or {}
    return res.get("ipv4_cidrs"), res.get("ipv6_cidrs"), str(res.get("etag", ""))[:64]


def _write_atomic(path: str, text: str, mode: int = 0o644) -> None:
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".cf-ips.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def last_good(list_file: str) -> tuple[list, list]:
    text = _read(list_file)
    if text:
        try:
            return C.validate(*C.parse_list_text(text))
        except ValueError as exc:
            log.warning("existing list %s is invalid (%s), using the built-in seed", list_file, exc)
    return C.validate(list(C.CLOUDFLARE_IPV4), list(C.CLOUDFLARE_IPV6))


def install_snippet(snippet: str, text: str, nginx: str, reload_cmd: list | None) -> int:
    old = _read(snippet)
    if old == text:
        log.info("nginx snippet %s unchanged", snippet)
        return 0
    backup = snippet + ".bak"
    if old is not None:
        _write_atomic(backup, old)
    _write_atomic(snippet, text)
    test = subprocess.run([nginx, "-t"], capture_output=True, text=True)
    if test.returncode != 0:
        if old is not None:
            _write_atomic(snippet, old)
        else:
            os.remove(snippet)
        log.error("nginx -t failed with the new snippet, old one restored: %s",
                  (test.stderr or test.stdout).strip()[-400:])
        return 3
    log.info("nginx snippet %s updated", snippet)
    if reload_cmd:
        r = subprocess.run(reload_cmd, capture_output=True, text=True)
        if r.returncode != 0:
            log.error("nginx reload failed: %s", (r.stderr or r.stdout).strip()[-300:])
            return 3
        log.info("nginx reloaded")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default=C.API_URL)
    ap.add_argument("--from-file", help="read the API answer from a file instead of the network (tests)")
    ap.add_argument("--list-file", default=None, help="default: cloudflare-ips.txt next to the database")
    ap.add_argument("--snippet", default="/etc/nginx/snippets/cloudflare-origin-allow.conf")
    ap.add_argument("--no-snippet", action="store_true", help="write the app list only")
    ap.add_argument("--nginx", default="nginx")
    ap.add_argument("--no-reload", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    if os.environ.get("CLOUDFLARE_IPS_REFRESH", "true").split("#")[0].strip().strip("'\"").lower() == "false":
        log.info("CLOUDFLARE_IPS_REFRESH=false: not fetching, not touching the nginx snippet")
        return 0

    list_file = args.list_file or C.list_path()
    prev4, prev6 = last_good(list_file)
    status = 0
    try:
        doc = json.loads(_read(args.from_file) or "null") if args.from_file else fetch(args.url)
        v4, v6, etag = from_api(doc)
        v4, v6 = C.validate(v4, v6, previous_total=len(prev4) + len(prev6))
    except Exception as exc:  # noqa: BLE001 - every failure keeps the last good list
        log.warning("download rejected (%s): kept the last good list, %d IPv4 + %d IPv6 ranges",
                    str(exc)[:200] or type(exc).__name__, len(prev4), len(prev6))
        v4, v6, etag, status = prev4, prev6, "", 2

    if status == 0:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        header = (f"Cloudflare edge ranges, written by scripts/refresh_cloudflare_ips.py\n"
                  f"source {args.url}, fetched {stamp}, etag {etag or 'none'}\n"
                  f"{len(v4)} IPv4 + {len(v6)} IPv6")
        old_text = _read(list_file)
        if old_text is None or C.parse_list_text(old_text) != (v4, v6):
            os.makedirs(os.path.dirname(list_file) or ".", exist_ok=True)
            _write_atomic(list_file, C.render_list(v4, v6, header))
            log.info("list %s written: %d IPv4 + %d IPv6 (was %d + %d)", list_file, len(v4), len(v6),
                     len(prev4), len(prev6))
        else:
            log.info("list %s unchanged: %d IPv4 + %d IPv6", list_file, len(v4), len(v6))

    if not args.no_snippet and os.path.isdir(os.path.dirname(args.snippet)):
        reload_cmd = None if args.no_reload else ["systemctl", "try-reload-or-restart", "nginx"]
        rc = install_snippet(args.snippet, C.render_snippet(v4, v6), args.nginx, reload_cmd)
        status = status or rc
    return status


if __name__ == "__main__":
    sys.exit(main())
