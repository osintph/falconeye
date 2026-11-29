"""
Cloudflare edge IP ranges, used to decide whether ``CF-Connecting-IP`` can be trusted.

Why this exists: every per-IP rate limit keys on :func:`app.utils.client_ip.get_client_ip`.
If that function trusted ``CF-Connecting-IP`` unconditionally, an attacker who can reach
the origin directly (i.e. around Cloudflare) would get a fresh rate-limit counter per
header value simply by rotating it, defeating every limit on the paid LLM endpoints.
The nginx allowlist in ``nginx/falconeye.conf`` is the first line of defence; this list
is the second, inside the application, so the limits hold even if that allowlist is
removed or the origin is exposed on another port.

The TCP peer the app sees IS a Cloudflare edge address in production: nginx proxies to
127.0.0.1:8000 and uvicorn's ProxyHeadersMiddleware (enabled by default, trusting the
loopback proxy) rewrites ``scope["client"]`` to the right-most untrusted X-Forwarded-For
entry, which nginx sets from ``$remote_addr``. Gunicorn's access log confirms it:
requests arrive as ``172.70.x.x:0``, not ``127.0.0.1``.

ONE SOURCE OF TRUTH (v3.40.2). The tuples below are the seed: the published lists
from https://www.cloudflare.com/ips/ as of the release. On a server, the daily
falconeye-cf-ips.timer runs scripts/refresh_cloudflare_ips.py, which fetches
https://api.cloudflare.com/client/v4/ips, validates it, and writes the live list to
``cloudflare-ips.txt`` next to the database (/opt/falconeye/data/ in production).
The same run renders /etc/nginx/snippets/cloudflare-origin-allow.conf from that list,
with ``nginx -t`` before any reload. This module reads the live list (re-checked at
most once a minute) and falls back to the seed when it is missing or invalid, so the
app and nginx always trust the same ranges. A download that fails, or a list that is
empty, malformed or much shorter than the last good one, is rejected and the last
good list is kept. nginx/snippets/cloudflare-origin-allow.conf in the repository is
render_snippet() of the seed, and tests/unit/test_cloudflare_refresh.py fails if not.

``TRUSTED_PROXY_CIDRS`` (comma-separated, unset by default) adds extra networks whose
``CF-Connecting-IP`` header is trusted. It exists for deployments where the app sees the
reverse proxy's own address instead of the edge address (e.g. proxy headers disabled).
Leave it unset unless that is actually the case, every CIDR added to it is a network
that can set the rate-limit key to anything it likes.
"""
import ipaddress
import logging
import os
import time

from app.utils.env import getenv_clean

log = logging.getLogger(__name__)

# https://www.cloudflare.com/ips-v4
CLOUDFLARE_IPV4 = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

# https://www.cloudflare.com/ips-v6
CLOUDFLARE_IPV6 = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)


def _parse_networks(cidrs) -> list:
    nets = []
    for cidr in cidrs:
        cidr = cidr.strip()
        if not cidr:
            continue
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            log.warning("Ignoring unparseable trusted-proxy CIDR: %r", cidr)
    return nets


_SEED_NETWORKS = _parse_networks(CLOUDFLARE_IPV4 + CLOUDFLARE_IPV6)

API_URL = "https://api.cloudflare.com/client/v4/ips"
LIST_NAME = "cloudflare-ips.txt"
# A new list shorter than this share of the last good one is treated as a bad
# download, not as Cloudflare withdrawing most of its network.
MIN_SHARE_OF_PREVIOUS = 0.75
# Broader than this is not an edge range, it is a mistake (0.0.0.0/0, ::/0).
MIN_PREFIX = {4: 8, 6: 12}


def validate(v4, v6, previous_total: int | None = None) -> tuple[list, list]:
    """Return (v4, v6) as sorted CIDR strings, or raise ValueError with the reason."""
    out = {4: [], 6: []}
    for fam, items in ((4, v4), (6, v6)):
        if not isinstance(items, (list, tuple)) or not items:
            raise ValueError(f"no IPv{fam} ranges")
        for raw in items:
            try:
                net = ipaddress.ip_network(str(raw).strip(), strict=True)
            except ValueError:
                raise ValueError(f"malformed IPv{fam} range: {str(raw)[:60]!r}") from None
            if net.version != fam:
                raise ValueError(f"{net} is not IPv{fam}")
            if net.prefixlen < MIN_PREFIX[fam]:
                raise ValueError(f"{net} is broader than /{MIN_PREFIX[fam]}")
            if not net.is_global:
                raise ValueError(f"{net} is not a public range")
            out[fam].append(str(net))
    total = len(out[4]) + len(out[6])
    if previous_total and total < previous_total * MIN_SHARE_OF_PREVIOUS:
        raise ValueError(f"only {total} ranges against {previous_total} in the last good list")
    return sorted(set(out[4])), sorted(set(out[6]))


def parse_list_text(text: str) -> tuple[list, list]:
    """The list file: comments, then one CIDR per line."""
    v4, v6 = [], []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            (v6 if ":" in line else v4).append(line)
    return v4, v6


def render_list(v4, v6, header: str) -> str:
    lines = [f"# {h}" for h in header.splitlines()] + list(v4) + list(v6)
    return "\n".join(lines) + "\n"


SNIPPET_HEAD = """\
# Cloudflare origin lock: refuse any connection that did not come through the
# Cloudflare edge.
#
# WHAT IT DOES
# Allows only Cloudflare's published edge ranges and denies everything else, so
# the origin cannot be reached directly on its public IP. This is the first of
# two defences behind the per-IP rate limits: the second lives in the
# application (app/utils/cloudflare_ips.py) and holds even if this file is
# removed. See "Rate limiting" and "Origin protection" in README.md.
#
# IF YOU ARE NOT BEHIND CLOUDFLARE
# Remove the include line from nginx/falconeye.conf, or replace the ranges below
# with your own load balancer / VPC CIDRs. Leaving this file in place on a
# deployment that is not fronted by Cloudflare will deny every request, because
# no client will ever match. See "Deploying without Cloudflare" in
# docs/deploy-runbook.md before you change it.
#
# KEEPING IT IN STEP (v3.40.2)
# On a server this file is GENERATED. falconeye-cf-ips.timer runs
# scripts/refresh_cloudflare_ips.py daily: it fetches Cloudflare's published
# ranges (https://api.cloudflare.com/client/v4/ips), keeps the last good list if
# the download fails or looks wrong, writes the list the application trusts
# (cloudflare-ips.txt next to the database) and renders this file from the same
# list, running "nginx -t" before any reload. Edits here are overwritten. The
# copy in the repository is the seed list in app/utils/cloudflare_ips.py.
"""


def render_snippet(v4, v6) -> str:
    out = [SNIPPET_HEAD, "# IPv4 (https://www.cloudflare.com/ips-v4)"]
    out += [f"allow {c};" for c in sorted(v4)]
    out += ["", "# IPv6 (https://www.cloudflare.com/ips-v6)",
            "# Inert unless the server block also has an IPv6 listener, and harmless if not.",
            "# Present so that adding \"listen [::]:443 ssl;\" does not silently lock out every",
            "# IPv6 visitor at the moment it starts working."]
    out += [f"allow {c};" for c in sorted(v6)]
    out += ["", "deny all;"]
    return "\n".join(out) + "\n"


def list_path() -> str:
    """The live list: next to the database (/opt/falconeye/data/ in production)."""
    from app.config import DB_PATH
    return os.path.join(os.path.dirname(DB_PATH), LIST_NAME)


_live = {"checked": 0.0, "mtime": None, "nets": None}
_RECHECK_SECONDS = 60


def cloudflare_networks() -> list:
    """The live list when it is present and valid, else the seed."""
    now = time.monotonic()
    if _live["nets"] is not None and now - _live["checked"] < _RECHECK_SECONDS:
        return _live["nets"]
    _live["checked"] = now
    path = list_path()
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        _live.update(mtime=None, nets=_SEED_NETWORKS)
        return _SEED_NETWORKS
    if mtime == _live["mtime"] and _live["nets"] is not None:
        return _live["nets"]
    try:
        with open(path, encoding="utf-8") as fh:
            v4, v6 = validate(*parse_list_text(fh.read()))
        nets = _parse_networks(v4 + v6)
    except (OSError, ValueError) as exc:
        log.warning("Cloudflare list %s rejected (%s); using the built-in ranges", path, exc)
        nets = _SEED_NETWORKS
    _live.update(mtime=mtime, nets=nets)
    return nets

# Operator-supplied extras. Read once at import: this is systemd EnvironmentFile
# config, which cannot change without a restart.
_EXTRA_TRUSTED_NETWORKS = _parse_networks(
    getenv_clean("TRUSTED_PROXY_CIDRS").split(",")
)



def _in_networks(addr: str, networks) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip())
    except (ValueError, AttributeError):
        return False
    # An IPv4-mapped IPv6 peer (::ffff:104.16.1.1) is the same host as its IPv4 form.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in net for net in networks if ip.version == net.version)


def is_cloudflare_ip(addr: str) -> bool:
    """Return True if *addr* is inside a published Cloudflare edge range."""
    return _in_networks(addr, cloudflare_networks())


def is_trusted_proxy(addr: str) -> bool:
    """Return True if *addr* may set ``CF-Connecting-IP`` on our behalf.

    That means a Cloudflare edge address, or one of the operator-configured
    ``TRUSTED_PROXY_CIDRS`` networks.
    """
    return _in_networks(addr, cloudflare_networks() + _EXTRA_TRUSTED_NETWORKS)
