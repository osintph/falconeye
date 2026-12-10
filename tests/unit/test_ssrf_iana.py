"""The SSRF guard follows the IANA special-purpose registries, on every Python.

app.utils.safe_fetch.is_private_ip is the one answer to "may a user-supplied URL
reach this address". Until v3.40.3 it was the stdlib's is_private / is_reserved
flags plus three explicit blocks, and those flags changed in Python 3.12.4 and
3.13, so the answer depended on the interpreter: 192.88.99.0/24 (the deprecated
6to4 relay block) was allowed everywhere, and an interpreter older than those
tables also allowed 3fff::/20 and 5f00::/16.

Every row of the registries is checked here, not a few examples. They are
vendored in tests/fixtures/iana/ as IANA publishes them (CSV, retrieved
2026-10-10 from https://www.iana.org/assignments/iana-ipv4-special-registry/ and
https://www.iana.org/assignments/iana-ipv6-special-registry/). For each row the
first, middle and last address must get the answer of the most specific row
containing it. "N/A" (Teredo, 6to4: another host's address inside) and a blank
(deprecated blocks) count as not reachable.
"""
import csv
import ipaddress
import pathlib
import socket

import pytest

from app.utils import safe_fetch
from app.utils.safe_fetch import SafeFetchError, is_private_ip

IANA = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "iana"

# The guard's choices on top of the registries, each explained in safe_fetch.py.
OVERRIDES = {"64:ff9b::/96": False}                  # NAT64: an IPv4 host inside
ADDITIONS = [("224.0.0.0/4", False), ("ff00::/8", False),      # multicast
             ("::/96", False),                                   # IPv4-compatible
             ("::ffff:0:0:0/96", False)]                         # IPv4-translated
CONTROLS = [("8.8.8.0/24", True), ("1.1.1.0/24", True), ("194.232.104.0/24", True),
            ("2a00:1450::/32", True), ("2001:4860::/32", True), ("2a02:2e0::/32", True)]


def _registry_rows():
    rows = []
    for name in ("iana-ipv4-special-registry-1.csv", "iana-ipv6-special-registry-1.csv"):
        with open(IANA / name, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                reachable = row["Globally Reachable"].split("[")[0].strip() == "True"
                for block in row["Address Block"].split("[")[0].split(","):
                    block = block.strip()
                    rows.append((block, OVERRIDES.get(block, reachable)))
    return rows


ROWS = _registry_rows()
NETS = [(ipaddress.ip_network(b), r) for b, r in ROWS + ADDITIONS + CONTROLS]


def _reachable(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    best = max((n for n in NETS if n[0].version == ip.version and ip in n[0]),
               key=lambda n: n[0].prefixlen)
    return best[1]


def _samples(block: str) -> list[str]:
    net = ipaddress.ip_network(block)
    first, last = int(net.network_address), int(net.broadcast_address)
    return sorted({str(ipaddress.ip_address(v)) for v in (first, first + (last - first) // 2, last)})


SAMPLES = sorted({a for b, _ in ROWS + ADDITIONS + CONTROLS for a in _samples(b)})


def test_the_registries_are_vendored_whole():
    blocks = {b for b, _ in ROWS}
    assert len(ROWS) >= 50
    assert {"100.64.0.0/10", "198.18.0.0/15", "192.88.99.0/24", "3fff::/20", "5f00::/16",
            "::ffff:0:0/96", "2002::/16", "2001::/32"} <= blocks


@pytest.mark.parametrize("addr", SAMPLES)
def test_every_registry_row_is_followed(addr):
    assert is_private_ip(addr) is (not _reachable(addr)), addr


@pytest.mark.parametrize("addr", SAMPLES)
def test_the_table_decides_every_row_whatever_the_python(addr, monkeypatch):
    """The stdlib flags are only a stricter fallback for addresses no row covers.
    With them switched off every row must still get its registry answer, which is
    what makes the guard the same on 3.11, 3.12.3, 3.12.4+ and 3.13."""
    monkeypatch.setattr(safe_fetch, "_stdlib_flags", lambda ip: False)
    assert is_private_ip(addr) is (not _reachable(addr)), addr


BLOCKED = [
    # CGNAT, RFC 6598
    "100.64.0.0", "100.64.0.1", "100.100.100.200", "100.127.255.255",
    # benchmarking, RFC 2544
    "198.18.0.0", "198.18.0.1", "198.19.255.255",
    # deprecated 6to4 relay anycast, RFC 7526 (allowed by every earlier guard)
    "192.88.99.0", "192.88.99.1", "192.88.99.2", "192.88.99.255",
    # IPv6 documentation, RFC 9637, and SRv6 SIDs, RFC 9602
    "3fff::", "3fff::1", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
    "5f00::", "5f00::1", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    # IPv4-mapped: blocked whole, whatever the IPv4 address inside
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1",
    "::ffff:198.18.0.1", "::ffff:8.8.8.8", "::ffff:7f00:1",
    # IPv4-compatible (deprecated, RFC 4291)
    "::127.0.0.1", "::10.0.0.1", "::169.254.169.254", "::100.64.0.1", "::8.8.8.8", "::7f00:1",
    # IPv4-translated (RFC 2765), NAT64, 6to4, Teredo
    "::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8", "64:ff9b::7f00:1", "64:ff9b::808:808",
    "64:ff9b:1::1", "2002:7f00:1::", "2002:808:808::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    # the classics stay blocked
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
    "255.255.255.255", "224.0.0.1", "240.0.0.1", "::1", "::", "fe80::1", "fc00::1", "fd00::1",
    "ff02::1", "2001:db8::1",
    # unparseable fails closed
    "not-an-ip", "", "999.1.1.1", "fe80::1%en0",
]

ALLOWED = ["8.8.8.8", "1.1.1.1", "141.95.207.211", "2a00:1450:4001::1", "2001:4860:4860::8888",
           "192.0.0.9", "192.31.196.1", "192.175.48.1", "2001:1::1", "2001:20::1", "2620:4f:8000::1"]


@pytest.mark.parametrize("addr", BLOCKED)
def test_blocked(addr):
    assert is_private_ip(addr) is True, addr


@pytest.mark.parametrize("addr", ALLOWED)
def test_allowed(addr):
    assert is_private_ip(addr) is False, addr


def _fake_resolver(monkeypatch, *addresses):
    def getaddrinfo(host, port, *args, **kwargs):
        out = []
        for addr in addresses:
            family = socket.AF_INET6 if ":" in addr else socket.AF_INET
            sockaddr = (addr, port or 0, 0, 0) if family == socket.AF_INET6 else (addr, port or 0)
            out.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return out
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo", getaddrinfo)


NAMED = ["100.64.1.1", "198.18.0.10", "192.88.99.1", "3fff::1", "5f00::1",
         "::ffff:127.0.0.1", "::ffff:8.8.8.8", "::127.0.0.1", "::8.8.8.8", "64:ff9b::7f00:1"]


@pytest.mark.parametrize("addr", NAMED)
def test_a_dns_name_that_resolves_there_is_refused(addr, monkeypatch):
    _fake_resolver(monkeypatch, addr)
    with pytest.raises(SafeFetchError):
        safe_fetch.resolve_and_check("rebind.attacker.example")
    with pytest.raises(SafeFetchError):
        safe_fetch.resolve_pinned("https://rebind.attacker.example/path")


@pytest.mark.parametrize("addr", NAMED)
def test_one_bad_address_among_good_ones_refuses_the_name(addr, monkeypatch):
    _fake_resolver(monkeypatch, "8.8.8.8", "2a00:1450:4001::1", addr)
    with pytest.raises(SafeFetchError):
        safe_fetch.resolve_and_check("mixed.attacker.example")


def test_a_public_name_still_resolves(monkeypatch):
    _fake_resolver(monkeypatch, "141.95.207.211", "2001:41d0::1")
    assert safe_fetch.resolve_and_check("proof.ovh.net") == ["141.95.207.211", "2001:41d0::1"]
