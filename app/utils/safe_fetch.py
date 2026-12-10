"""
SSRF-safe HTTP fetcher for user-supplied URLs.

Threat model and the three bypass classes this closes:
  1. Encoding / IPv6 / metadata bypass: `is_private_ip` classifies the RESOLVED
     address against the IANA IPv4 and IPv6 special-purpose registries, row by
     row, in this file's own table (v3.41.0), so the answer no longer depends on
     the Python version's ipaddress tables. Every IPv6 form that carries an IPv4
     address (IPv4-mapped, IPv4-compatible, IPv4-translated, NAT64, 6to4, Teredo)
     is refused outright. `resolve_and_check` rejects the host if ANY resolved
     address is private.
  2. Redirect-chain bypass: `follow_redirects=False`; each hop's Location is parsed
     and the new URL is fully re-resolved-validated-pinned before it is fetched.
  3. DNS rebinding (TOCTOU), the v3.11.0 fix: we resolve the hostname ONCE, then
     open the HTTP connection to the VALIDATED IP address, never to the hostname.
     httpx is given an IP-literal URL (so it performs no second resolution), while
     the original hostname is preserved for the TLS SNI / certificate check
     (`extensions={"sni_hostname": host}`) and the HTTP Host header (vhost routing).
     A short-TTL domain can no longer rebind public->internal between check-time
     and connect-time, because there is no connect-time resolution to rebind.

Only call this for requests where the URL is attacker-controlled. Fixed-host API
calls (Shodan, RDAP, Telegram, etc.) may continue using httpx directly.

Bodies are streamed and capped (DEFAULT_MAX_BYTES): the size of a response is this
app's decision, not the target's. The rebuilt response carries decoded bytes, so its
content-encoding/content-length framing headers are dropped.

Reusable primitives for callers that run their own hop loop (e.g. url_expander):
`resolve_pinned(url)` -> PinnedConnection, and `pinned_request(client, method, url)`
which performs a single IP-pinned request. Do NOT introduce a second SSRF guard -
these are the single source of truth.
"""

import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse, urljoin

import httpx

ALLOWED_SCHEMES = {"http", "https"}

# Ceiling on a single response body. A target chooses its own response size, so
# without this an attacker-supplied URL pointed at a large file (or an endless
# stream) is a memory-exhaustion primitive on a 3-worker box. The default clears
# KIT_MAX_BUNDLE_BYTES (8 MB) so kit acquisition still applies its own cap to a
# fully-read bundle; callers that only need headers pass something much smaller.
DEFAULT_MAX_BYTES = 10_000_000

# The IANA special-purpose address registries, as this guard's own table
# (v3.41.0). Until v3.40.3 the guard leaned on the stdlib's is_private /
# is_reserved flags plus three explicit blocks, and those flags changed in Python
# 3.12.4 and 3.13: the same address got a different answer on different
# Pythons, and an older interpreter did not know 3fff::/20, 5f00::/16 or the
# deprecated 192.88.99.0/24 at all. Now every registry row is decided here.
#
# Source: https://www.iana.org/assignments/iana-ipv4-special-registry/ and
# https://www.iana.org/assignments/iana-ipv6-special-registry/, vendored in
# tests/fixtures/iana/ and checked row by row by tests/unit/test_ssrf_iana.py.
#
# Blocked: every row whose "Globally Reachable" is False, N/A or blank
# (deprecated), plus three additions the registries do not list as special:
# multicast (224.0.0.0/4, ff00::/8), the IPv4-compatible block ::/96 (RFC 4291,
# deprecated, an IPv4 address inside) and the IPv4-translated block
# ::ffff:0:0:0/96 (RFC 2765). The registry's own IPv4-mapped row ::ffff:0:0/96
# is blocked whole, as the registry says, rather than unwrapped. One override:
# the NAT64 well-known prefix 64:ff9b::/96 is globally reachable in the registry
# but stands for an IPv4 host behind a translator, so it is blocked.
_SPECIAL_BLOCKED = tuple(ipaddress.ip_network(n) for n in (
    # IPv4
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32",
    # IPv6
    "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "100::/64", "100:0:0:1::/64", "2001::/23", "2001::/32", "2001:2::/48", "2001:10::/28",
    "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
    "ff00::/8",
))

# Globally reachable rows inside a blocked row (the registry's "True" inside a
# "False"): the most specific row wins, as the registry intends.
_SPECIAL_REACHABLE = tuple(ipaddress.ip_network(n) for n in (
    "192.0.0.9/32", "192.0.0.10/32", "192.31.196.0/24", "192.52.193.0/24", "192.175.48.0/24",
    "2001:1::1/128", "2001:1::2/128", "2001:1::3/128", "2001:3::/32", "2001:4:112::/48",
    "2001:20::/28", "2001:30::/28", "2620:4f:8000::/48",
))


def _stdlib_flags(ip) -> bool:
    """What the running Python's ipaddress tables say. Consulted only for an
    address no registry row covers, so it can only ever make the guard stricter
    (unallocated IPv6 space is is_reserved), never decide a registry row."""
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified)


class SafeFetchError(Exception):
    """Raised when safe_fetch refuses or cannot complete a request."""


@dataclass
class PinnedConnection:
    """A validated target: the original hostname (for SNI + Host) plus the set of
    resolved public IPs the connection may be pinned to."""
    scheme: str
    host: str          # original hostname, used for TLS SNI, cert check, Host header
    port: int
    ips: list[str]     # validated public IP strings (all passed is_private_ip == False)


def is_private_ip(addr: str) -> bool:
    """Return True if *addr* should be blocked: anything the IANA special-purpose
    registries do not mark globally reachable, multicast, and every IPv6 form
    that carries an IPv4 address. Unparseable input is blocked (fail closed)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True

    blocked = [n for n in _SPECIAL_BLOCKED if n.version == ip.version and ip in n]
    reachable = [n for n in _SPECIAL_REACHABLE if n.version == ip.version and ip in n]
    if blocked or reachable:
        most_blocked = max((n.prefixlen for n in blocked), default=-1)
        most_reachable = max((n.prefixlen for n in reachable), default=-1)
        return most_blocked >= most_reachable
    return _stdlib_flags(ip)


def resolve_and_check(host: str) -> list[str]:
    """Resolve *host* and raise SafeFetchError if any returned address is private.

    Returns the list of validated public IP strings on success. This is the ONE
    resolution: the returned IPs are what callers must pin the connection to.
    """
    try:
        results = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SafeFetchError(f"Could not resolve hostname: {host}") from exc

    addrs: list[str] = []
    seen: set[str] = set()
    for result in results:
        addr = result[4][0]
        # Strip any IPv6 scope id (e.g. fe80::1%en0) before classification/pinning.
        addr = addr.split("%", 1)[0]
        if is_private_ip(addr):
            raise SafeFetchError("hostname resolves to a private or reserved address")
        if addr not in seen:
            seen.add(addr)
            addrs.append(addr)

    if not addrs:
        raise SafeFetchError(f"No addresses returned for hostname: {host}")

    return addrs


def resolve_pinned(url: str) -> PinnedConnection:
    """Validate scheme/host and resolve *url* to a set of validated public IPs.

    Raises SafeFetchError (fail closed) on a disallowed scheme, embedded userinfo,
    a missing hostname, an unresolvable host, or any resolved private/reserved IP.
    """
    parsed = urlparse(url)

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise SafeFetchError(f"Scheme {parsed.scheme!r} is not allowed")

    # Embedded credentials (http://user:pass@host/) are an SSRF-obfuscation vector.
    if parsed.username or parsed.password:
        raise SafeFetchError("URL userinfo (user:pass@) is not allowed")

    host = parsed.hostname
    if not host:
        raise SafeFetchError("URL has no hostname")

    ips = resolve_and_check(host)  # single resolution; raises on any private IP
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return PinnedConnection(scheme=parsed.scheme, host=host, port=port, ips=ips)


def _host_header(conn: PinnedConnection) -> str:
    default_port = 443 if conn.scheme == "https" else 80
    return conn.host if conn.port == default_port else f"{conn.host}:{conn.port}"


def _ip_url(url: str, conn: PinnedConnection, ip: str) -> str:
    """Rebuild *url* with its authority replaced by the pinned IP:port, preserving
    path/params/query/fragment and dropping any userinfo."""
    parsed = urlparse(url)
    hostpart = f"[{ip}]" if ":" in ip else ip
    return parsed._replace(netloc=f"{hostpart}:{conn.port}").geturl()


async def _read_capped(response: httpx.Response, max_bytes: int) -> httpx.Response:
    """Read a streamed *response* into memory, stopping at *max_bytes*.

    Returns an equivalent non-streaming Response so callers keep using `.text`,
    `.content` and `.json()` unchanged. Raises SafeFetchError if the body exceeds
    the cap, truncating instead would hand the caller a half-body it cannot tell
    apart from a complete one.
    """
    body = bytearray()
    try:
        async for chunk in response.aiter_bytes():
            body.extend(chunk)
            if len(body) > max_bytes:
                raise SafeFetchError(
                    f"Response body exceeds the {max_bytes} byte cap"
                )
    finally:
        await response.aclose()

    # aiter_bytes yields DECODED bytes. Carrying the original content-encoding /
    # content-length onto the rebuilt response makes httpx try to gunzip an
    # already-gunzipped body (DecodingError on every gzip'd target, which is most
    # of them). Drop the framing headers and let httpx recompute the length.
    headers = httpx.Headers(response.headers)
    for framing in ("content-encoding", "content-length", "transfer-encoding"):
        if framing in headers:
            del headers[framing]

    return httpx.Response(
        status_code=response.status_code,
        headers=headers,
        content=bytes(body),
        request=response.request,
    )


async def pinned_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: Optional[dict] = None,
    conn: Optional[PinnedConnection] = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    content: Optional[bytes] = None,
) -> httpx.Response:
    """Perform ONE request pinned to a validated IP (no redirect handling).

    Connects to a resolved+validated IP (never re-resolving the hostname), while
    preserving the original hostname for TLS SNI/cert verification and the Host
    header. Tries each validated IP in turn on a connection-level failure. The
    caller is responsible for redirect handling (and must re-call per hop so every
    hop is validated). Pass *conn* to reuse a resolution already done by the caller
    (so the same IP backs both a TLS probe and this fetch).

    The body is streamed and capped at *max_bytes*, so the size of the response is
    the caller's decision rather than the target's.
    """
    if conn is None:
        conn = resolve_pinned(url)

    req_headers = {k: v for k, v in (headers or {}).items() if k.lower() != "host"}
    req_headers["Host"] = _host_header(conn)

    last_exc: Optional[Exception] = None
    for ip in conn.ips:
        ip_url = _ip_url(url, conn, ip)
        request = client.build_request(
            method,
            ip_url,
            headers=req_headers,
            content=content,
            extensions={"sni_hostname": conn.host},
        )
        try:
            response = await client.send(request, stream=True, follow_redirects=False)
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last_exc = exc
            continue
        return await _read_capped(response, max_bytes)
    raise SafeFetchError(
        f"Could not connect to any validated address for {conn.host}: {last_exc}"
    )


async def safe_fetch(
    url: str,
    method: str = "GET",
    headers: Optional[dict] = None,
    timeout: float = 15.0,
    max_redirects: int = 3,
    allow_redirects: bool = True,
    scope_registrable: str = "",
    max_bytes: int = DEFAULT_MAX_BYTES,
    content: Optional[bytes] = None,
) -> dict:
    """Fetch *url* safely, resolving+validating+IP-pinning every hop.

    Returns a dict with keys: status, headers, body, content, url_final,
    redirect_chain. `content` is the raw bytes, `body` the decoded text.
    `content` (the argument) is an optional request body, for a POST.
    `url_final` is the hostname-based URL of the final hop (NOT the internal
    IP-pinned URL), so callers that display or parse it (e.g. RDAP RIR
    attribution) see the real host.

    `redirect_chain` is one entry per redirect hop that was followed, each with
    hop, url, status, location and server. It is informational only: it records
    where a target sent the fetch. Callers must not derive a lookup target from
    it. A cloaking kit controls the Location header, so treating it as the
    subject of the case points the whole pipeline at whatever host the kit
    names. See app.scanner.scope.

    `scope_registrable` confines the WHOLE fetch, redirects included, to one
    registrable domain. Without it a target can bounce any request off its own
    domain mid-fetch: an asset fetch that follows a 302 returns somebody else's
    content under the asset's name, and it lands in the report as that asset.
    That is how an impersonated brand's homepage ended up in a copyable
    indicator block as a kit bundle hash. Checking the URL before the request is
    not enough; the hop has to be checked too.

    Raises SafeFetchError on any policy violation or if max_redirects is exceeded.
    """
    current_url = url
    redirect_chain: list = []

    async with httpx.AsyncClient(
        follow_redirects=False,
        verify=True,
        timeout=timeout,
    ) as client:
        for hop in range(max_redirects + 1):
            # resolve_pinned raises SafeFetchError (fail closed) on any violation.
            conn = resolve_pinned(current_url)
            response = await pinned_request(
                client, method, current_url, headers=headers, conn=conn,
                max_bytes=max_bytes, content=content,
            )

            if allow_redirects and response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location", "").strip()
                if not location:
                    raise SafeFetchError("Redirect response missing Location header")

                next_url = urljoin(current_url, location)

                if scope_registrable:
                    # Imported lazily: this is the only place the transport
                    # needs to know about case scope, and a module-level import
                    # would put a scanner dependency in a generic utility.
                    from app.scanner.scope import in_scope

                    next_host = urlparse(next_url).hostname or ""
                    if not in_scope(next_host, scope_registrable):
                        raise SafeFetchError(
                            f"redirect left the case domain: {current_url} sent "
                            f"the fetch to {next_host or 'an empty host'}, "
                            f"outside {scope_registrable}"
                        )

                if hop == max_redirects:
                    raise SafeFetchError(f"Exceeded maximum redirects ({max_redirects})")

                redirect_chain.append({
                    "hop": hop,
                    "url": current_url,
                    "status": response.status_code,
                    "location": location,
                    "server": response.headers.get("server", ""),
                })

                # 303 mandates GET for the subsequent request.
                if response.status_code == 303:
                    method = "GET"

                current_url = next_url
                continue

            return {
                "status": response.status_code,
                "headers": dict(response.headers),
                "body": response.text,
                # The raw bytes, for binary replies (an RFC 3161 token). v3.40.0.
                "content": getattr(response, "content", b""),
                "url_final": current_url,
                "redirect_chain": redirect_chain,
            }

    raise SafeFetchError(f"Exceeded maximum redirects ({max_redirects})")
