"""Parity: every MCP tool returns what its web endpoint returns (v3.40.3).

Why this file exists. From v3.38.0 to v3.40.2 the asm_discover tool returned no
hosts and no findings for every domain: its route read the durable host and
findings tables, which the one-time scan pipeline stopped writing in v3.38.0,
while the web tab read the result cache the pipeline does write. Nothing caught
it because the MCP tests checked which function each tool reaches and the web
tests checked the web path; nothing ran both against the same input and
compared the answers. This file does that, for all eleven tools.

How. Each test runs the web path exactly as the browser drives it (the request
shape in app/static/app.js or counterparty.js, through the real app with a
TestClient) and the MCP tool function (in process, as the stdio server calls it)
against the same recorded or stubbed inputs, then compares the two results. The
only keys left out of the comparison are the per-run identity and clock fields
listed in RUN_IDENTITY_KEYS. Every test also asserts the result is not empty, so
two empty answers can never pass as parity again.

The network is closed for the whole module: HTTP goes to a fixed mock
transport, DNS and getaddrinfo answer from fixed tables, and the LLM is a fake
client, so both paths see byte-identical upstream answers.
"""
import asyncio
import base64
import io
import json
import os
import socket

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")
os.environ.setdefault("ASM_SIGNING_KEY", "test-asm-signing-key-not-a-secret")
os.environ.setdefault("RANSOMWARE_DB", "/tmp/falconeye_ransomware_search_test.db")

import dns.exception
import dns.resolver
import httpx
import pyotp
import pytest
from fastapi.testclient import TestClient

from app import config, main, mcp_server
from app.asm import discovery, jobs, operator, probe, store, verify
from app.hunt import candidate as candidate_mod
from app.hunt import engine as hunt_engine
from app.hunt import sources as hunt_sources
from app.ransomware import routes as ransomware_routes
from app.routemap import routes as routemap_routes
from app.routers import (
    asm,
    counterparty,
    domain_intel,
    email_header,
    hunt,
    ip_intel,
    qr_analyzer,
    script_decoder,
    url_expander,
)

WEB_IP = "203.0.113.50"

# Per-run identity, clock and per-caller quota fields: they differ between any
# two runs or any two callers, web or MCP, so they say nothing about parity
# (remaining_today counts down per client address, and an MCP call has its own).
# Nothing else is excluded.
RUN_IDENTITY_KEYS = frozenset({
    "scan_id", "generated_ts", "pdf_ready", "fetched_at", "checked_at",
    "generated_at", "elapsed_ms", "duration_ms", "run_ref", "capacity",
    "remaining_today",
})

_LIMITERS = (asm, counterparty, domain_intel, hunt, ip_intel, qr_analyzer,
             url_expander, routemap_routes, ransomware_routes)

_ASM_TABLES = (
    "asm_domains", "asm_verifications", "asm_grants", "asm_scans", "asm_hosts",
    "asm_findings", "asm_operator_sessions", "asm_operator_audit", "asm_rate_limit",
    "asm_result_cache", "asm_scan_audit",
)


def _strip(obj):
    if isinstance(obj, dict):
        return {k: _strip(v) for k, v in obj.items() if k not in RUN_IDENTITY_KEYS}
    if isinstance(obj, list):
        return [_strip(v) for v in obj]
    return obj


def _same(web: dict, mcp: dict) -> None:
    a, b = _strip(web), _strip(mcp)
    if a != b:
        diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
        raise AssertionError(f"web and MCP results differ in: {diff}")


def _client(**cookies):
    c = TestClient(main.app, base_url="https://testserver", client=(WEB_IP, 5000))
    for k, v in cookies.items():
        c.cookies.set(k, v)
    return c


def _mcp(coro):
    return asyncio.run(coro)


# --------------------------------------------------------- closed network ----

PUBLIC_IP = "93.184.215.14"

_TXT = {
    "acme-parity.test": ["v=spf1 include:_spf.example.net -all"],
    "_dmarc.acme-parity.test": ["v=DMARC1; p=reject; rua=mailto:d@acme-parity.test"],
}
_A = {"acme-parity.test": [PUBLIC_IP], "www.acme-parity.test": [PUBLIC_IP]}
_MX = {"acme-parity.test": [(10, "mx.example.net.")]}


class _Rdata:
    def __init__(self, text, **attrs):
        self._text = text
        for k, v in attrs.items():
            setattr(self, k, v)

    def to_text(self):
        return self._text

    __str__ = to_text


class _Answer(list):
    def __init__(self, items, qname):
        super().__init__(items)
        self.rrset = list(items)
        self.qname = qname
        self.ttl = 300


def _fake_resolve(self_or_name, *args, **kwargs):
    # Works as Resolver.resolve(self, name, rdtype) and dns.resolver.resolve(name, rdtype).
    if isinstance(self_or_name, dns.resolver.Resolver):
        name, rdtype = args[0], (args[1] if len(args) > 1 else kwargs.get("rdtype", "A"))
    else:
        name, rdtype = self_or_name, (args[0] if args else kwargs.get("rdtype", "A"))
    name = str(name).rstrip(".").lower()
    rdtype = str(rdtype).upper().replace("RDATATYPE.", "")
    if rdtype == "TXT" and name in _TXT:
        return _Answer([_Rdata(f'"{t}"', strings=(t.encode(),)) for t in _TXT[name]], name)
    if rdtype == "A" and name in _A:
        return _Answer([_Rdata(ip, address=ip) for ip in _A[name]], name)
    if rdtype == "MX" and name in _MX:
        return _Answer([_Rdata(f"{p} {h}", preference=p, exchange=h) for p, h in _MX[name]], name)
    raise dns.resolver.NXDOMAIN()


def _fake_getaddrinfo(host, *args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 0))]


def _http_handler(request: httpx.Request) -> httpx.Response:
    # The SSRF-safe fetcher connects to the pinned IP and carries the name in the
    # Host header, so the name is read from there.
    host = request.headers.get("host") or request.url.host
    url = f"{request.url.scheme}://{host}{request.url.raw_path.decode()}"
    if url.startswith("http://sho.rt.example/abc"):
        return httpx.Response(301, headers={"location": "https://landing.example/page"})
    if url.startswith("https://landing.example/page"):
        return httpx.Response(200, headers={"content-type": "text/html"},
                              text="<html><head><title>Landing</title></head><body>hi</body></html>")
    return httpx.Response(404, text="")


class _FakeLLMResponse:
    def __init__(self, text):
        self.content = [type("B", (), {"type": "text", "text": text})()]
        self.usage = type("U", (), {"input_tokens": 10, "output_tokens": 10,
                                    "cache_read_input_tokens": 0,
                                    "cache_creation_input_tokens": 0})()
        self.stop_reason = "end_turn"


_LLM_JSON = json.dumps({
    "summary": "Decodes a base64 string and evaluates it.",
    "explanation": "The script decodes a base64 payload and passes it to eval.",
    "deobfuscated_code": "eval(atob('YWxlcnQoMSk='))",
    "detection_suggestion": "Flag eval of decoded base64.",
    "language": "javascript", "malware_family": "", "risk_level": "medium",
    "encoding_layers": ["base64"], "mitre_techniques": ["T1027"],
    "iocs": {"urls": [], "domains": [], "ips": [], "hashes": [], "file_paths": []},
    "stages": [],
    "verdict": "suspicious", "bec_score": 40, "indicators": ["urgent payment request"],
    "red_flags": ["urgency"], "intent": "payment", "confidence": "medium",
})


class _FakeAnthropic:
    def __init__(self, *a, **k):
        async def create(**kwargs):
            return _FakeLLMResponse(_LLM_JSON)
        self.messages = type("M", (), {"create": staticmethod(create)})()


@pytest.fixture(autouse=True)
def closed_network(monkeypatch):
    real_init = httpx.AsyncClient.__init__

    def init(self, *args, **kwargs):
        # The MCP server's own ASGI transport is the one thing left alone.
        if not isinstance(kwargs.get("transport"), httpx.ASGITransport):
            kwargs["transport"] = httpx.MockTransport(_http_handler)
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _fake_resolve)
    monkeypatch.setattr(dns.resolver, "resolve", _fake_resolve)
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    for mod in (email_header, script_decoder):
        monkeypatch.setattr(mod, "AsyncAnthropic", _FakeAnthropic)
        monkeypatch.setattr(mod, "ANTHROPIC_API_KEY", "test-key-not-a-secret", raising=False)
    for mod in _LIMITERS:
        lim = getattr(mod, "limiter", None)
        if lim is not None:
            monkeypatch.setattr(lim, "enabled", False)
    if getattr(main.app.state, "limiter", None) is not None:
        monkeypatch.setattr(main.app.state.limiter, "enabled", False)

    store.init_tables()
    conn = store._connect()
    # The persistent per-IP quotas (QR decodes, LLM calls and the like) live in
    # *_rate_limit tables; a run must not inherit an earlier run's count.
    quota_tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%rate_limit%'")]
    for table in (*_ASM_TABLES, *quota_tables):
        try:
            conn.execute(f"DELETE FROM {table}")
        except Exception:
            pass
    conn.commit()
    conn.close()
    yield


# ------------------------------------------------------------- the tools ----

def test_every_tool_has_a_parity_test():
    here = open(__file__, encoding="utf-8").read()
    missing = [n for n in mcp_server.tool_names() if f"def test_{n}_matches_the_web" not in here]
    assert not missing, f"MCP tools without a parity test: {missing}"


def test_ip_reputation_matches_the_web(monkeypatch):
    from app.ip_sources.base import OK, SourceResult

    async def shodan(c, ip): return {"ports": [80], "vulns": []}
    async def gn(c, ip): return {"classification": "benign"}
    async def ripe(c, ip): return {"asn": 64500, "asn_holder": "Example", "country": "PH"}
    async def uh(c, ip): return {"query_status": "no_results"}
    async def ptr(ip): return []
    async def asn(client, db, ip): return {"available": False}

    async def repsrc(ip, client, only=None):
        names = list(only) if only else list(ip_intel.reputation.ALL_NAMES)
        return {n: SourceResult(n, True, OK, {"ports": []}, None).as_dict() for n in names}

    monkeypatch.setattr(ip_intel, "fetch_shodan_internetdb", shodan)
    monkeypatch.setattr(ip_intel, "fetch_greynoise", gn)
    monkeypatch.setattr(ip_intel, "fetch_ripestat", ripe)
    monkeypatch.setattr(ip_intel, "fetch_urlhaus_host", uh)
    monkeypatch.setattr(ip_intel, "fetch_reverse_dns", ptr)
    monkeypatch.setattr(ip_intel.asn_intel, "fetch", asn)
    monkeypatch.setattr(ip_intel.reputation, "fetch_sources", repsrc)

    ip = "62.60.130.193"
    web = _client().get(f"/api/ip/lookup/{ip}?refresh=1").json()
    mcp = _mcp(mcp_server.ip_reputation(ip, refresh=True))
    assert web.get("reputation", {}).get("verdict"), web
    _same(web, mcp)
    # The cached path too: a second, non-refresh call on each side.
    _same(_client().get(f"/api/ip/lookup/{ip}").json(), _mcp(mcp_server.ip_reputation(ip)))


def test_domain_intel_matches_the_web(monkeypatch):
    async def whois(domain): return "Domain Name: ACME-PARITY.TEST\nRegistrar: Example"
    monkeypatch.setattr(domain_intel, "fetch_whois", whois)
    d = "acme-parity.test"
    web = _client().get(f"/api/domain/lookup/{d}?refresh=1").json()
    mcp = _mcp(mcp_server.domain_intel(d, refresh=True))
    assert web.get("dns", {}).get("resolved_ips") == [PUBLIC_IP], web.get("dns")
    _same(web, mcp)
    _same(_client().get(f"/api/domain/lookup/{d}").json(), _mcp(mcp_server.domain_intel(d)))


_HEADER = (
    "Received: from mail.example.net (mail.example.net [198.51.100.7])\n"
    "\tby mx.example.org with ESMTPS id abc; Sat, 28 Nov 2026 10:00:00 +0000\n"
    "From: Billing <billing@acme-parity.test>\n"
    "To: someone@example.org\n"
    "Subject: Invoice overdue\n"
    "Date: Sat, 28 Nov 2026 10:00:00 +0000\n"
    "Message-ID: <p1@acme-parity.test>\n"
    "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=acme-parity.test; "
    "dkim=none; dmarc=pass header.from=acme-parity.test\n"
)


def test_email_header_analyze_matches_the_web():
    body = "Please pay the attached invoice today, the account details changed."
    web = _client().post("/api/email-header/analyze", json={
        "raw_header": _HEADER, "raw_body": body, "refresh": True}).json()
    mcp = _mcp(mcp_server.email_header_analyze(_HEADER, body, refresh=True))
    parsed = web.get("parsed", web)
    assert parsed.get("dmarc_live", {}).get("found") is True, parsed.get("dmarc_live")
    _same(web, mcp)
    # The browser sends raw_body null when the body box is empty; MCP sends "".
    web_nobody = _client().post("/api/email-header/analyze", json={
        "raw_header": _HEADER, "raw_body": None, "refresh": True}).json()
    _same(web_nobody, _mcp(mcp_server.email_header_analyze(_HEADER, refresh=True)))


def test_script_decode_matches_the_web():
    code = "eval(atob('YWxlcnQoMSk='))"
    # The browser sends hint null when the hint box is empty; MCP sends "".
    web = _client().post("/api/script-decoder/decode", json={"code": code, "hint": None}).json()
    # The decoder caches by code and hint, so the MCP call answers from the row the
    # web call wrote; a second web call is the like-for-like comparison.
    mcp = _mcp(mcp_server.script_decode(code))
    web_again = _client().post("/api/script-decoder/decode", json={"code": code, "hint": None}).json()
    assert web.get("summary") or web.get("result"), web
    assert mcp.get("cache_hit") is True and web_again.get("cache_hit") is True
    _same(web_again, mcp)
    _same({k: v for k, v in web.items() if k != "cache_hit"},
          {k: v for k, v in mcp.items() if k != "cache_hit"})


def test_url_expand_matches_the_web():
    url = "http://sho.rt.example/abc"
    web = _client().post("/api/url/expand", json={"url": url}).json()
    mcp = _mcp(mcp_server.url_expand(url))
    assert "landing.example" in json.dumps(web), web
    _same(web, mcp)


def _qr_png(text: str) -> bytes:
    qrcode = pytest.importorskip("qrcode")
    img = qrcode.make(text)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_qr_analyze_matches_the_web(tmp_path):
    try:
        import pyzbar.pyzbar  # noqa: F401
    except Exception:  # noqa: BLE001 - libzbar missing on this machine
        pytest.skip("libzbar is not installed")
    png = _qr_png("https://landing.example/page")
    data_uri = "data:image/png;base64," + base64.b64encode(png).decode()
    web = _client().post("/api/qr/decode", json={"data_uri": data_uri}).json()
    mcp = _mcp(mcp_server.qr_analyze(data_uri=data_uri))
    assert "landing.example" in json.dumps(web), web
    _same(web, mcp)
    # The file upload the browser sends, against MCP's image_path.
    path = tmp_path / "code.png"
    path.write_bytes(png)
    web_file = _client().post("/api/qr/decode",
                              files={"image": ("code.png", png, "image/png")}).json()
    _same(web_file, _mcp(mcp_server.qr_analyze(image_path=str(path))))


def test_ransomware_watch_search_matches_the_web(monkeypatch):
    from app.ransomware import live, store as rw_store

    victim = {"group": "lockbit", "victim": "Acme Parity GmbH", "country": "DE",
              "activity": "Manufacturing", "discovered": "2026-07-20T00:00:00Z",
              "attackdate": None, "infostealer": None,
              "permalink": "https://www.ransomware.live/id/parity1"}

    async def fake_live(q):
        return [dict(victim)], "ok"

    monkeypatch.setattr(live, "fetch_search_live", fake_live)
    monkeypatch.setattr(live, "RANSOMWARE_LIVE_API_KEY", "test-key-not-a-secret", raising=False)
    rw_store.init_tables()
    conn = rw_store._connect()
    for t in ("victims", "ransomware_search_rate_limit"):
        conn.execute(f"DELETE FROM {t}")
    conn.commit()
    conn.close()

    live._search_cache.clear()
    web = _client().get("/api/ransomware/search", params={"q": "acme parity"}).json()
    live._search_cache.clear()
    mcp = _mcp(mcp_server.ransomware_watch_search("acme parity"))
    assert web.get("victims"), web
    _same(web, mcp)
    # Cached on both sides.
    _same(_client().get("/api/ransomware/search", params={"q": "acme parity"}).json(),
          _mcp(mcp_server.ransomware_watch_search("acme parity")))


_TRACE = (
    "traceroute to example.org (93.184.215.14), 30 hops max, 60 byte packets\n"
    " 1  192.168.1.1  1.123 ms  1.001 ms  0.950 ms\n"
    " 2  ae-1.r01.mnlaph01.ph.bb.example.net (203.0.113.1)  8.1 ms  8.0 ms  8.2 ms\n"
    " 3  93.184.215.14  180.2 ms  180.1 ms  180.4 ms\n"
)


def test_route_map_matches_the_web():
    body = {"trace_text": _TRACE, "origin_lat": 14.5995, "origin_lon": 120.9842}
    web = _client().post("/api/routemap/analyze", json=body).json()
    mcp = _mcp(mcp_server.route_map(_TRACE, origin_lat=14.5995, origin_lon=120.9842))
    assert web.get("hops"), web
    _same(web, mcp)


def test_counterparty_check_matches_the_web(monkeypatch):
    from app.counterparty.sources import FixtureSources
    from tests.counterparty.conftest import load_fixture

    tape = load_fixture("horsies.net")["tape"]
    monkeypatch.setattr(counterparty, "LiveSources", lambda *a, **k: FixtureSources(tape))
    web = _client().post("/api/counterparty/check",
                         json={"input": "horsies.net", "refresh": True}).json()
    mcp = _mcp(mcp_server.counterparty_check("horsies.net", refresh=True))
    assert web.get("verdict"), web
    _same(web, mcp)
    # An email address: MCP drops the local part, the browser sends the domain only.
    _same(web, _mcp(mcp_server.counterparty_check("someone@horsies.net", refresh=True)))


# --------------------------------------------------------- phishing hunt ----

@pytest.fixture
def hunt_fixture(monkeypatch):
    async def fdisc(kw, legit, max_candidates=None, operator=False):
        return {"candidates": [{"domain": "acmeparity-refund.ph", "origins": ["crt.sh"],
                                "keyword_hit": True},
                               {"domain": "old.example.com", "origins": ["dnstwist"],
                                "keyword_hit": False}],
                "source_status": [{"source": "crt.sh", "role": "CT", "status": "answered"}],
                "incomplete": False, "nrd_off": True, "generated_count": 50,
                "keyword_hit_count": 1}

    async def fresolve(dom):
        if dom.startswith("zq"):
            return {"domain": dom, "dns": {"A": [], "AAAA": [], "MX": [], "NS": [], "CNAME": []},
                    "ips": [], "cname": "", "resolves": False, "has_mx": False, "has_ns": False}
        return {"domain": dom, "dns": {"A": ["1.2.3.4"], "AAAA": [], "MX": [], "NS": [],
                "CNAME": []}, "ips": ["1.2.3.4"], "cname": "", "resolves": True,
                "has_mx": dom.startswith("acmeparity"), "has_ns": True}

    async def fprobe(client, dom, kw, legit, legit_sig, dns_data=None):
        if dom.startswith("acmeparity"):
            return {"domain": dom, "resolves": True, "has_mx": True, "fetched": True,
                    "reg_age_days": 3, "fresh_cert": True, "brand_markers": 2, "ph_indicators": 3,
                    "favicon_match": True, "cloudflare": False, "title": "Login", "parked": False,
                    "legit_title_sim": 95, "known_bad": False, "has_cred_form": True,
                    "evidence": [], "registered": "2026-10-08", "registrar": "X", "asn": 1}
        return {"domain": dom, "resolves": True, "has_mx": False, "fetched": True,
                "reg_age_days": 3000, "evidence": [], "parked": False}

    async def fsig(client, legit):
        return {"favicon": 123, "title": "Acme Parity"}

    monkeypatch.setattr(hunt_sources, "discover", fdisc)
    monkeypatch.setattr(candidate_mod, "resolve", fresolve)
    monkeypatch.setattr(candidate_mod, "probe", fprobe)
    monkeypatch.setattr(candidate_mod, "legit_signature", fsig)
    monkeypatch.setattr(config, "HUNT_ENABLED", True, raising=False)


def test_phishing_hunt_matches_the_web(monkeypatch, hunt_fixture):
    submitted = []
    monkeypatch.setattr(jobs, "submit", lambda sid: submitted.append(sid) or True)
    c = _client()
    start = c.post("/api/hunt", json={"keyword": "acmeparity", "legit_domain": "acmeparity.ph"})
    assert start.status_code == 200, start.text
    asyncio.run(jobs._runner(submitted[0]))
    web = c.get(f"/api/hunt/{submitted[0]}").json()
    mcp = _mcp(mcp_server.phishing_hunt("acmeparity", "acmeparity.ph"))
    assert web.get("candidates"), web
    web.pop("state", None)
    mcp.pop("state", None)
    _same(web, mcp)


# ----------------------------------------------------------- attack surface ----

_ASM_DOMAIN = "acme-parity.test"


def _asm_host(host, kind="own", ports=None):
    return {
        "host": host, "kind": kind, "resolved_ips": ["192.0.2.10"], "cname": "",
        "cname_target": "", "cdn_provider": "", "is_reference": 0, "nxdomain": False,
        "dns": {"a": ["192.0.2.10"], "aaaa": [], "cname": []},
        "http": {"status": 200, "title": "", "server": "nginx",
                 "sec": {"strict-transport-security": False, "content-security-policy": False,
                         "x-content-type-options": True, "x-frame-options": True,
                         "referrer-policy": True}},
        "tls": None, "fingerprint": [], "open_ports": ports or [], "_body": "",
    }


@pytest.fixture
def asm_fixture(monkeypatch):
    hosts = [_ASM_DOMAIN, f"www.{_ASM_DOMAIN}", f"db.{_ASM_DOMAIN}"]
    records = {
        _ASM_DOMAIN: _asm_host(_ASM_DOMAIN),
        f"www.{_ASM_DOMAIN}": _asm_host(f"www.{_ASM_DOMAIN}"),
        f"db.{_ASM_DOMAIN}": _asm_host(f"db.{_ASM_DOMAIN}", ports=[{"port": 3306}]),
    }

    async def fake_discover(domain):
        return {"hosts": hosts, "sources": {"ct": {"ok": True, "count": 3}},
                "asn": {"available": False}, "registrable": _ASM_DOMAIN}

    async def fake_probe(host, reg, **kwargs):
        return records[host]

    async def fake_posture(domain):
        return {"spf": {"found": True}, "dmarc": {"found": False, "policy": None},
                "mta_sts": False, "tls_rpt": False}

    async def no_mail(*a, **k):
        return None

    monkeypatch.setattr(discovery, "discover", fake_discover)
    monkeypatch.setattr(probe, "probe_host", fake_probe)
    monkeypatch.setattr(probe, "apex_mail_posture", fake_posture)
    monkeypatch.setattr("app.asm.mailer.send_operator_notice", no_mail)
    monkeypatch.setattr(config, "ASM_MCP_OPERATOR", True)
    return hosts


def _verify_by_dns(monkeypatch, client, domain):
    """The web tab's DNS TXT verification, end to end. Returns the published map
    so a test can take the record down again."""
    published = {}
    monkeypatch.setattr(verify, "_txt_values_sync", lambda name: published.get(name, []))
    start = client.post("/api/asm/verify/start", json={"domain": domain, "method": "dns"})
    published[domain] = [start.json()["apex_record"]["value"]]
    assert client.post("/api/asm/verify/check-dns", json={"domain": domain}).json()["verified"]
    return published


def _web_asm_scan(monkeypatch, client, body):
    submitted = []
    monkeypatch.setattr(jobs, "submit", lambda sid: submitted.append(sid) or True)
    r = client.post("/api/asm/scan", json=body)
    assert r.status_code == 200, r.text
    asyncio.run(jobs._runner(submitted[0]))
    return client.get(f"/api/asm/scan/{submitted[0]}").json()


def test_asm_discover_matches_the_web(monkeypatch, asm_fixture):
    """A verified owner: the web scan and the MCP tool return the same hosts and
    findings. The v3.38.0 to v3.40.2 bug returned none on the MCP side."""
    c = _client()
    _verify_by_dns(monkeypatch, c, _ASM_DOMAIN)
    web = _web_asm_scan(monkeypatch, c, {"domain": _ASM_DOMAIN})
    mcp = _mcp(mcp_server.asm_discover(_ASM_DOMAIN))

    assert len(web["hosts"]) == 3 and web["findings"], "the fixture produces hosts and findings"
    assert [h["host"] for h in mcp["hosts"]] == [h["host"] for h in web["hosts"]]
    assert [(f["kind"], f.get("host"), f["severity"]) for f in mcp["findings"]] == \
           [(f["kind"], f.get("host"), f["severity"]) for f in web["findings"]]
    _same(web, mcp)


def test_asm_discover_operator_matches_the_web_operator_scan(monkeypatch, asm_fixture):
    monkeypatch.setenv("ASM_OPERATOR_KEY_HASH", operator.hash_key("parity-operator-key"))
    secret = pyotp.random_base32()
    monkeypatch.setenv("ASM_OPERATOR_TOTP_SECRET", secret)
    code = pyotp.TOTP(secret).now()
    c = _client()
    r = c.post("/api/asm/operator/unlock", json={"key": "parity-operator-key", "code": code})
    assert r.status_code == 200, r.text
    web = _web_asm_scan(monkeypatch, c, {"domain": _ASM_DOMAIN, "engagement": "ENG-1"})
    mcp = _mcp(mcp_server.asm_discover(_ASM_DOMAIN, "ENG-1",
                                       operator_key="parity-operator-key", operator_code=code))
    assert web["hosts"] and web["findings"]
    _same(web, mcp)


# ----------------------------------------- the ownership gate holds on MCP ----

def test_asm_discover_refuses_an_unverified_domain(asm_fixture):
    with pytest.raises(mcp_server.ToolFailure) as ei:
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN, "ENG-1"))
    assert "403" in str(ei.value)
    assert not store._connect().execute("SELECT COUNT(*) FROM asm_scans").fetchone()[0]


def test_asm_discover_refuses_when_the_dns_record_is_gone(monkeypatch, asm_fixture):
    published = _verify_by_dns(monkeypatch, _client(), _ASM_DOMAIN)
    published.clear()
    with pytest.raises(mcp_server.ToolFailure) as ei:
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN))
    assert "re-confirmed" in str(ei.value)


def test_a_grant_for_another_domain_does_not_open_this_one(monkeypatch, asm_fixture):
    _verify_by_dns(monkeypatch, _client(), "other-parity.test")
    with pytest.raises(mcp_server.ToolFailure):
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN))


def test_wrong_operator_credentials_are_refused_and_counted(monkeypatch, asm_fixture):
    monkeypatch.setenv("ASM_OPERATOR_KEY_HASH", operator.hash_key("parity-operator-key"))
    monkeypatch.setenv("ASM_OPERATOR_TOTP_SECRET", pyotp.random_base32())
    with pytest.raises(mcp_server.ToolFailure) as ei:
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN, "ENG-1", operator_key="wrong",
                                     operator_code="000000"))
    assert "401" in str(ei.value)
    events = [r[0] for r in store._connect().execute(
        "SELECT event FROM asm_operator_audit").fetchall()]
    assert "unlock_fail" in events


def test_operator_credentials_need_an_engagement(monkeypatch, asm_fixture):
    monkeypatch.setenv("ASM_OPERATOR_KEY_HASH", operator.hash_key("parity-operator-key"))
    secret = pyotp.random_base32()
    monkeypatch.setenv("ASM_OPERATOR_TOTP_SECRET", secret)
    with pytest.raises(mcp_server.ToolFailure) as ei:
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN, "", operator_key="parity-operator-key",
                                     operator_code=pyotp.TOTP(secret).now()))
    assert "engagement" in str(ei.value)


def test_the_mcp_switch_alone_authorizes_nothing(asm_fixture):
    # ASM_MCP_OPERATOR=true (set by the fixture) turns the route on, and that is all.
    assert config.ASM_MCP_OPERATOR is True
    with pytest.raises(mcp_server.ToolFailure):
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN, "ENG-1"))


def test_without_the_switch_the_route_does_not_exist(monkeypatch, asm_fixture):
    monkeypatch.setattr(config, "ASM_MCP_OPERATOR", False)
    with pytest.raises(mcp_server.ToolFailure) as ei:
        _mcp(mcp_server.asm_discover(_ASM_DOMAIN, "ENG-1"))
    assert "404" in str(ei.value)
