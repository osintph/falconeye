"""Counterparty Check engine: run the sources, build the cards, decide.

check(domain, sources, now) is the whole pipeline and is what the router, the
MCP tool and the fixture tests all call. It never receives anything but a
registrable domain (inputs.parse_input has already dropped any local part).
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from datetime import datetime, timezone

from app.counterparty import identity as ident
from app.counterparty import verdict as V
from app.counterparty.sources import DKIM_SELECTORS
from app.utils.logsafe import tag

log = logging.getLogger("falconeye.counterparty")

COLLISION_CANDIDATE_CAP = 50      # brief: permutations capped at 50
COLLISION_FETCH_CONCURRENCY = 6
COLLISION_RESOLVE_CONCURRENCY = 12
SNAPSHOTS_MAX = 3

# Labels a locale or legal-form suffix is stripped from to get the brand label:
# topnotchconstructionph -> topnotchconstruction.
_VARIANT_TLDS = ("com", "net", "org", "ph", "com.ph", "net.ph", "org.ph", "co", "biz", "info",
                 "online", "site", "store", "shop")

# Site builders and hosts whose names appear in footers of millions of unrelated
# sites. A legal name containing one is generic infrastructure, never an identifier.
_GENERIC_NAME_TOKENS = ("wix", "squarespace", "wordpress", "godaddy", "shopify", "weebly",
                        "hostinger", "cloudflare", "google", "microsoft", "automattic", "jimdo",
                        "webflow", "elementor", "namecheap", "bluehost", "siteground", "facebook",
                        "meta platforms", "apple", "amazon")

_MATCH_LABELS = {"legal_name": "legal name", "phone": "phone number", "address": "street address",
                 "licence": "licence number"}


brand_label = ident.brand_label  # one definition, in identity.py (v3.40.1)


def _variants(domain: str) -> list:
    """The brand label and the raw label on common TLDs, nearest first."""
    label = domain.split(".", 1)[0]
    brand = brand_label(domain)
    out = []
    for lab in dict.fromkeys((brand, label, brand.replace("-", ""), brand + "ph", brand + "-ph")):
        for tld in _VARIANT_TLDS:
            host = f"{lab}.{tld}"
            if host != domain and host not in out:
                out.append(host)
    return out


def _mail_provider(mx: list) -> str:
    hosts = [h for _, h in mx]
    if not hosts:
        return "none"
    if any(h.endswith(".mail.protection.outlook.com") for h in hosts):
        return "Microsoft 365"
    if any(h.endswith(("aspmx.l.google.com", ".googlemail.com", "smtp.google.com"))
           or h in ("aspmx.l.google.com", "smtp.google.com") for h in hosts):
        return "Google Workspace"
    return "other"


_NETORG_RE = re.compile(r"^NETORGFT\d+\.onmicrosoft\.com$", re.I)
_ONMS_RE = re.compile(r"^[a-z0-9-]+\.onmicrosoft\.com$", re.I)
_MSVERIFY_RE = re.compile(r"^MS=ms\d+$", re.I)


def _markers(txts: list) -> list:
    """Markers in public DNS, reported as what the record says."""
    out = []
    for t in txts:
        s = t.strip()
        if _NETORG_RE.match(s):
            out.append({"record": f"TXT {s}", "meaning": "A NETORGFT...onmicrosoft.com name. This "
                        "is the tenant name format GoDaddy uses for the Microsoft 365 tenants it "
                        "provisions, so it indicates a GoDaddy-provisioned tenant."})
        elif _ONMS_RE.match(s):
            out.append({"record": f"TXT {s}",
                        "meaning": "A Microsoft 365 tenant name (onmicrosoft.com) published in DNS."})
        elif _MSVERIFY_RE.match(s):
            out.append({"record": f"TXT {s}",
                        "meaning": "A Microsoft 365 domain verification record."})
    return out


def _months(rows: list) -> list:
    """Sorted unique YYYYMM from CDX rows (the first row is the field header)."""
    out = set()
    for r in rows[1:] if rows and isinstance(rows[0], list) and rows[0] and rows[0][0] == "timestamp" else rows:
        if isinstance(r, list) and r and re.match(r"^\d{6}", str(r[0])):
            out.add(str(r[0])[:6])
    return sorted(out)


def _midx(ym: str) -> int:
    return int(ym[:4]) * 12 + int(ym[4:6]) - 1


def _ym(idx: int) -> str:
    return f"{idx // 12:04d}-{idx % 12 + 1:02d}"


def archive_shape(months: list) -> dict:
    if not months:
        return {"months_with_captures": 0, "longest_gap": {"months": 0}, "by_year": {}}
    idx = [_midx(m) for m in months]
    best = {"months": 0}
    for a, b in zip(idx, idx[1:]):
        if b - a > best["months"]:
            best = {"months": b - a, "from": _ym(a), "to": _ym(b)}
    by_year: dict = {}
    for m in months:
        by_year[m[:4]] = by_year.get(m[:4], 0) + 1
    return {"months_with_captures": len(months), "first_month": _ym(idx[0]),
            "last_month": _ym(idx[-1]), "months_span": idx[-1] - idx[0] + 1,
            "longest_gap": best, "by_year": by_year}


def _listing_rows(rows: list) -> list:
    if not rows:
        return []
    head = rows[0] if isinstance(rows[0], list) else []
    if head and head[0] == "timestamp":
        rows = rows[1:]
    return [r for r in rows if isinstance(r, list) and len(r) >= 2]


def _choose_snapshots(rows: list, gap: dict) -> list:
    """Earliest, latest, and the capture closest to the end of the longest gap."""
    if not rows:
        return []
    picks = [("earliest", rows[0])]
    if gap.get("months", 0) >= V.REREG_GAP_MONTHS and gap.get("to"):
        target = gap["to"].replace("-", "")
        after = min(rows, key=lambda r: abs(_midx(str(r[0])[:6]) - _midx(target)))
        if after is not rows[0] and after is not rows[-1]:
            picks.append(("after gap", after))
    if rows[-1] is not rows[0]:
        picks.append(("latest", rows[-1]))
    return picks[:SNAPSHOTS_MAX]


def _snapshot_record(role: str, row: list, raw: dict) -> dict:
    """One fetched snapshot, with the shared parking test applied (v3.40.1)."""
    from app.hunt.candidate import detect_parked
    ok = bool(raw.get("ok") and raw.get("body"))
    # v3.40.2: a fetch that failed (timeout, refusal, error) is not the same as a
    # capture that was fetched and turned out empty. It is reported, counted in
    # "sources responded" and stops the title test from running.
    fetch_failed = not raw.get("ok")
    body = raw.get("body", "") if ok else ""
    si = ident.site_identity(body) if ok else {}
    parked = detect_parked(ident.strip_wayback(body), str(row[1])) if ok else {"parked": False, "landing": ""}
    return {"role": role, "timestamp": str(row[0]), "date": _ts_date(row[0]), "original": str(row[1]),
            "ok": ok, "fetch_failed": fetch_failed, "parked": bool(parked.get("parked")), "landing": parked.get("landing", ""),
            "replay_url": f"https://web.archive.org/web/{row[0]}/{row[1]}", "_body": body, **si}


def _prereg_summary(before: list) -> dict:
    """What the archive shows at the name before the current registration."""
    real = [s for s in before if s["ok"] and not s["parked"]]
    titled = [s for s in real if s.get("title") or s.get("og_site_name")]
    if titled:
        last = max(titled, key=lambda s: s["timestamp"])
        return {"kind": "different", "title": last.get("title") or last.get("og_site_name"),
                "date": last["date"]}
    if real:
        return {"kind": "untitled", "date": max(real, key=lambda s: s["timestamp"])["date"]}
    failed = [s for s in before if s.get("fetch_failed")]
    if failed:
        # v3.40.2: a snapshot that would say what was there failed to load, so
        # the sentence says that instead of guessing "only parking pages".
        return {"kind": "fetch_failed", "date": max(failed, key=lambda s: s["timestamp"])["date"]}
    if any(s["ok"] for s in before):
        return {"kind": "parked"}
    return {"kind": "unreadable"}


def _ts_date(ts: str) -> str:
    ts = str(ts)
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts


def _usable_identity(item: dict) -> bool:
    if item["type"] == "legal_name":
        low = item["value"].lower()
        if any(t in low for t in _GENERIC_NAME_TOKENS):
            return False
    return item["type"] in ident.COLLISION_TYPES


def compare_identities(mine: list, theirs: list) -> list:
    """Exact matches on the comparison form, for the collision identifier types.

    Shared infrastructure (CDN, registrar, ASN, mail provider) is not an
    identifier and is never compared; builder and host names are dropped from
    legal names by _usable_identity.
    """
    mine_keys = {(i["type"], i["norm"]): i for i in mine if _usable_identity(i)}
    out, seen = [], set()
    for t in theirs:
        if not _usable_identity(t):
            continue
        k = (t["type"], t["norm"])
        if k in mine_keys and k not in seen:
            seen.add(k)
            out.append({"type": t["type"], "value": mine_keys[k]["value"],
                        "their_value": t["value"], "their_source": t["source"]})
    return out


async def _site_pages(sources, domain: str) -> dict:
    """Fetch the live homepage (https, then http) and up to two contact pages."""
    home = await sources.fetch(f"https://{domain}/", domain)
    if not home.get("ok") or (home.get("status") is None and not home.get("left_scope_to")):
        alt = await sources.fetch(f"http://{domain}/", domain)
        if alt.get("ok"):
            home = alt
    pages = []
    if home.get("ok") and home.get("body"):
        base = home.get("url_final") or home.get("url")
        for link in ident.contact_links(home["body"], base, domain, limit=2):
            pages.append(await sources.fetch(link, domain))
    return {"home": home, "pages": pages}


async def _candidate_identity(sources, cand: str, sem) -> dict:
    async with sem:
        home = await sources.fetch(f"https://{cand}/", cand)
        if not home.get("ok") or not home.get("body"):
            home = await sources.fetch(f"http://{cand}/", cand)
        items, contact = [], []
        if home.get("ok") and home.get("body"):
            items += ident.extract(home["body"], home.get("url_final") or home["url"], cand)
            for link in ident.contact_links(home["body"], home.get("url_final") or home["url"],
                                            cand, limit=1):
                p = await sources.fetch(link, cand)
                if p.get("ok") and p.get("body"):
                    items += ident.extract(p["body"], p.get("url_final") or link, cand)
                    contact.append(p["body"])
        return {"domain": cand, "fetched": bool(home.get("ok") and home.get("body")),
                "items": ident.corroborate(items, contact)}


async def check(domain: str, sources, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    log.info("counterparty check %s", tag(domain))

    rdap_r, dns_r, cdx_s, cdx_l, auth_r = await asyncio.gather(
        sources.rdap(domain), sources.dns(domain), sources.cdx_summary(domain),
        sources.cdx_listing(domain), sources.mail_auth(domain))

    # ---- Mail ----
    mx = dns_r.get("MX") or []
    provider = _mail_provider(mx)
    txts = dns_r.get("TXT") or []
    markers = _markers(txts)
    ms_hint = provider == "Microsoft 365" or any("onmicrosoft.com" in m["record"].lower()
                                                 for m in markers)
    oidc_r = await sources.oidc(domain) if ms_hint else None

    # ---- Website (locked to this registrable domain) ----
    has_addr = bool(dns_r.get("A") or dns_r.get("AAAA"))
    site = await _site_pages(sources, domain) if has_addr else {"home": {}, "pages": []}
    home = site["home"]
    from app.hunt.candidate import detect_parked
    parked = detect_parked(home.get("body", ""), home.get("url_final") or "") \
        if home.get("body") else {"parked": False, "landing": ""}
    ip = (dns_r.get("A") or dns_r.get("AAAA") or [None])[0]
    net_r = await sources.network(ip) if ip else None

    # ---- Archive ----
    months = _months(cdx_s.get("rows") or []) if cdx_s.get("ok") else []
    shape = archive_shape(months)
    rows = _listing_rows(cdx_l.get("rows") or []) if cdx_l.get("ok") else []
    picks = _choose_snapshots(rows, shape["longest_gap"])
    snaps_raw = await asyncio.gather(*(sources.snapshot(str(r[0]), str(r[1])) for _, r in picks))
    snapshots = [_snapshot_record(role, r, s) for (role, r), s in zip(picks, snaps_raw)]
    first_capture = months and (rows[0][0] if rows and str(rows[0][0])[:6] == months[0] else months[0] + "01")

    # Date rule context (v3.40.1): when the registration is newer than the first
    # capture, say what was there before. Fetch at most one extra snapshot, the
    # last HTML capture before the registration, when the fetched ones do not
    # already show a site that was not a parking page.
    created_raw = ((rdap_r.get("parsed") or {}).get("events") or {}).get("registration")
    created_dt = V.parse_date(created_raw)
    prereg = None
    if created_dt and first_capture:
        first_dt = V.parse_date(first_capture)
        if first_dt and (created_dt - first_dt).days > V.REREG_MARGIN_DAYS:
            cut = created_dt.strftime("%Y%m%d%H%M%S")
            before = [r for r in rows if str(r[0]) < cut]
            fetched = {s["timestamp"] for s in snapshots}
            if before and not any(s["ok"] and not s["parked"] and s["timestamp"] < cut for s in snapshots):
                extra = before[-1]
                if str(extra[0]) not in fetched:
                    raw = await sources.snapshot(str(extra[0]), str(extra[1]))
                    snapshots.append(_snapshot_record("before registration", extra, raw))
            prereg = _prereg_summary([s for s in snapshots if s["timestamp"] < cut])

    # Title test (v3.40.1): earliest against latest NON-parked snapshot, and the
    # gap measured only between those two captures. A parking page has no site
    # identity, so it is never compared.
    readable = sorted((s for s in snapshots if s["ok"] and not s["parked"]), key=lambda s: s["timestamp"])
    failed_snaps = [s for s in snapshots if s.get("fetch_failed")]
    # v3.40.2: a failed fetch that could have been one of the two compared
    # snapshots (fewer than two readable, or the failure lies outside the
    # compared window) means the test was not run, not that it found nothing.
    blocked = failed_snaps and (len(readable) < 2 or any(
        f["timestamp"] < readable[0]["timestamp"] or f["timestamp"] > readable[-1]["timestamp"]
        for f in failed_snaps))
    if blocked:
        ttest = {"evidence": "not_run", "shared": [], "compared": [],
                 "failed": [f"{f['role']} {f['date']}" for f in failed_snaps],
                 "reason": "snapshot fetch failed"}
    elif len(readable) >= 2:
        a, b = readable[0], readable[-1]
        window_gap = archive_shape([m for m in months if a["timestamp"][:6] <= m <= b["timestamp"][:6]])["longest_gap"]
        ttest = V.title_test(a, b, window_gap.get("months", 0), domain)
        ttest.update({"compared": [a["date"], b["date"]], "gap": window_gap})
    else:
        ttest = {"evidence": "none", "shared": [], "compared": [],
                 "reason": "fewer than two archived snapshots that are not parking pages"}
    snap_items = []
    for s in snapshots:
        if s.get("_body") and not s["parked"]:
            snap_items += ident.extract(s["_body"], f"web.archive.org/web/{s['timestamp']}/{s['original']}", domain)
    for s in snapshots:
        s.pop("_body", None)

    # ---- Identity strings ----
    items = []
    for p in [home] + site["pages"]:
        if p.get("ok") and p.get("body"):
            items += ident.extract(p["body"], p.get("url_final") or p.get("url"), domain)
    items += snap_items
    items = ident.corroborate(items, [p.get("body", "") for p in site["pages"] if p.get("ok")])
    dedup, seen = [], set()
    for it in items:
        k = (it["type"], it["norm"])
        if k not in seen:
            seen.add(k)
            dedup.append(it)
    items = dedup

    # ---- Identity collision ----
    brand = brand_label(domain)
    perms = await sources.permutations(domain, brand)
    candidates = []
    for c in _variants(domain) + [p for p in perms if p not in _variants(domain)]:
        if c != domain and c not in candidates:
            candidates.append(c)
        if len(candidates) >= COLLISION_CANDIDATE_CAP:
            break
    rsem = asyncio.Semaphore(COLLISION_RESOLVE_CONCURRENCY)

    async def _res(c):
        async with rsem:
            return c, await sources.resolve(c)
    resolved = await asyncio.gather(*(_res(c) for c in candidates))
    # Registry wildcards: dot.ph answers every unregistered .ph name. A candidate
    # whose answer matches a control label's answer is not a registration (the
    # Hunt rule, app/hunt/wildcard.py). Control labels are deterministic per
    # suffix so recorded fixtures replay the same controls.
    from app.hunt import wildcard
    suffixes = sorted({wildcard.suffix_of(c) for c, r in resolved if r.get("resolves")})
    controls = {}
    for sfx in suffixes:
        answers = []
        for i in range(2):
            label = "zq" + hashlib.sha256(f"falconeye-counterparty-control-{i}-{sfx}".encode()).hexdigest()[:14]
            answers.append(await sources.resolve(f"{label}.{sfx}"))
        controls[sfx] = wildcard.signature_from(answers)
    live_cands = [c for c, r in resolved if r.get("resolves") and not wildcard.is_control_answer(
        r.get("ips") or [], r.get("cname") or "", controls.get(wildcard.suffix_of(c)))]
    wildcarded = sum(1 for c, r in resolved if r.get("resolves")) - len(live_cands)
    fsem = asyncio.Semaphore(COLLISION_FETCH_CONCURRENCY)
    cand_ids = await asyncio.gather(*(_candidate_identity(sources, c, fsem) for c in live_cands)) \
        if items else []
    collisions, related = [], []
    for cid in cand_ids:
        matched = compare_identities(items, cid["items"])
        if len(matched) >= V.COLLISION_MIN_MATCHES:
            collisions.append({"domain": cid["domain"], "matched": matched,
                               "matched_labels": [_MATCH_LABELS[m["type"]] for m in matched]})
        elif matched:
            related.append({"domain": cid["domain"], "matched": matched,
                            "matched_labels": [_MATCH_LABELS[m["type"]] for m in matched]})

    # ---- Sources responded ----
    website_answered = (not has_addr and dns_r.get("ok")) or bool(home.get("ok"))
    srcs = [
        {"key": "rdap", "label": "RDAP (registry, via IANA bootstrap)", "ok": bool(rdap_r.get("ok"))},
        {"key": "dns", "label": "Public DNS", "ok": bool(dns_r.get("ok"))},
        {"key": "wayback", "label": "Wayback CDX", "ok": bool(cdx_s.get("ok") and cdx_l.get("ok"))},
        {"key": "website", "label": f"{domain} (direct)", "ok": bool(website_answered)},
    ]
    if snapshots:
        # v3.40.2: the snapshot fetches count as a source of their own.
        bad = [f"{s['role']} {s['date']}" for s in snapshots if s.get("fetch_failed")]
        srcs.append({"key": "wayback_snapshots", "label": "Wayback snapshots", "ok": not bad,
                     **({"failed_note": "archive snapshot failed: " + ", ".join(bad)} if bad else {})})
    if ip:
        srcs.append({"key": "ripestat", "label": "RIPEstat", "ok": bool(net_r and net_r.get("ok"))})
    if oidc_r is not None:
        srcs.append({"key": "microsoft", "label": "Microsoft sign-in discovery",
                     "ok": bool(oidc_r.get("ok"))})
    responded = sum(1 for s in srcs if s["ok"])

    parsed = rdap_r.get("parsed") or {}
    events = parsed.get("event_list") or [{"action": k, "date": v}
                                          for k, v in (parsed.get("events") or {}).items()]
    created = (parsed.get("events") or {}).get("registration")
    live_site = bool(home.get("ok") and home.get("status") and 200 <= home["status"] < 300
                     and home.get("body") and not parsed_flag(parked))

    sig = {
        "domain": domain,
        "groups": {"registration": bool(rdap_r.get("ok")), "archive": bool(cdx_s.get("ok")),
                   "mail": bool(dns_r.get("ok")), "website": bool(website_answered)},
        "rdap_ok": bool(rdap_r.get("ok")), "dns_ok": bool(dns_r.get("ok")),
        "created": created, "events": events, "first_capture": first_capture or None,
        "capture_months": shape["months_with_captures"], "longest_gap": shape["longest_gap"],
        "title_test": ttest, "prereg": prereg, "live_site": live_site, "parked": parsed_flag(parked),
        "collisions": collisions, "collision_checked": bool(items),
        "mail_provider": provider if dns_r.get("ok") else None,
        "tenant_id": (oidc_r or {}).get("tenant_id"),
    }
    decision = V.decide(sig, now)

    registrar = (parsed.get("registrar") or {}).get("name") if isinstance(parsed.get("registrar"), dict) else None
    cards = {
        "registration": {
            "ok": bool(rdap_r.get("ok")), "created": created,
            "expires": (parsed.get("events") or {}).get("expiration"),
            "registrar": registrar, "status": parsed.get("status") or [],
            "events": events, "nameservers": parsed.get("nameservers") or [],
            "source": parsed.get("source") or "rdap",
            "transfer_events": [e for e in events if e.get("action") == "transfer"],
        },
        "archive": {
            "ok": bool(cdx_s.get("ok")), "first_capture": _ts_date(first_capture) if first_capture else None,
            "latest_capture": _ts_date(rows[-1][0]) if rows else (shape.get("last_month")),
            **shape, "snapshots": snapshots, "title_test": ttest, "pre_registration": prereg,
            "requests": [cdx_s.get("request"), cdx_l.get("request")],
        },
        "mail": {
            "ok": bool(dns_r.get("ok")), "mx": mx, "provider": provider if dns_r.get("ok") else None,
            "tenant": ({"tenant_id": oidc_r.get("tenant_id"),
                        "region": oidc_r.get("tenant_region_scope"),
                        "issuer": oidc_r.get("issuer"), "error_code": oidc_r.get("error_code"),
                        "ok": oidc_r.get("ok")} if oidc_r is not None else None),
            "spf": (auth_r.get("spf") or {}).get("record"),
            "dmarc": auth_r.get("dmarc") or {},
            "dkim": {"checked": list(DKIM_SELECTORS),
                     "found": [d["selector"] for d in auth_r.get("dkim") or [] if d.get("found")]},
            "markers": markers, "txt_count": len(txts),
        },
        "website": {
            "ok": bool(website_answered), "has_address": has_addr,
            "url": home.get("url"), "status": home.get("status"),
            "final_url": home.get("url_final"), "redirect_chain": home.get("redirect_chain") or [],
            "left_scope_to": home.get("left_scope_to"), "error": home.get("error"),
            "parked": parsed_flag(parked), "landing": (parked or {}).get("landing", ""),
            "ip": ip, "asn": (net_r or {}).get("asn"), "asn_holder": (net_r or {}).get("asn_holder"),
            "prefix": (net_r or {}).get("prefix"),
            "pages_read": [p.get("url_final") or p.get("url") for p in [home] + site["pages"]
                           if p.get("ok") and p.get("body")],
        },
        "identity": {"items": [{k: v for k, v in i.items() if k != "norm"} for i in items],
                     "pages_read": len([p for p in [home] + site["pages"] if p.get("body")])
                     + len([s for s in snapshots if s["ok"]])},
        "collision": {
            "checked": bool(items), "brand_label": brand,
            "candidates_considered": len(candidates), "resolving": len(live_cands),
            "fetched": len([c for c in cand_ids if c["fetched"]]),
            "wildcard_answers": wildcarded,
            "collisions": collisions, "related": related,
            "rule": f"A collision needs at least {V.COLLISION_MIN_MATCHES} exact matches among "
                    "legal name, phone number, street address and licence number. Shared hosting, "
                    "registrar, CDN or mail provider never counts.",
        },
    }
    return {
        "domain": domain, "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": decision["verdict"], "sentences": decision["sentences"],
        "rules": decision["rules"], "age_days": decision.get("age_days"),
        "sources": srcs, "responded": responded, "queried": len(srcs),
        "groups_answered": decision["groups_answered"], "cards": cards,
        # Registrant contact details are never shown: this checks organisations,
        # and a registrant record is often a person.
        "raw": {"rdap": {**rdap_r, "parsed": {k: v for k, v in parsed.items()
                                              if k not in ("registrant",)}} if parsed else rdap_r, "dns": dns_r, "mail_auth": auth_r, "oidc": oidc_r,
                "cdx_summary_rows": len(cdx_s.get("rows") or []),
                "cdx_listing_rows": len(cdx_l.get("rows") or []),
                "network": net_r},
    }


def parsed_flag(p) -> bool:
    return bool((p or {}).get("parked"))
