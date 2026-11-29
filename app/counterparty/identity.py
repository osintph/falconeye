"""Identity strings from a page's HTML. Pure (no network), unit tested.

What a site says about the organisation behind it: legal name, phone numbers,
street address, email addresses on the site's own domain, and licence or
registration numbers. Two extractors feed one list:

    schema.org JSON-LD   Organization, LocalBusiness and their common subtypes
    regex over text      copyright lines, tel: links, PH and international phone
                         shapes, address lines, labelled licence numbers

Every value carries the page it came from. Values are shown as found and
compared, for the collision check, in a normalised form (normalise()).

Licence numbers are only what the site publishes. Nothing here checks them with
any registry (PCAB, SEC, DTI are out of scope for v3.40.0), and the UI says so.
"""
from __future__ import annotations

import html as _html
import json
import re

# The four identifier types the collision check compares (brief: legal name,
# phone, street address, licence number). Emails are shown but never compared.
COLLISION_TYPES = ("legal_name", "phone", "address", "licence")

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_RE = re.compile(r"<meta\b[^>]*>", re.I)
_JSONLD_RE = re.compile(
    r"<script[^>]+type\s*=\s*[\"']application/ld\+json[\"'][^>]*>(.*?)</script>", re.I | re.S)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style|noscript|template)\b.*?</\1\s*>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_TEL_HREF_RE = re.compile(r"href\s*=\s*[\"']tel:([^\"']{5,40})[\"']", re.I)
_MAILTO_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})")
_ADDRESS_TAG_RE = re.compile(r"<address\b[^>]*>(.*?)</address>", re.I | re.S)

# Older Wayback replays inserted a toolbar block between these two comments. The
# replays checked on 2026-11-29 carry none (the toolbar is added by script, and
# scripts are dropped at fetch time), so this is a safety net: if the block is
# ever present, its text is the archive's, not the site's, and is cut.
_WAYBACK_TOOLBAR_RE = re.compile(
    r"<!--\s*BEGIN WAYBACK TOOLBAR INSERT\s*-->.*?<!--\s*END WAYBACK TOOLBAR INSERT\s*-->",
    re.I | re.S)

# Philippine numbers: mobile 09xx / +63 9xx, and landlines with an area code.
# International numbers only when written with a leading + and a country code.
_PHONE_RES = (
    re.compile(r"(?<![\d+])(?:\+?63[\s.-]?|0)9\d{2}[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"),
    # Landlines need an explicit trunk or country prefix, so a bare run of digits
    # (an order number, a postcode and a year) is never read as a phone.
    re.compile(r"(?<![\d+])(?:\+63[\s.-]?\(?|\(0|0)(?:2|3[2-8]|4[2-9]|5[2-6]|6[2-8]|7[2-8]|8[2-8])\)?"
               r"[\s.-]?[2-9]\d{2,3}[\s.-]?\d{4}(?!\d)"),
    re.compile(r"(?<![\w+])\+(?!63)[1-9]\d{0,2}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?!\d)"),
)
_PHONE_CONTEXT = re.compile(r"(phone|tel|call|mobile|cell|landline|fax|contact|viber|whatsapp|hotline)",
                            re.I)

# Labelled licence and registration numbers. The label is kept with the value
# because "PCAB 12345" and "SEC CS2019" are different claims.
_LICENCE_RE = re.compile(
    r"\b(PCAB(?:\s+licen[cs]e)?|licen[cs]e|lic\.|registration|reg\.|SEC(?:\s+reg(?:istration)?)?|"
    r"DTI(?:\s+(?:BN|business\s+name))?|BIR(?:\s+TIN)?|TIN|CR|ABN|company\s+(?:no|number))"
    r"\s*(?:no\.?|number|num\.?|#)?\s*[:.#]?\s*"
    r"([A-Z]{0,4}[-\s]?\d[\dA-Z/-]{3,24})",
    re.I)

# Company names: a copyright holder, or a name ending in a legal-form word.
_COPYRIGHT_RE = re.compile(
    r"(?:©|&copy;|\(c\)|copyright)\s*(?:\d{4}\s*(?:[-/]\s*\d{2,4})?\s*)?,?\s*"
    r"([A-Z][A-Za-z0-9&.,' -]{2,80}?)\s*(?:[.|]|all rights|\d{4}|$)",
    re.I)


_ADDRESS_LINE_RE = re.compile(
    r"\b(\d{1,5}[A-Za-z]?\s+[A-Za-z0-9 .'-]{2,60}?\s(?:Street|St\.|Avenue|Ave\.|Road|Rd\.|Boulevard|"
    r"Blvd\.?|Highway|Hwy\.?|Drive|Dr\.|Lane|Ln\.)[A-Za-z0-9 ,.'#-]{0,70})",
    re.I)
# Words that start the next block of a footer, where an address line ends.
_ADDRESS_STOP_RE = re.compile(r"\s(?:Response|Phone|Tel\.?|Telephone|Mobile|Email|E-mail|Mon|Monday|"
                              r"Open|Hours|Office hours|Contact|Follow|Copyright|Call)\b", re.I)
_BRGY_RE = re.compile(r"\b((?:Brgy\.?|Barangay)\s+[A-Za-z0-9 .'-]{2,40},\s*[A-Za-z .'-]{2,40}"
                      r"(?:,\s*[A-Za-z .'-]{2,40})?)", re.I)

# Credit lines name whoever built or hosts the site, not who runs it. A name that
# follows one of these is never a legal name (v3.40.1). Filipino forms included
# where they are obvious.
_CREDIT_WORDS = (
    r"(?:powered\s+by|theme\s+by|designed\s+by|design\s+by|developed\s+by|built\s+with|built\s+by|"
    r"website\s+by|site\s+by|made\s+with|made\s+by|created\s+by|hosted\s+by|template\s+by|"
    r"ginawa\s+ni|ginawa\s+ng|dinisenyo\s+ni|disenyo\s+ni|pinapagana\s+ng|gawa\s+ni)")
_CREDIT_RE = re.compile(_CREDIT_WORDS + r"\W{0,6}$", re.I)       # a credit phrase just before
_CREDIT_ANY_RE = re.compile(_CREDIT_WORDS, re.I)                  # a credit phrase anywhere

_DATA_DIR = __import__("pathlib").Path(__file__).resolve().parent / "data"


def _load_vendors() -> list:
    try:
        lines = (_DATA_DIR / "credit_vendors.txt").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [normalise("legal_name", ln) for ln in lines if ln.strip() and not ln.startswith("#")]


CREDIT_VENDORS: list = []  # filled after normalise() is defined, below

_LABEL_SUFFIXES = ("-ph", "ph", "-inc", "inc", "-corp", "corp")
_NAME_STOP = {"the", "and", "inc", "corp", "corporation", "company", "co", "ltd", "limited", "llc",
              "opc", "group", "official", "all", "rights", "reserved", "copyright"}


def brand_label(domain: str) -> str:
    """The registrable domain's first label, without a locale or legal-form suffix:
    topnotchconstructionph.com gives topnotchconstruction."""
    label = (domain or "").split(".", 1)[0]
    for suf in _LABEL_SUFFIXES:
        if label.endswith(suf) and len(label) - len(suf) >= 4:
            return label[: -len(suf)].rstrip("-")
    return label


def is_vendor_name(name: str) -> bool:
    n = normalise("legal_name", name)
    return any(v and (v == n or f" {v} " in f" {n} ") for v in CREDIT_VENDORS)


def shares_brand_token(name: str, domain: str) -> bool:
    """True when a word of *name* is part of the domain's brand label, or the label
    is spelled out in the name (Horsies.net, Top-Notch Construction)."""
    label = brand_label(domain).replace("-", "").lower()
    if not label:
        return False
    words = [w for w in re.findall(r"[a-z0-9]+", (name or "").lower()) if len(w) >= 3 and w not in _NAME_STOP]
    if any(w in label for w in words if len(w) >= 4) or (words and "".join(words) in label):
        return True
    return label in "".join(re.findall(r"[a-z0-9]+", (name or "").lower()))


_ORG_TYPES = {
    "organization", "corporation", "localbusiness", "professionalservice",
    "generalcontractor", "homeandconstructionbusiness", "store", "onlinestore",
    "onlinebusiness", "financialservice", "legalservice", "medicalbusiness",
    "travelagency", "realestateagent", "educationalorganization", "ngo",
    "governmentorganization", "automotivebusiness", "foodestablishment",
    "lodgingbusiness", "employmentagency", "insuranceagency", "accountingservice",
}

_GENERIC_NAMES = {"home", "homepage", "welcome", "contact us", "about us", "all rights reserved",
                  "privacy policy", "terms", "copyright"}


def strip_wayback(body: str) -> str:
    return _WAYBACK_TOOLBAR_RE.sub(" ", body or "")


def _clean(s: str, n: int = 200) -> str:
    s = _html.unescape(_TAG_RE.sub(" ", s or ""))
    return _WS_RE.sub(" ", s).strip()[:n]


def visible_text(body: str) -> str:
    body = _SCRIPT_STYLE_RE.sub(" ", body or "")
    return _clean(body, 200_000)


def meta_content(body: str, prop: str) -> str:
    for tag in _META_RE.findall(body or ""):
        low = tag.lower()
        if (f'property="{prop}"' in low or f"property='{prop}'" in low
                or f'name="{prop}"' in low or f"name='{prop}'" in low):
            m = re.search(r"content\s*=\s*[\"']([^\"']*)[\"']", tag, re.I)
            if m:
                return _clean(m.group(1), 200)
    return ""


def page_title(body: str) -> str:
    m = _TITLE_RE.search(body or "")
    return _clean(m.group(1), 200) if m else ""


def normalise(kind: str, value: str) -> str:
    """The comparison form of an identifier. Exact match on this decides a
    collision, so it removes formatting only, never content."""
    v = (value or "").strip()
    if kind == "phone":
        digits = re.sub(r"\D", "", v)
        if digits.startswith("63"):
            return "+" + digits
        if digits.startswith("0") and len(digits) in (10, 11):
            return "+63" + digits[1:]
        return "+" + digits if v.startswith("+") else digits
    if kind == "licence":
        return re.sub(r"[^A-Z0-9]", "", v.upper())
    if kind == "email":
        return v.lower()
    low = v.lower()
    low = re.sub(r"[.,'\"()]", " ", low)
    if kind == "legal_name":
        low = re.sub(r"\b(inc|incorporated|corp|corporation|co|ltd|limited|llc|opc|the)\b", " ", low)
    return _WS_RE.sub(" ", low).strip()


CREDIT_VENDORS = _load_vendors()


def _jsonld_nodes(body: str):
    for raw in _JSONLD_RE.findall(body or ""):
        try:
            data = json.loads(raw.strip())
        except Exception:  # noqa: BLE001 - malformed JSON-LD is common, skip it
            continue
        stack = [data]
        while stack:
            node = stack.pop()
            if isinstance(node, list):
                stack.extend(node[:50])
            elif isinstance(node, dict):
                if "@graph" in node:
                    stack.append(node["@graph"])
                yield node
                for key in ("publisher", "author", "provider", "brand", "parentOrganization",
                            "organizer", "seller"):
                    if isinstance(node.get(key), (dict, list)):
                        stack.append(node[key])


def _types(node: dict) -> set:
    t = node.get("@type")
    if isinstance(t, str):
        t = [t]
    return {str(x).lower() for x in (t or []) if isinstance(x, str)}


def _address_text(addr) -> str:
    if isinstance(addr, str):
        return _clean(addr, 200)
    if isinstance(addr, dict):
        parts = [addr.get(k) for k in ("streetAddress", "addressLocality", "addressRegion",
                                       "postalCode", "addressCountry")]
        parts = [p if isinstance(p, str) else (p.get("name") if isinstance(p, dict) else "")
                 for p in parts]
        return _clean(", ".join(p for p in parts if p), 200)
    return ""


def extract(body: str, page_url: str, domain: str) -> list:
    """Identity strings from one page. Each item: type, value, norm, source, method."""
    body = strip_wayback(body)
    found: list = []
    seen: set = set()

    def add(kind: str, value: str, method: str, compare: str = ""):
        value = (value or "").strip(" ,.;|-")
        if not value or len(value) < 3:
            return
        if kind == "legal_name" and (value.lower() in _GENERIC_NAMES or len(value.split()) > 6
                                     or is_vendor_name(value)):
            return
        if kind == "address":
            value = _ADDRESS_STOP_RE.split(value)[0].strip(" ,.;|-")
            if len(value) < 8:
                return
        norm = normalise(kind, compare or value)
        if not norm or (kind == "phone" and len(re.sub(r"\D", "", norm)) < 7):
            return
        key = (kind, norm)
        if key in seen:
            return
        seen.add(key)
        found.append({"type": kind, "value": value[:200], "norm": norm,
                      "source": page_url, "method": method})

    for node in _jsonld_nodes(body):
        if not (_types(node) & _ORG_TYPES):
            continue
        for k in ("legalName", "name"):
            if isinstance(node.get(k), str):
                add("legal_name", _clean(node[k], 120), "JSON-LD " + k)
        tel = node.get("telephone")
        for t in (tel if isinstance(tel, list) else [tel]):
            if isinstance(t, str):
                add("phone", t, "JSON-LD telephone")
        addr = _address_text(node.get("address"))
        if addr:
            add("address", addr, "JSON-LD address")
        for k in ("taxID", "vatID", "leiCode", "duns", "identifier"):
            v = node.get(k)
            if isinstance(v, str):
                add("licence", f"{k} {v}", "JSON-LD " + k, compare=v)
        em = node.get("email")
        if isinstance(em, str):
            m = _MAILTO_RE.search(em)
            if m and _on_domain(m.group(1), domain):
                add("email", m.group(0), "JSON-LD email")

    for m in _TEL_HREF_RE.finditer(body):
        add("phone", _html.unescape(m.group(1)), "tel: link")

    text = visible_text(body)

    for regex in _PHONE_RES:
        for m in regex.finditer(text):
            window = text[max(0, m.start() - 40):m.start()]
            if regex is _PHONE_RES[2] and not _PHONE_CONTEXT.search(window):
                continue
            add("phone", m.group(0), "page text")

    for m in _MAILTO_RE.finditer(text + " " + body):
        if _on_domain(m.group(1), domain):
            add("email", m.group(0).lower(), "page text")

    for m in _LICENCE_RE.finditer(text):
        label = _WS_RE.sub(" ", m.group(1)).strip()
        number = m.group(2).strip()
        if not re.search(r"\d{3,}", number):
            continue
        # Compared on the number alone: "PCAB 38469" and "PCAB License No. 38469"
        # are the same claim.
        add("licence", f"{label} {number}", "page text", compare=number)

    # Legal names (v3.40.1): only schema.org JSON-LD (above) or a copyright line.
    # A copyright name that follows a credit phrase is the builder's, never the
    # site's. One that shares no word with the brand label is kept only as
    # "needs corroboration": the engine keeps it if the same name appears on the
    # site's contact or about page, and drops it otherwise.
    for m in _COPYRIGHT_RE.finditer(text):
        name = m.group(1).strip()
        if domain and name.lower().replace(" ", "") in (domain.lower(), domain.split(".")[0].lower()):
            continue
        if _CREDIT_RE.search(text[max(0, m.start() - 40):m.start()]) or _CREDIT_ANY_RE.search(name):
            continue
        before = len(found)
        add("legal_name", name, "copyright line")
        if len(found) > before and not shares_brand_token(name, domain):
            found[-1]["needs_corroboration"] = True

    for m in _ADDRESS_TAG_RE.finditer(body):
        add("address", _clean(m.group(1), 200), "<address> element")
    for regex in (_ADDRESS_LINE_RE, _BRGY_RE):
        for m in regex.finditer(text):
            add("address", m.group(1), "page text")

    return found[:60]


def corroborate(items: list, contact_bodies: list) -> list:
    """Keep a copyright-line legal name that shares no word with the brand label
    only when it also appears on the site's contact or about page, outside any
    copyright or credit line (a footer repeated on that page proves nothing).
    Removes the internal flag from every item."""
    texts = []
    for body in contact_bodies:
        t = visible_text(strip_wayback(body or ""))
        t = _COPYRIGHT_RE.sub(" ", t)
        t = re.sub(_CREDIT_WORDS + r"[^.|]{0,80}", " ", t, flags=re.I)
        texts.append(t.lower())
    out = []
    for it in items:
        if it.pop("needs_corroboration", False):
            name = it["value"].lower()
            if not any(name in t for t in texts):
                continue
            it["method"] = it["method"] + ", also on the contact or about page"
        out.append(it)
    return out


def _on_domain(host: str, domain: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return bool(domain) and (host == domain or host.endswith("." + domain))


def site_identity(body: str) -> dict:
    """Title and OpenGraph names, for the archive and re-registration checks."""
    body = strip_wayback(body)
    return {"title": page_title(body), "og_site_name": meta_content(body, "og:site_name"),
            "og_title": meta_content(body, "og:title")}


def contact_links(body: str, base_url: str, domain: str, limit: int = 2) -> list:
    """Same-domain links whose path names a contact or about page, so the live
    site check reads the page where companies publish their details."""
    from urllib.parse import urljoin, urlparse
    out = []
    for m in re.finditer(r"<a\b[^>]*href\s*=\s*[\"']([^\"'#]+)[\"']", body or "", re.I):
        href = m.group(1).strip()
        if not re.search(r"contact|about|company|profile|location", href, re.I):
            continue
        full = urljoin(base_url, href)
        p = urlparse(full)
        if p.scheme not in ("http", "https") or not _on_domain(p.hostname or "", domain):
            continue
        if full not in out and full.rstrip("/") != base_url.rstrip("/"):
            out.append(full)
        if len(out) >= limit:
            break
    return out
