"""Optional LLM summary of a case, checked sentence by sentence against the pins.

The user clicks to send pin contents; nothing is stored. The model gets the pins
fenced as untrusted data (prompt_safety) and must cite a pin id like [P3] in every
sentence. check_sentences() then applies two deterministic gates to every
sentence, and a sentence that fails either is replaced by the visible marker
"removed: unsupported by evidence":

    citation  the sentence cites at least one pin, and every pin it cites exists
    grounding every date, number, domain, IP address, ASN, hash and email domain in
              the sentence appears in the raw content of at least one pin the
              sentence cites

The grounding gate checks the values a sentence quotes. It does not check the
reasoning that joins them, so the UI says every sentence must still be read
against its pin. Numbers written as words are not checked.
"""
from __future__ import annotations

import json
import logging
import re

from app import config
from app.utils.prompt_safety import INJECTION_GUARD, sanitize_llm_text, wrap_untrusted

log = logging.getLogger("falconeye.case")

REMOVED = "removed: unsupported by evidence"
MAX_PINS = 60
MAX_PIN_CHARS = 12_000          # per pin, sent to the model
MAX_TOTAL_CHARS = 120_000       # all pins together, sent to the model
MAX_SENTENCES = 40

_PIN_ID_RE = re.compile(r"^P\d{1,4}$")
_CITE_RE = re.compile(r"\[(P\d{1,4})\]")

# Token extractors, most specific first. Each match is removed from the working
# text before the next runs, so the digits inside a date or an IP address are not
# checked a second time as bare numbers.
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32,128}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")
_IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_ASN_RE = re.compile(r"\bAS\s?(\d{1,10})\b")
_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_NUMBER_RE = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)*(?![\w])")
# A full stop ends a sentence only when no word character follows it, so the dot
# in horsies.net or 1.5 never does.
_SENTENCE_RE = re.compile(r"(?:[^.!?]|[.!?](?=\w))+(?:[.!?](?!\w)|$)")


def split_sentences(text: str) -> list:
    """Sentences, with any citation-only run that follows a full stop ("... event.
    [P1] [P2]") attached back to the sentence it closes."""
    parts = [p.strip() for p in _SENTENCE_RE.findall(text or "") if p.strip()]
    out: list = []
    for p in parts:
        lead = re.match(r"^((?:\[P\d{1,4}\]\s*)+)(.*)$", p, re.S)
        if lead and out:
            out[-1] = out[-1] + " " + lead.group(1).strip()
            p = lead.group(2).strip()
            if not p:
                continue
        out.append(p)
    return out[:MAX_SENTENCES]


def tokens(sentence: str) -> list:
    """The checkable values in a sentence, as (kind, value) pairs."""
    work = _CITE_RE.sub(" ", sentence)
    found: list = []

    def take(regex, kind, group=0):
        nonlocal work
        for m in regex.finditer(work):
            found.append((kind, m.group(group)))
        work = regex.sub(" ", work)

    take(_HASH_RE, "hash")
    take(_EMAIL_RE, "email domain", 1)
    take(_IPV4_RE, "ip")
    take(_IPV6_RE, "ip")
    take(_ASN_RE, "asn", 1)
    take(_DATE_RE, "date")
    take(_DOMAIN_RE, "domain")
    take(_NUMBER_RE, "number")
    return found


def _present(kind: str, value: str, raw: str) -> bool:
    low = raw.lower()
    v = value.lower()
    if kind == "date":
        return v[:10] in low
    if kind == "asn":
        return re.search(rf"(?<!\d){re.escape(v)}(?!\d)", low) is not None
    if kind == "number":
        n = v.replace(",", "")
        return (re.search(rf"(?<![\d.]){re.escape(n)}(?![\d])", low) is not None
                or re.search(rf"(?<![\d.]){re.escape(v)}(?![\d])", low) is not None)
    if kind in ("domain", "email domain"):
        return re.search(rf"(?<![a-z0-9-]){re.escape(v)}(?![a-z0-9-])", low) is not None
    return v in low


def check_sentences(text: str, pins: dict) -> list:
    """Apply the citation and grounding gates. *pins* maps pin id to raw content."""
    out = []
    for s in split_sentences(text):
        cites = list(dict.fromkeys(_CITE_RE.findall(s)))
        body = re.sub(r"\s+([.!?,;:])", r"\1", _CITE_RE.sub("", s)).strip()
        if not cites:
            out.append({"removed": True, "text": REMOVED, "reason": "no citation"})
            continue
        missing = [c for c in cites if c not in pins]
        if missing:
            out.append({"removed": True, "text": REMOVED,
                        "reason": "cites a pin that does not exist: " + ", ".join(missing)})
            continue
        raw = "\n".join(pins[c] for c in cites)
        unsupported = [f"{k} {v}" for k, v in tokens(s) if not _present(k, v, raw)]
        if unsupported:
            out.append({"removed": True, "text": REMOVED,
                        "reason": "not in the cited pins: " + ", ".join(unsupported[:6])})
            continue
        out.append({"removed": False, "text": body, "cites": cites})
    return out


SYSTEM_PROMPT = """You write a short, factual summary of an investigation case for an analyst.

The user message contains pins: results from OSINT lookups, each fenced as untrusted data
and labelled with an id like P1. Write 3 to 10 sentences that state only what the pins
show. Rules:
- Every sentence ends with the id of each pin it relies on, in square brackets, before
  the full stop, for example: "horsies.net was registered on 1999-08-24 [P1]."
- Quote dates, numbers, domains, IP addresses, ASNs and hashes exactly as they appear in
  the cited pin. Never compute a new number (no "9 days before"), never convert a date.
- Do not say legitimate, safe, scam, fraud, malicious or guilty. Describe evidence only.
- Plain sentences only. No headings, lists, markdown or JSON.
""" + "\n" + INJECTION_GUARD


def build_user_message(pins: list) -> tuple[str, dict, list]:
    """Fence each pin. Returns the message, the id-to-raw map for the gates, and
    the ids whose content was cut to fit."""
    raw_map, parts, cut = {}, [], []
    total = 0
    for p in pins[:MAX_PINS]:
        pid = p["id"]
        raw = json.dumps({"tab": p.get("tab"), "query": p.get("query"), "data": p.get("data")},
                         ensure_ascii=False, sort_keys=True)
        raw_map[pid] = raw
        shown = raw[:MAX_PIN_CHARS]
        if len(shown) + total > MAX_TOTAL_CHARS:
            shown = shown[: max(0, MAX_TOTAL_CHARS - total)]
        if len(shown) < len(raw):
            cut.append(pid)
        total += len(shown)
        parts.append(f"Pin {pid}:\n" + wrap_untrusted(f"pin {pid}", shown))
    return "\n\n".join(parts), raw_map, cut


async def summarise(pins: list) -> dict:
    """Call the model and gate its output. Returns sentences or an error."""
    # ===== HARDCODED MODEL: do NOT replace with a config variable =====
    HARDCODED_MODEL = "claude-haiku-4-5"
    # ==================================================================
    if not config.ANTHROPIC_API_KEY:
        return {"error": "The summary is not configured on this server."}
    from anthropic import AsyncAnthropic

    message, raw_map, cut = build_user_message(pins)
    client = AsyncAnthropic(api_key=config.ANTHROPIC_API_KEY, timeout=config.LLM_TIMEOUT_SECONDS * 2)
    try:
        resp = await client.messages.create(
            model=HARDCODED_MODEL, max_tokens=1200,
            system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
            messages=[{"role": "user", "content": message}],
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("case summary LLM call failed: %s", type(exc).__name__)
        return {"error": "The summary service did not answer. Try again later."}
    text = "".join(getattr(b, "text", "") for b in resp.content if getattr(b, "type", "") == "text")
    text = sanitize_llm_text(text, max_len=8000)
    sentences = check_sentences(text, raw_map)
    return {"sentences": sentences, "model": "Claude Haiku 4.5", "truncated_pins": cut,
            "removed": sum(1 for s in sentences if s["removed"])}


def valid_pin_id(pid) -> bool:
    return isinstance(pid, str) and bool(_PIN_ID_RE.match(pid))
