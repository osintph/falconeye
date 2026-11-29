"""The Counterparty Check verdict. Deterministic, no LLM, pure, unit tested.

Every threshold is a named constant in this file and nowhere else. The verdict
describes how consistent the public record is. It never says legitimate, safe,
scam or fraud, and tests/unit/test_counterparty_verdict.py fails if it does.

Precedence, first match wins:
    CONSUMER MAILBOX   decided before any lookup (inputs.parse_input)
    INCONCLUSIVE       RDAP or DNS failed, or fewer than MIN_SIGNAL_GROUPS answered
    IDENTITY CONFLICT  at least one collision (COLLISION_MIN_MATCHES identifiers)
    RE-REGISTERED      creation date well after the first archive capture, or the
                       site's title changed completely across a long capture gap
                       (parking pages are never compared, v3.40.1)
    NEW, NO PRESENCE   young, no live non-parked site and no archive captures
    NEW                young
    ESTABLISHED        old registration and old archive history
    CONSISTENT         anything else

A "last changed" RDAP event is never an ownership break. RDAP "transfer" events
are shown on the Registration card and do not by themselves change the verdict.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

# ---- thresholds (named, one place) ----
MIN_SIGNAL_GROUPS = 3          # of SIGNAL_GROUPS that must answer for a verdict
SIGNAL_GROUPS = ("registration", "archive", "mail", "website")
COLLISION_MIN_MATCHES = 2      # exact identifier matches that make a collision
REREG_MARGIN_DAYS = 30         # creation this long after the first capture
REREG_GAP_MONTHS = 12          # capture gap that, with a full title change, is a break
NEW_NO_PRESENCE_DAYS = 180
NEW_DAYS = 90
ESTABLISHED_DOMAIN_YEARS = 3
ESTABLISHED_ARCHIVE_YEARS = 2

CONSUMER = "CONSUMER MAILBOX"
INCONCLUSIVE = "INCONCLUSIVE"
CONFLICT = "IDENTITY CONFLICT"
REREGISTERED = "RE-REGISTERED"
NEW_NO_PRESENCE = "NEW, NO PRESENCE"
NEW = "NEW"
ESTABLISHED = "ESTABLISHED"
CONSISTENT = "CONSISTENT"

# Words that say nothing about who runs a site. Removed, with the domain's own
# labels, before two snapshot titles are compared.
STOP_WORDS = frozenset("""
a an and are as at be by for from has have home homepage in is it its of on or our
page site the this to us we website welcome with www your you official online
web inc ltd llc corp co com net org ph info biz main index default untitled new
""".split())

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def parse_date(value) -> datetime | None:
    if not value:
        return None
    s = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y%m%d%H%M%S", "%Y%m%d", "%d-%b-%Y"):
        try:
            d = datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def title_tokens(texts, domain: str) -> set:
    """Meaningful tokens of a snapshot's title and og:site_name.

    The domain's own labels (horsies, net), the whole domain, its TLD and the
    stop words are removed: a drop-catcher keeps the domain name in the title,
    so those words prove nothing about who runs the site.
    """
    domain = (domain or "").lower()
    labels = set(domain.split("."))
    own = labels | {domain, domain.replace(".", "")}
    out = set()
    for t in texts:
        low = (t or "").lower().replace(domain, " ")
        for tok in _TOKEN_RE.findall(low):
            if len(tok) < 2 or tok in STOP_WORDS or tok in own or tok.isdigit():
                continue
            out.add(tok)
    return out


def title_test(earliest: dict | None, latest: dict | None, gap_months: int,
               domain: str) -> dict:
    """Compare the earliest and latest snapshot titles.

    Returns {"evidence": "break"|"match"|"none", ...}. The engine sets a fourth
    value, "not_run", when a snapshot fetch failed (v3.40.2); it counts as no
    evidence in the rules. "none" means the test says
    nothing either way: a snapshot is missing, or one has no tokens left once the
    domain's own words are removed. A "break" also needs a capture gap of at
    least REREG_GAP_MONTHS between the two.
    """
    if not earliest or not latest:
        return {"evidence": "none", "reason": "fewer than two snapshots", "shared": []}
    a = title_tokens((earliest.get("title"), earliest.get("og_site_name")), domain)
    b = title_tokens((latest.get("title"), latest.get("og_site_name")), domain)
    base = {"earliest_tokens": sorted(a), "latest_tokens": sorted(b)}
    if not a or not b:
        return {**base, "evidence": "none", "shared": [],
                "reason": "a snapshot title has no words beyond the domain name"}
    shared = sorted(a & b)
    if shared:
        return {**base, "evidence": "match", "shared": shared,
                "reason": "the titles share words beyond the domain name"}
    if gap_months >= REREG_GAP_MONTHS:
        return {**base, "evidence": "break", "shared": [],
                "reason": f"no shared words and a capture gap of {gap_months} months"}
    return {**base, "evidence": "none", "shared": [],
            "reason": f"no shared words, but the longest capture gap is {gap_months} months, "
                      f"under {REREG_GAP_MONTHS}"}


def _ago(days: int) -> str:
    """How long ago, the way a person says it: days, then months, then years."""
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''} ago"
    months = int(days // 30.44)
    if months < 24:
        return f"{months} months ago"
    return f"{days // 365} years ago"


def _years(days: int) -> str:
    y = days // 365
    if y >= 1:
        return f"{y} year{'s' if y != 1 else ''}"
    return f"{days} day{'s' if days != 1 else ''}"


def decide(sig: dict, now: datetime) -> dict:
    """The verdict from assembled signals.

    *sig* keys: domain, groups {name: bool answered}, rdap_ok, dns_ok,
    created (ISO), events (list), first_capture (YYYYMMDD...), capture_months,
    longest_gap {months, from, to}, title_test, prereg ({kind: parked|different|untitled|fetch_failed|
    unreadable, title}, for the date rule), live_site (bool, a non-parked
    site answered), parked (bool), collisions (list), mail_provider, tenant_id.
    Returns {verdict, sentences: [{text, card}], groups_answered, rules}.
    """
    d = sig.get("domain", "")
    sentences: list = []
    rules: dict = {}
    answered = [g for g in SIGNAL_GROUPS if sig.get("groups", {}).get(g)]
    created = parse_date(sig.get("created"))
    first = parse_date(sig.get("first_capture"))
    age_days = (now - created).days if created else None
    archive_days = (now - first).days if first else None

    def say(text, card):
        sentences.append({"text": text, "card": card})

    # INCONCLUSIVE
    if not sig.get("rdap_ok") or not sig.get("dns_ok") or len(answered) < MIN_SIGNAL_GROUPS:
        if not sig.get("rdap_ok"):
            say(f"RDAP for {d} did not answer, so the registration date is unknown.", "registration")
        if not sig.get("dns_ok"):
            say(f"DNS for {d} did not answer.", "mail")
        say(f"{len(answered)} of {len(SIGNAL_GROUPS)} signal groups responded; a description "
            f"needs RDAP, DNS and at least {MIN_SIGNAL_GROUPS}.", "sources")
        return {"verdict": INCONCLUSIVE, "sentences": sentences,
                "groups_answered": answered, "rules": rules}

    # Facts used by more than one rule.
    collisions = sig.get("collisions") or []
    tt = sig.get("title_test") or {"evidence": "none"}
    rereg_date = created and first and (created - first).days > REREG_MARGIN_DAYS
    rules["creation_after_first_capture"] = bool(rereg_date)
    rules["title_test"] = tt.get("evidence", "none")
    # "No presence" needs the archive to have answered: a failed CDX call is not
    # an empty archive.
    no_presence = (not sig.get("live_site") and not sig.get("capture_months")
                   and bool(sig.get("groups", {}).get("archive")))

    if collisions:
        for c in collisions:
            names = ", ".join(c.get("matched_labels") or c.get("matched") or [])
            say(f"{c['domain']} publishes the same {names} as {d}.", "collision")
        say("Two domains publishing one organisation's identifiers is a reason to confirm which "
            "one the organisation uses, through a channel you already trust.", "identity")
        verdict = CONFLICT
    elif rereg_date or tt.get("evidence") == "break":
        ago = _ago(age_days) if age_days is not None else "date unknown"
        if rereg_date:
            say(f"The domain was registered again on {created.date().isoformat()}, {ago}. The first "
                f"archive capture at this name is {first.date().isoformat()}.", "registration")
            pre = sig.get("prereg") or {}
            if pre.get("kind") == "parked":
                say("Before that date the name showed only parking or for-sale pages.", "archive")
            elif pre.get("kind") == "different":
                say(f"Before that date a different site was published at this name "
                    f"(title: {pre.get('title')}).", "archive")
            elif pre.get("kind") == "fetch_failed":
                say("Before that date the archive holds captures at this name, but the snapshot "
                    "that would show what was there could not be fetched, so this check does not "
                    "say what it was.", "archive")
            elif pre.get("kind") == "untitled":
                say("Before that date the archive holds pages at this name that are not parking "
                    "pages but carry no title.", "archive")
            else:
                say("Before that date the archive holds captures at this name, but none could be "
                    "read.", "archive")
        elif created:
            say(f"The current registration dates from {created.date().isoformat()}, {ago}.",
                "registration")
        if tt.get("evidence") == "break":
            gap = (tt.get("gap") or {}).get("months", sig.get("longest_gap", {}).get("months", 0))
            say(f"The earliest and latest archived site titles share no words beyond the domain "
                f"name, across a capture gap of {gap} months (parking pages not counted).", "archive")
        verdict = REREGISTERED
    elif age_days is not None and age_days < NEW_NO_PRESENCE_DAYS and no_presence:
        say(f"Registered on {created.date().isoformat()}, {_years(age_days)} ago.", "registration")
        say("No live website (or only a parking page) and no archive captures.", "website")
        verdict = NEW_NO_PRESENCE
    elif age_days is not None and age_days < NEW_DAYS:
        say(f"Registered on {created.date().isoformat()}, {_years(age_days)} ago.", "registration")
        verdict = NEW
    elif (age_days is not None and age_days >= ESTABLISHED_DOMAIN_YEARS * 365
          and archive_days is not None and archive_days >= ESTABLISHED_ARCHIVE_YEARS * 365):
        say(f"Registered since {created.date().isoformat()}, {_years(age_days)} ago.", "registration")
        verdict = ESTABLISHED
    else:
        if created:
            say(f"Registered on {created.date().isoformat()}, {_years(age_days)} ago.", "registration")
        verdict = CONSISTENT

    # Supporting sentences, each tied to its card. None of them changes the verdict.
    if verdict not in (CONFLICT,):
        if first:
            gap = sig.get("longest_gap") or {}
            if gap.get("months", 0) >= REREG_GAP_MONTHS:
                say(f"Archived since {first.date().isoformat()}, with a capture gap of "
                    f"{gap['months']} months ({gap.get('from')} to {gap.get('to')}).", "archive")
            elif verdict != REREGISTERED:
                say(f"Archived since {first.date().isoformat()}; the longest capture gap is "
                    f"{gap.get('months', 0)} months.", "archive")
        elif not sig.get("groups", {}).get("archive"):
            say("Archive history could not be checked, so it is unknown whether a site existed "
                "at this name before.", "archive")
        elif verdict not in (NEW_NO_PRESENCE,):
            say("The Wayback Machine has no captures of this domain.", "archive")
        events = sig.get("events") or []
        if any(e.get("action") == "last changed" for e in events) and \
                not any(e.get("action") == "transfer" for e in events):
            lc = next(e for e in events if e.get("action") == "last changed")
            say(f"The {str(lc.get('date', ''))[:10]} \"last changed\" event is not a transfer, "
                "so it is not an ownership break.", "registration")
        if verdict in (ESTABLISHED, CONSISTENT) and not rereg_date and tt.get("evidence") != "break":
            say("No ownership break detected.", "registration")
        if sig.get("mail_provider") == "other":
            say("Mail is handled by a provider other than Microsoft 365 or Google Workspace.",
                "mail")
        elif sig.get("mail_provider") and sig.get("mail_provider") != "none":
            extra = f", tenant {sig['tenant_id']}" if sig.get("tenant_id") else ""
            say(f"Mail is handled by {sig['mail_provider']}{extra}.", "mail")
        elif sig.get("mail_provider") == "none":
            say("The domain publishes no MX record, so it does not receive email.", "mail")
        if sig.get("parked"):
            say("The website is a parking or domain-for-sale page.", "website")
        if sig.get("collision_checked"):
            say("No other domain checked publishes two or more of the same identifiers.",
                "collision")

    return {"verdict": verdict, "sentences": sentences, "groups_answered": answered,
            "rules": rules, "age_days": age_days}
