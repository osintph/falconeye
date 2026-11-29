# Counterparty Check (v3.40.0, updated in v3.40.1 and v3.40.2)

Answers one question: **is the organisation behind this email address or domain
consistent with what it claims?** It checks organisations, never people. Typical
use: an invoice arrives from a supplier's address with new bank details, and you
want to know whether the domain behind it looks like the supplier you know.

The verdict describes how consistent the public record is. It never says
legitimate, safe, scam or fraud, and a test fails if it does.

## Input and privacy

- Accepts an email address, a domain or a URL, normalised to the registrable
  domain with the Public Suffix List (`app/scanner/scope.registrable`).
- For an email address, everything up to the last `@` is discarded: in the browser
  before the request is sent, again as the first step on the server
  (`app/counterparty/inputs.parse_input`), and again in the MCP tool. It is never
  sent to a third party, logged, cached or returned.
- Consumer mailbox providers (the vendored free-mail list Attack Surface uses,
  `app/asm/blocklist.is_freemail`) get `CONSUMER MAILBOX` with no lookup and no
  outbound call, and do not count against the limit.
- Public suffixes, IP addresses and shared-platform apexes (github.io and the
  like) are refused.
- No HIBP, Hudson Rock, holehe, username or phone lookups run from this tab.
- 25 fresh checks per IP per day (`COUNTERPARTY_PER_DAY`), 24 hour cache per domain
  under a keyed HMAC of the domain and the logic version (see "Cache and the logic
  version" below). Expired results are deleted by the 15-minute sweep. A Refresh on any card re-runs the whole check
  and counts against the limit, like every Refresh in the app.

## Signals

Each signal is its own card with its raw evidence.

| Card | Source | What it shows |
|---|---|---|
| Registration | RDAP via the Hunt RDAP client (IANA bootstrap straight to the registry, per-server limits, 429 retry, 24 h cache, whois fallback) | creation, expiry, registrar, status codes and every event in order. Registrant contact details are not shown. |
| Archive history | Wayback CDX, two requests: months with any capture (`collapse=timestamp:6`) and one HTML 200 capture per month | first and latest capture, months with captures, the longest gap, and up to three snapshots (earliest, latest, the capture after the longest gap if it is 12 months or more) with their title and og:site_name |
| Mail | public DNS; Microsoft's `login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration` when MX is Microsoft 365 | MX and provider (Microsoft 365, Google Workspace, other, none), SPF, DMARC, four common DKIM selectors, the tenant ID from the issuer, and DNS markers such as a `NETORGFT...onmicrosoft.com` tenant name |
| Website now | `safe_fetch` locked to the submitted registrable domain; RIPEstat | status and redirect chain (a redirect to another domain is recorded and never followed), parking detection (`app/hunt/candidate.detect_parked`, shared with Hunt), hosting IP and ASN |
| Identity strings | the home page, up to two contact or about pages, and the snapshots that are not parking pages | legal name (see "Legal names" below), phone numbers, street address, email addresses on the site's own domain, licence or registration numbers, from regex and schema.org Organization or LocalBusiness JSON-LD, each with the page it came from |
| Identity collision | Hunt's permutation engine (dnstwist) plus brand-label variants on common TLDs, capped at 50 | other registered domains that publish the same identifiers |

DKIM selectors cannot be listed from DNS, so the card says "Checked common
selectors (selector1, selector2, google, default): none found. DKIM may still be
in use with another selector", never a bare "not found".

Microsoft tenant ID only: there is no longer an unauthenticated way to list the
other domains in a tenant, so FalconEye does not try or claim it.

Licence numbers are labelled "Licence number (as published on the site, not
checked with PCAB)". No Philippine registry is queried: SEC and DTI refused the
server (HTTP 403) and DTI takes a business name, not a domain; PCAB's licence page
needs no login and has no CAPTCHA but is served by an undocumented internal
endpoint, so it is out of scope for this release.

## Identity collision rule

A candidate is a **collision** only when at least 2 identifiers match exactly
after normalisation (legal name, phone, street address, licence number; licence
numbers compare on the number alone). Shared generic infrastructure never counts:
infrastructure is not compared at all, and legal names naming a site builder or
host (Wix, WordPress, GoDaddy, Cloudflare and the like) are dropped. One match is
**related**, shown separately and never driving the verdict.

Registry wildcards are handled the way Hunt handles them: dot.ph answers every
unregistered .ph name, so each suffix's control labels are resolved and a
candidate whose answer matches them is dropped as unregistered.

urlscan.io is **not used** by Counterparty Check. Its only documented field for
searching page text (`text.content`) is a paid-plan field and could not be
verified on this instance's key, so identifier search was left out in v3.40.0.
`tests/counterparty/test_source_catalog.py` fails if the source catalog ever lists
a source the code does not call, or the code calls one the catalog does not list.

## Verdict

Deterministic, no LLM, thresholds as named constants in
`app/counterparty/verdict.py`. First match wins:

| Verdict | Rule |
|---|---|
| CONSUMER MAILBOX | a consumer mailbox provider; decided before any lookup |
| INCONCLUSIVE | RDAP or DNS did not answer, or fewer than 3 of the 4 signal groups (registration, archive, mail, website) did |
| IDENTITY CONFLICT | at least one collision; names the other domain(s) and the matching identifiers |
| RE-REGISTERED | creation date more than 30 days after the first Wayback capture, or the earliest and latest snapshot titles that are not parking pages share no words once the domain's own words, the TLD and stop words are removed, across a capture gap of at least 12 months between those two captures |
| NEW, NO PRESENCE | under 180 days old, no live non-parked site, and no Wayback captures (the archive must have answered) |
| NEW | under 90 days old |
| ESTABLISHED | at least 3 years old and archived for at least 2 years |
| CONSISTENT | anything else |

A "last changed" RDAP event with no transfer event is not an ownership break.
Transfer events are shown but do not change the verdict on their own.

The title comparison gives "no evidence" when either snapshot has no words left
after the domain's own words are removed (for horsies.net, "Horsies.net" alone
says nothing), so a domain name in the title never counts as continuity.

### Parking pages in the archive (v3.40.1)

Every snapshot fetched for the archive tests goes through the same parking test
Hunt uses (`app/hunt/candidate.detect_parked`). A parking or for-sale page has no
site identity, so:

- the title test compares the earliest snapshot that is **not** a parking page
  with the latest one that is not; with fewer than two such snapshots it gives
  no evidence;
- the 12-month gap is measured only between those two captures, so a gap that
  ends at a parking capture is not a gap between sites;
- parking pages are never read for identity strings (a registrar's parking page
  carries the registrar's name and phone, not the owner's).

The date rule is unchanged: a registration more than 30 days after the first
capture is a re-registration even when the earlier captures were parked. The
verdict then says what was there and when the current registration started, for
example "The domain was registered again on 2026-06-23, 5 months ago", followed
by one of:

- "Before that date the name showed only parking or for-sale pages."
- "Before that date a different site was published at this name (title: ...)."
  using the most recent pre-registration snapshot that has a title;
- "Before that date the archive holds pages at this name that are not parking
  pages but carry no title."
- "Before that date the archive holds captures at this name, but none could be
  read."

To decide this, at most one extra snapshot is fetched (the last HTML capture
before the registration), inside the same host-wide Wayback spacing.

This came from the live control in v3.40.0: osintph.info's first capture was a
Hostinger parking page and was compared with the real site 13 months later.

### Legal names (v3.40.1)

A legal name is taken only from:

- schema.org Organization or LocalBusiness JSON-LD (`legalName`, `name`), or
- a copyright line whose name shares a word with the domain's brand label, or,
  failing that, appears on the site's contact or about page outside any
  copyright or credit line (a footer repeated on that page is not
  corroboration).

Never from a credit line ("Powered by", "Theme by", "Designed by", "Developed by",
"Built with", "Website by" and the obvious Filipino forms such as "Ginawa ni"),
and never from page text such as "X Company". A vendored deny list,
`app/counterparty/data/credit_vendors.txt` (Qode Interactive, ThemeForest,
Elementor, WordPress, Wix, Squarespace, Hostinger, GoDaddy and other theme,
builder and host vendors), removes those names wherever they are found, JSON-LD
included. v3.40.0 read "Qode Interactive" from a theme footer as the legal name
of topnotchconstruction.net.

Every sentence in the verdict card links to the card it comes from. The card shows
"N of M sources responded", where M counts the upstreams actually queried for
that domain. Since v3.40.2 the Wayback snapshot fetches are a source of their own
("Wayback snapshots"), so a failed snapshot shows as, for example, "5 of 6 sources
responded (archive snapshot failed)".

### Snapshot fetch failures (v3.40.2)

A snapshot that could not be fetched (timeout, refused connection, error) is not
the same as one that was fetched and turned out empty or parked:

- The Archive card marks it "snapshot fetch failed" and names it (role and date).
- It counts as a source that did not answer in "N of M sources responded".
- If it could have been one of the two compared snapshots (fewer than two readable
  snapshots, or the failed one lies outside the compared pair), the title
  comparison is "not run (snapshot fetch failed)", never "no evidence". It counts
  as no evidence in the rules, so it can neither confirm nor break a site.
- If the snapshot that would show what was at the name before a re-registration
  fails, the RE-REGISTERED verdict says "the snapshot that would show what was
  there could not be fetched, so this check does not say what it was", instead of
  "only parking pages" or a guess.

Tests: `tests/counterparty/test_snapshot_failures.py`.

### RIPEstat (v3.40.2)

RIPEstat's documented usage rules (stat.ripe.net/docs/data-api/ripestat-data-api,
read 2026-11-29): no request cap, at most 8 concurrent requests per IP address,
registration asked above 1000 requests a day, and a `sourceapp` identifier
recommended for regular use. FalconEye sends `sourceapp=falconeye` and retries a
data call once, after 1.5 seconds, on a timeout, a connection error, HTTP 429 or a
5xx. A definitive answer (200, 404) is never retried. At most two RIPEstat
requests are in flight per lookup. Tests: `tests/unit/test_ripestat_retry.py`.

## Wayback pacing

The Internet Archive refused the server's connections for a while after a burst
of requests during testing. Wayback requests are spaced across all workers
(`app/utils/host_gate.py`, 3 s) and skipped for 10 minutes after a refused
connection; the verdict then says archive history could not be checked.

## Cache and the logic version (v3.40.2)

`COUNTERPARTY_LOGIC_VERSION` in `app/counterparty/__init__.py` is part of the cache
key. Bump it in the same commit as any change that can alter what a check returns:
verdict rules, identity extraction, archive handling, source counting, the vendor
deny list, or Hunt's `detect_parked`, which the archive tests use. A result cached
under the old number is never served after the upgrade, and the sweep deletes it
once it is past `COUNTERPARTY_CACHE_HOURS`. No release action or manual flush is
needed.

`tests/counterparty/test_logic_version.py` hashes every file under
`app/counterparty/` (except `__init__.py`) plus the source of `detect_parked`, and
fails when the hash changes and the number does not. After bumping it, record the
new hash:

```bash
python -m tests.counterparty.test_logic_version --refresh
```

The refresh refuses to record a new hash under an unchanged number. History: 1 is
v3.40.0, 2 is v3.40.1, 3 is v3.40.2.

## Ground truth

`tests/fixtures/counterparty` holds live responses recorded once from the server
with `tools/record_counterparty_fixtures.py` and replayed offline by
`tests/counterparty/test_ground_truth.py`. Re-record only on purpose: the tests
assert rules on the recorded evidence, never labels tuned to it. A fixture
recorded while the archive, RDAP or DNS refused is not valid, and a test fails on
one. Re-record with pauses between domains: the Internet Archive refused the
server for a while after bursts during recording. The v3.40.1 fixtures were
recorded on 2026-11-29 between 00:46 and 00:59 UTC, two minutes apart, with every
archive call answered. They were recorded before the snapshot fetches became a
source of their own (v3.40.2), so the replay test compares the other sources with
the recorded count and requires the snapshot source to have answered.

## MCP

`counterparty_check(domain_or_email, refresh=false)`, see `docs/mcp.md`.
