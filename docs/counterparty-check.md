# Counterparty Check (v3.40.0)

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
  under a keyed HMAC of the domain. A Refresh on any card re-runs the whole check
  and counts against the limit, like every Refresh in the app.

## Signals

Each signal is its own card with its raw evidence.

| Card | Source | What it shows |
|---|---|---|
| Registration | RDAP via the Hunt RDAP client (IANA bootstrap straight to the registry, per-server limits, 429 retry, 24 h cache, whois fallback) | creation, expiry, registrar, status codes and every event in order. Registrant contact details are not shown. |
| Archive history | Wayback CDX, two requests: months with any capture (`collapse=timestamp:6`) and one HTML 200 capture per month | first and latest capture, months with captures, the longest gap, and up to three snapshots (earliest, latest, the capture after the longest gap if it is 12 months or more) with their title and og:site_name |
| Mail | public DNS; Microsoft's `login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration` when MX is Microsoft 365 | MX and provider (Microsoft 365, Google Workspace, other, none), SPF, DMARC, four common DKIM selectors, the tenant ID from the issuer, and DNS markers such as a `NETORGFT...onmicrosoft.com` tenant name |
| Website now | `safe_fetch` locked to the submitted registrable domain; RIPEstat | status and redirect chain (a redirect to another domain is recorded and never followed), parking detection (`app/hunt/candidate.detect_parked`, shared with Hunt), hosting IP and ASN |
| Identity strings | the home page, up to two contact or about pages, and the snapshots | legal name, phone numbers, street address, email addresses on the site's own domain, licence or registration numbers, from regex and schema.org Organization or LocalBusiness JSON-LD, each with the page it came from |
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

urlscan.io identifier search is not used in this release: the only documented
field for searching page text (`text.content`) is a paid-plan field, and it could
not be verified on this instance's key.

## Verdict

Deterministic, no LLM, thresholds as named constants in
`app/counterparty/verdict.py`. First match wins:

| Verdict | Rule |
|---|---|
| CONSUMER MAILBOX | a consumer mailbox provider; decided before any lookup |
| INCONCLUSIVE | RDAP or DNS did not answer, or fewer than 3 of the 4 signal groups (registration, archive, mail, website) did |
| IDENTITY CONFLICT | at least one collision; names the other domain(s) and the matching identifiers |
| RE-REGISTERED | creation date more than 30 days after the first Wayback capture, or the earliest and latest snapshot titles share no words once the domain's own words, the TLD and stop words are removed, across a capture gap of at least 12 months |
| NEW, NO PRESENCE | under 180 days old, no live non-parked site, and no Wayback captures (the archive must have answered) |
| NEW | under 90 days old |
| ESTABLISHED | at least 3 years old and archived for at least 2 years |
| CONSISTENT | anything else |

A "last changed" RDAP event with no transfer event is not an ownership break.
Transfer events are shown but do not change the verdict on their own.

The title comparison gives "no evidence" when either snapshot has no words left
after the domain's own words are removed (for horsies.net, "Horsies.net" alone
says nothing), so a domain name in the title never counts as continuity.

Every sentence in the verdict card links to the card it comes from. The card shows
"N of M sources responded", where M counts the upstreams actually queried for
that domain.

## Wayback pacing

The Internet Archive refused the server's connections for a while after a burst
of requests during testing. Wayback requests are spaced across all workers
(`app/utils/host_gate.py`, 3 s) and skipped for 10 minutes after a refused
connection; the verdict then says archive history could not be checked.

## Ground truth

`tests/fixtures/counterparty` holds live responses recorded once from the server
with `tools/record_counterparty_fixtures.py` and replayed offline by
`tests/counterparty/test_ground_truth.py`. Re-record only on purpose: the tests
assert rules on the recorded evidence, never labels tuned to it.

## MCP

`counterparty_check(domain_or_email, refresh=false)`, see `docs/mcp.md`.
