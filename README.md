# FalconEye

**Free, self-hosted OSINT investigator's toolkit.** 21 investigative tabs in one interface: Counterparty Check (is the organisation behind an email domain consistent with what it claims), Case File (pin results from any tab, hash them, time-stamp the case with RFC 3161 and export it for offline verification), crypto wallet tracing, phishing kit fingerprinting, domain intelligence, Telegram OSINT, IP reputation, email header forensics with LLM-powered scam detection, Google dork generation, suspicious script deobfuscation, URL expansion and redirect chain analysis, QR code decoding, company dossiers, reverse image search, username enumeration across 965 platforms, Have I Been Pwned breach checks, global + PH/SEA ransomware victim tracking, attack surface management for domains you control, phishing domain hunting for brand impersonation, traceroute mapping (Route Map), and a fictional sock-puppet persona generator with dossier export. Eleven of the tabs are also exposed as MCP tools for Claude Code and Claude Desktop. The home page carries a Philippines-focused threat pulse and a curated news strip. The IP Reputation and Email Header tabs also compose abuse reports to the responsible provider (RDAP contact lookup, with optional Mailgun send).

Current version: **3.42.3**

Live instance: [falconeye.osintph.info](https://falconeye.osintph.info)

License: AGPL-3.0

---

## Use FalconEye from Claude Code or Claude Desktop

FalconEye ships an **MCP server**, so eleven of the tabs are available as tools
inside Claude Code and Claude Desktop. Point it at your own instance and ask for
a lookup instead of opening a browser tab.

```bash
claude mcp add falconeye -- /opt/falconeye/mcp-venv/bin/python -m app.mcp_server
```

| Tool | Input |
|---|---|
| `ip_reputation` | a public IPv4 or IPv6 address |
| `domain_intel` | a hostname |
| `email_header_analyze` | raw email headers, optionally with the body |
| `script_decode` | obfuscated script source |
| `url_expand` | a shortened or redirecting URL |
| `qr_analyze` | a QR code image (file path or data URI) |
| `ransomware_watch_search` | a victim, sector or group name |
| `route_map` | a pasted traceroute (tracert, traceroute or mtr) to geolocate |
| `asm_discover` | a domain verified in the Attack Surface tab, or any domain with the operator key, TOTP code and an engagement reference |
| `phishing_hunt` | a brand keyword and an optional legitimate domain (public) |
| `counterparty_check` | a domain, URL or email address (only the domain is used) |

**It runs against your own instance, your own `.env` and your own API keys.**
There is no hosted endpoint and no account: each tool calls the same route the
browser tab calls, in-process, so your rate limits, the SSRF guard and the
prompt-safety wrapping all apply unchanged, and the two LLM-backed tools spend
your Anthropic budget under the existing daily cap. Since v3.40.3 a parity test
runs every tool and its web endpoint against the same inputs and fails if the
answers differ; it was added after `asm_discover` was found returning no hosts
and no findings from v3.38.0 to v3.40.2.

stdio transport only: no listener, no authentication, no key table, because the
only caller is the user who launched the process. That also means it can drive a
remote instance over SSH without opening a port. The person-centric tabs
(username, phone, Telegram, reverse image search, sock puppet, dork generator)
are deliberately not exposed.

Setup, the Claude Desktop config block and the SSH pattern:
**[docs/mcp.md](docs/mcp.md)**.

---

## What it does

FalconEye is the workbench an OSINT investigator opens when a new lead arrives. Each tab does one thing well and connects to the others via one-click pivots, from "I have a wallet address" to "here are the related domains, email infrastructure, Telegram channel, and the script the phishing kit runs" without switching tools.

### Tabs

| Tab | What it does |
|---|---|
| **Home** | Landing page with PH Threat Pulse widget, example cards that prefill other tabs, and a curated news strip |
| **Crypto Workbench** | Trace Bitcoin, Ethereum, and USDT TRC20 addresses with D3 force-directed transaction graphs and labelled clusters |
| **Phishing Scanner** | Fingerprint phishing kits by URL or pasted HTML; identify the kit family; extract IOCs. An opt-in **Deep kit report** toggle upgrades the same run to a full teardown: fetch the page, detect a client-rendered SPA shell, pull and hash every JS bundle, decode the obfuscated string table and resolve decoder call sites before searching, probe the operator relay path (status codes only, no socket opened), pull RDAP, CT and urlscan, score against a kit signature, and render one case report with a sourced lifecycle timeline and a copyable indicator block. The case host always comes from the URL you submitted: a cloaking kit that redirects the scanner to the brand it impersonates cannot redirect the investigation with it, and a fetch that leaves the submitted domain is reported as a cloaked redirect with the chain, scored on the redirect itself, with every skipped stage marked N/A rather than 0%. Pasting a JavaScript bundle instead of page source runs the same analysis offline, for a target that is already dead. |
| **Domain Intelligence** | RDAP, DNS, certificate transparency logs (crt.sh + Cert Spotter fallback), RIPEstat ASN data |
| **Telegram Inspector** | Scrape public Telegram channels (t.me/s/) for messages and extract IOCs (URLs, wallets, contact details) |
| **IP Reputation** | Multi-source reputation with a consensus verdict (Clean/Suspicious/Malicious/Incomplete) from AbuseIPDB, VirusTotal, AlienVault OTX and ThreatFox, plus enrichment that never votes on the verdict: Shodan InternetDB, GreyNoise, RIPEstat, URLhaus, reverse DNS, and Censys only when `CENSYS_ENABLED=true` (credit-metered, off by default). Merges Shodan ports with Censys services when Censys is on, and surfaces geolocation disagreement across sources. ASN Intelligence block (RIPEstat): operator identity, full announced-prefix footprint, and an expand-to-load routing view of upstream/downstream ASN relationships, the pivot from one abusive IP to the operator's whole network. Composes an abuse report to the hosting provider's RDAP abuse-c contact (copy, optional Mailgun send, or client-side PDF). Reputation reports export to PDF in the browser. |
| **URL Expander** | Follow a short URL's full redirect chain hop-by-hop with per-hop status codes, TLS certificate details, server headers, and timing. Flags shortener depth, TLD switches, punycode hostnames, and non-standard ports. Every hop is re-validated through `safe_fetch`'s SSRF guard. One-click pivot to the Phishing Scanner. |
| **QR Analyzer** | Decode one or more QR codes from an uploaded image or a base64 data URI (processed in memory, never stored). Categorizes payloads (HTTP, Bitcoin, Ethereum, UPI, WiFi, sms, tel, geo, text). One-click pivot of decoded URLs into the URL Expander. |
| **Image** | Reverse image search via Google Lens and Yandex in parallel. Paste a URL or upload a file (JPEG, PNG, WebP, GIF, max 10 MB). Shows visual match grids, cross-source domain corroboration, and EXIF metadata for uploads. Requires a SearchAPI.io key. Results cached 24 hours in Redis. |
| **Email Header** | Authentication checks (SPF/DKIM/DMARC), hop analysis with ASN attribution, body scam pattern detection. LLM-powered classification with validated, clamped output. Supports .eml and .msg file upload. Inline file-hash reputation (URLhaus + MalwareBazaar) on extracted hashes. Composes abuse reports to the sending IP's hoster and the sender domain's registrar. |
| **Sock Puppet Generator** | Build a coherent fictional research persona for authorized OSINT use: a Cover (deterministic, from Faker plus an offline country-metadata layer covering all ISO countries) and an optional Legend (Claude Haiku back-story pinned to the Cover so it cannot contradict it). Non-Latin locales carry a Latin romanization twin per field (Legend-written, else `unidecode` fallback) so nothing renders blank; 6 to 8 human-looking username suggestions derived from the roman name and persona facts; per-field copy buttons, financial filler off by default, dossier PDF, and an operator OPSEC checklist. Fictional personas only, never impersonation. |
| **Dork Generator** | LLM-powered Google search query generator with preset categories and free-form natural-language input |
| **Script Decoder** | LLM-powered deobfuscation of suspicious PowerShell, JavaScript, VBA, Base64 blobs, and packed scripts. Returns deobfuscated code, IOCs, MITRE ATT&CK techniques, and detection suggestions |
| **Company** | Commercial intelligence dossier for any domain: identity resolution, news, job postings, and Google Ads Transparency data. Requires a SearchAPI.io key. Results cached 6 hours in Redis. |
| **Contact** | Feedback form for bug reports, feature requests, and new tab suggestions |
| **Username** | Check where a username appears across 965 platforms using vendored WhatsMyName + Sherlock data. Dual-engine with cross-validation (hits in both engines are higher confidence). Quick (~280 sites) and Full scans, adult sites off by default, CSV export, Telegram pivot. |
| **Breach Check** | Have I Been Pwned integration: email breach + paste exposure lookup with full breach metadata, timeline, and paste history; client-side password check via K-anonymity (SHA-1 prefix only, password never leaves the browser); domain breach history lookup. Sensitive breaches redacted by default (toggle to reveal). Pivots to Username Enumeration, Domain Intelligence, and IP Reputation. Requires an `HIBP_API_KEY` (HIBP Core 1 subscription). Breach data attributed to Have I Been Pwned under CC BY 4.0. |
| **Route Map** | Map the real network path to a target and draw it on a world map, starting from where you are. Enter a domain, URL or IP and a RIPE Atlas probe on your own network runs the traceroute; or paste a trace, or run one yourself and pipe it to a single-use upload link. Windows `tracert`, Unix `traceroute` and `mtr --report` are all parsed, format auto-detected. Hops are placed **hostname first**: CAIDA Hoiho's published ruleset, then a bundled carrier site-code table (Arelion and OVHcloud), and an IP geolocation database only as a fallback, because a backbone router's address geolocates to wherever its operator registered the prefix. Since v3.42.0 that database is a copy of DB-IP Lite City kept on the server (downloaded and checked monthly by a systemd timer), so most hops are placed to a city without their address leaving the server; RIPEstat is asked only for the addresses the file does not cover. The result also carries each hop's AS number and organisation (DB-IP Lite ASN), the AS path, the countries transited, the loss verdict, an RTT chart of each hop against the lowest RTT its placement allows, a hop detail panel with every source asked and why it was or was not used, and a Flat / Globe switch. Every placement is then checked against the speed of light (about 100 km per ms of round trip) and rejected if the measured RTT could not reach it, so a Tata router cannot be drawn in Harare at the same RTT as San Jose. A destination that answers faster than its registered place allows is drawn as anycast at the largest city its round trip reaches, and a hop nothing placed, between two placed hops within 50 km of each other, is inferred from them; both are labelled as such. Hops that cannot be placed are listed with the reason, never silently dropped. Annotates asymmetric return paths, ICMP rate limiting mistaken for packet loss, and a destination that does not answer ICMP. Your location is asked for through the browser's own permission popup, rounded to about 10 km in the browser, used for the render only, never written to the database and never sent in a URL (only in request bodies, so never in an access log); declining falls back to an offline city picker. Atlas measurements are public and the tab says so. Needs an `ATLAS_API_KEY` for the probe path; paste and upload work without one. |
| **Attack Surface** | Map the internet-facing surface of a domain you have proven you control (a DNS TXT record, or a one-time link to a role address at the domain), or any domain in operator mode for an authorised engagement. No output of any kind is returned for an unverified or blocked domain outside operator mode. Free and consumer mailbox providers, shared-platform apexes (the PSL private section) and public suffixes are blocked, with one identical response whatever the reason. Passive discovery (certificate transparency, Mnemonic passive DNS, the Wayback Machine) and RIPEstat ASN context feed a light active probe (DNS, HTTP/TLS, header-based tech fingerprint, apex mail posture) and a conservative pure-Python TCP connect scan. Strict scope: only the target's own hosts are probed; a host behind a published CDN edge is marked "behind CDN, ports not scanned" and a CNAME to a third party is recorded as a reference only, never probed or port scanned. Findings cover dangling-CNAME takeover candidates, expiring certificates, exposed admin surfaces, unexpected open services, missing security headers and SPF/DMARC/MTA-STS posture. Scans are one-time: run as a background job with a polled status, shown once and delivered as a watermarked server-side PDF, then purged. Results are deleted when the PDF download completes, or otherwise by the 15-minute sweep timer once an hour old (at most about 75 minutes after the run). FalconEye keeps no scan results, no history and no "my domains" view; what it keeps is a run record (time, mode, counts) and an audit row (counts and, in operator mode, the engagement reference) in which the domain is stored only as HMAC-SHA256 under `FE_HASH_KEY` once the run has finished. Revoking the grant deletes every record held for the domain (grants, domain and verification records, run and audit rows, unexpired results, per-domain rate-limit counters). Every run lists each source as answered, failed or skipped, and a discovery-source failure marks the run INCOMPLETE. Results are bound to the verifying browser session, never a shareable link. The instance's operator can also run it from the `asm_discover` MCP tool, under the same gate: a domain whose verification is still live (a DNS grant is re-checked first), or operator mode with the key, a current TOTP code and an engagement reference (v3.40.3). |
| **Phishing Hunt** | Public and ungated: find newly registered and active domains impersonating a brand (PH government and financial brands in mind). Discovery from certificate transparency keyword search, permutations (dnstwist: homoglyph, IDN and punycode, bitsquatting, TLD swap, keyword combos), urlscan.io and URLhaus. Discovery also reads a local newly-registered-domain store populated daily from the free WHOISDS lists by a systemd timer. Each candidate gets DNS, RDAP registration and registrar, hosting ASN, cert freshness and a homepage GET with a favicon hash (a second fetch as a mobile browser when it shows impersonation or a capture field, to catch cloaking); no port scans, no crawling. Ranked verdicts (likely phishing, brand abuse, suspicious, brand-referencing, parked, unknown, unrelated) with evidence and action links (registrar and hosting abuse, Google Safe Browsing, Deep Kit Report, Domain Intel). One-time, delivered as a PDF and deleted when the PDF download completes, or otherwise by the 15-minute sweep timer once an hour old (at most about 75 minutes after the run); what is kept is a run record and an audit row (time, mode, counts) in which the keyword and any legitimate domain are stored only as HMAC-SHA256 under `FE_HASH_KEY` once the run has finished, plus the cached certificate-transparency lookup for the keyword and RDAP and legitimate-site lookups for the domains, in plain text. |
| **Counterparty Check** | Is the organisation behind an email address or domain consistent with what it claims? Paste an email address, a domain or a URL; for an email address only the domain is used and the part before the @ is dropped in the browser and again on the server. Six signal cards, each with its raw evidence: **registration** (RDAP creation, expiry, registrar, status and every event, through the Hunt RDAP client), **archive history** (Wayback CDX, two requests, up to three snapshots plus at most one more before the registration date; every snapshot goes through Hunt's parking test and parking pages are never compared or read for identity), **mail** (MX provider, SPF, DMARC, four common DKIM selectors reported as "checked, none found" rather than "no DKIM", the Microsoft 365 tenant ID from Microsoft's public sign-in discovery endpoint, and markers such as a GoDaddy NETORGFT tenant name), **website now** (status and redirects locked to the submitted domain, parking detection, hosting IP and ASN from RIPEstat), **identity strings** (phone, street address, site-domain email and licence numbers from page text and schema.org JSON-LD; a legal name only from schema.org JSON-LD or from a copyright line that matches the brand or the site's contact page, never from a "Powered by" or theme credit, with a vendored deny list of theme and builder vendors) and **identity collision** (other registered domains that publish at least two of the same identifiers; shared hosting, registrar, CDN or mail provider never counts; registry wildcards are dropped). A deterministic verdict (ESTABLISHED, CONSISTENT, NEW, NEW NO PRESENCE, RE-REGISTERED, IDENTITY CONFLICT, INCONCLUSIVE, or CONSUMER MAILBOX with no lookup at all) with every sentence linked to its card; RE-REGISTERED says how long ago the current registration started and whether parking pages or a different site were there before. "N of M sources responded" (a failed snapshot fetch counts as a source that did not answer, and then the title comparison is marked "not run" rather than "no evidence"), a PDF, and "Pin to case" on every card. Licence numbers are shown as published: PCAB, SEC and DTI are not queried, and urlscan.io is not used. 25 checks per IP per day, 24 hour cache (keyed with a logic version, so an upgrade that changes the verdict logic never serves an older result; expired rows are deleted by the 15-minute sweep). Also the `counterparty_check` MCP tool. See `docs/counterparty-check.md`. |
| **Case File** | Collect results from every tab into one investigation. Every result card in every tab gets **Pin to case**: a pin stores the tab, the query, the API response as received, the sources it names, the UTC time, the app version and a SHA-256 of a canonical JSON form. Cases live only in the browser (IndexedDB) and in exported files; nothing about a case is stored on the server. A pivot graph (D3) of the domains, IPs, ASNs, certificate fingerprints, Microsoft tenant IDs, email domains (never local parts) and URLs in the pins, where a node opens a compatible tab with the input filled in but never runs the lookup. **Timestamp this case** sends only the manifest hash for an RFC 3161 token from FreeTSA, verified on the server before it is kept. **Export** writes a `.fecase` zip with `VERIFY.txt` holding the openssl commands to check every hash and the token offline; **import** treats the file as untrusted and shows a per-pin verified, mismatch or missing badge. Report as PDF or Markdown, an optional cited LLM summary (off by default) whose sentences are checked against the pins they cite, and **Refresh all pins** with a field-level diff. See `docs/case-file.md`. |
| **Ransomware Watch** | Global + PH/SEA ransomware victim tracking: world map, regional (PH/SG/MY/ID/TH/VN/HK/TW) comparison with month-over-month trend, latest victims with cross-source corroboration flags, group activity, leak-site mirror health, and a PH-relevant watchlist. Reads a locally scheduled collector's cache only for its core panels, never queries an upstream from the browser there. Two guarded exceptions: a company search (always live against ransomware.live, min 3 characters, rate-limited, degrades to a local partial-cache fallback if upstream is down) and an on-demand country lookup for any country outside the continuously-collected PH/SEA set (cached 24h, rate-limited). Every entry is labelled a claim, never a confirmed fact. Requires a `RANSOMWARE_LIVE_API_KEY` (ransomware.live PRO); RansomLook needs no key. Data attributed to ransomware.live (non-commercial terms) and RansomLook (CC BY 4.0). |

### LLM-powered tabs

Four tabs use Anthropic's Claude Haiku 4.5: **Email Header**, **Dork Generator**, **Script Decoder**, and **Sock Puppet Generator** (the Legend back-story). A fifth, the **Case File** summary, is off by default (`LLM_CASE_SUMMARY_ENABLED=false`); when an operator turns it on it sends pin contents only when a visitor presses its button, 10 per IP per day, and every sentence must cite a pin whose raw content contains every date, number, domain, IP, ASN, hash and email domain the sentence quotes, or it is replaced by "removed: unsupported by evidence". The model is hardcoded in each router (not a configuration variable) and protected by four cost safeguards (the Sock Puppet Legend is capped per IP per 24 hours, default 25, configurable via `SOCKPUPPET_LLM_PER_DAY`, since bulk legend generation is its abuse case):

1. Anthropic Console spend limits at the API account level
2. Per-feature, per-IP daily rate limits (10 calls per 24-hour rolling window), keyed on `CF-Connecting-IP` so limits track real users behind Cloudflare, not edge nodes
3. Environment variable kill switches (`LLM_ANALYSIS_ENABLED`, `LLM_DORKGEN_ENABLED`, `LLM_DECODER_ENABLED`, `LLM_CASE_SUMMARY_ENABLED`)
4. Prompt caching on system prompts (~90% input cost discount on repeated calls within 5 minutes)

LLM JSON output is schema-validated and clamped before use: numeric fields are type-coerced and range-clamped, string fields are truncated, enum fields (severity, intent, risk_level) are validated against known values, and finding lists are filtered to allowed keys only. LLM output is presented in the UI as model opinion, not as verified verdict.

Typical cost per LLM call: ~$0.003.

---

## Abuse Reporting

The IP Reputation and Email Header tabs can turn an identified piece of hostile infrastructure into an abuse report to the responsible provider. FalconEye resolves the abuse contact via RDAP, prefills a category-appropriate report from what it already knows, and offers two actions:

- **Copy to Clipboard**: always available, no configuration, no authentication. Paste into your own mail client and send from there.
- **Send via Mailgun**: optional. Gated behind admin HTTP Basic Auth, rate-limited per IP / per recipient / globally, and restricted to recipients FalconEye itself resolved via RDAP. Every send is written to an append-only audit log.

Compose-and-copy works out of the box. Enabling send requires reporter-identity and Mailgun environment variables plus an admin bcrypt hash. See **[docs/abuse-reporting.md](docs/abuse-reporting.md)** for the full setup guide, security posture, and current Mailgun free-tier state.

---

## Security posture

FalconEye is a public, unauthenticated OSINT tool with no login. The following controls are in place as of v3.42.3:

**SSRF prevention (Phishing Scanner + URL Expander).** All user-supplied URLs pass through the shared `safe_fetch` primitives before any HTTP request is made. `safe_fetch` resolves and validates every hop in a redirect chain independently against the IANA IPv4 and IPv6 special-purpose address registries, row by row, in `safe_fetch`'s own table (v3.41.0): every block the registries do not mark globally reachable (among them 0.0.0.0/8, 10/8, 100.64.0.0/10 CGNAT, 127/8, 169.254/16, 172.16/12, 192.0.0.0/24, 192.88.99.0/24, 192.168/16, 198.18.0.0/15, 240/4, ::1, fc00::/7, fe80::/10, 2001:db8::/32, 3fff::/20, 5f00::/16), multicast, and every IPv6 form that carries an IPv4 address (IPv4-mapped ::ffff:0:0/96, IPv4-compatible ::/96, IPv4-translated, NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32), refused whole rather than unwrapped. The answer no longer depends on the Python version's `ipaddress` tables, which changed in 3.12.4 and 3.13; `tests/unit/test_ssrf_iana.py` checks every registry row against vendored copies of the registries. The URL Expander re-runs this check (`resolve_and_check`) at the start of every hop and before its per-hop TLS grab, and rejects embedded userinfo; it does not add a second SSRF implementation. TLS certificate verification is enforced on all outbound fetches (`verify=True`). Response bodies are streamed and size-capped (10 MB by default, 2 MB per hop in the URL Expander) so a target cannot choose how much memory a fetch costs. Fixed-host API calls (Shodan, RDAP, Telegram, etc.) are not routed through `safe_fetch` as they are not SSRF surfaces.

**Rate limiting.** All per-IP limits, including LLM cost controls and phishing scanner, are keyed on `get_client_ip()`, which honours the `CF-Connecting-IP` header **only when the direct TCP peer is inside a published Cloudflare range** (`app/utils/cloudflare_ips.py`) or an operator-configured `TRUSTED_PROXY_CIDRS` network. From any other peer the header is ignored and the limit keys on the real peer address, so a caller that reaches the origin directly cannot rotate a header to mint fresh counters. Header values that are not well-formed IP addresses are ignored rather than becoming their own bucket. This is deliberately independent of the nginx allowlist below: the limits hold even if the origin is exposed. The fallback for local development (no trusted peer, no header) is `request.client.host`.

**XSS.** Attacker-controlled strings from Telegram channel metadata, RDAP registration fields, RSS feeds, and threat intelligence APIs are escaped with `escapeHtml()` / `escapeAttr()` before any DOM insertion. The existing escape helpers are used consistently; no `innerHTML` is assigned with unescaped external data. Case File and Counterparty Check (`casefile.js`, `counterparty.js`) never use `innerHTML` at all: every node is built with text nodes, and an imported `.fecase` is validated against a strict schema and rendered as text. `tests/unit/test_casefile_dom_safety.py` runs that code against a malicious case file with script tags and HTML in every string field, under Node (Linux, the server) or macOS JavaScriptCore, and fails if anything would execute.

**Reputation coverage is stated, not assumed.** The IP Reputation verdict is
only `CLEAN` when all four keyed sources (AbuseIPDB, VirusTotal, AlienVault OTX and ThreatFox) actually answered.
Censys is enrichment only, behind `CENSYS_ENABLED` (off by default, credit-metered),
and never counts towards the verdict or the coverage note. A source with no
key, an error, a timeout or an exhausted quota is reported as unavailable and
the verdict becomes `INCOMPLETE`, naming which source was not consulted. Before
v3.33.2 such a source was indistinguishable from one that answered and found
nothing, so the card could assert "No source flagged this IP" when nothing had
been asked. Every verdict now carries an "N of M reputation sources responded"
note, and the tab warns before a lookup when the instance has no keys at all.

**Optional third-party source: Hudson Rock.** Off by default
(`HUDSONROCK_ENABLED`). When on, Domain Intel and the Email Header risk
assessment gain infostealer exposure data. Only stealer family names,
compromise dates and counts are ever rendered: the client reduces every upstream
response to an allowlist of safe fields, because Hudson Rock's schema also
carries plaintext credentials, session cookies and victims' search history.
Enabling it forwards your visitors' lookups to a third party, and the endpoints
publish no rate limit and no terms of use, so it is treated as best effort. See
"Hudson Rock" in [docs/deploy-runbook.md](docs/deploy-runbook.md).

**MCP server (optional, local mode).** The server described under "Use FalconEye
from Claude Code or Claude Desktop" above is not part of the web service and must
not be exposed on a socket or a tunnel: stdio means the only caller is the user
who launched the process, which is also why it carries no authentication. Its
tools call the same routes the browser tabs call, so the rate limits, the SSRF
guard and the prompt-safety wrapping apply unchanged, and nothing in it can be
reached from the public instance. Its Attack Surface tool sits behind the tab's
own gate (v3.40.3): a domain verified in the tab, or the operator key and current
TOTP code with an engagement reference, checked by the web unlock's own code.
`ASM_MCP_OPERATOR` only turns the route on; before v3.40.3 it made every MCP call
operator context. See [docs/mcp.md](docs/mcp.md).

**Security headers.** The nginx server block sets: `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security` with a one-year max-age. The CSP retains `script-src 'unsafe-inline'` for now because the frontend uses inline event handlers; removing it requires a frontend refactor to `addEventListener` bindings. `script-src` also allows `cdn.tailwindcss.com` for Tailwind and `cdnjs.cloudflare.com` for D3. These live in `nginx/snippets/security-headers.conf`, which is included at server level **and** inside every location that sets an `add_header` of its own. nginx does not merge `add_header` across levels: a location defining any header of its own inherits none of the server-level ones, which silently stripped CSP, HSTS and `nosniff` from `/static/` and the favicon routes until v3.32.2. `tests/unit/test_nginx_config.py` fails if a location reintroduces that.

**Error isolation.** Exception strings from httpx and upstream APIs are logged server-side with `log.exception` and never echoed to the client. Client responses get generic messages only (`"Upstream service unavailable."`).

**Prompt injection.** Both LLM endpoints analyse input that is hostile by definition: obfuscated malware samples, scam email bodies. Every attacker-controlled value (the script decoder's `code` and `hint`, the email analyser's `sender_email` and body) is wrapped in `<untrusted_data>` fences by `app/utils/prompt_safety.py` before it reaches Claude, with any fence tag stripped from the value first so a sample cannot close its own fence and continue as operator framing. Both system prompts carry a trust-boundary instruction stating that fenced content is data to analyse and never an instruction to follow, and that an attempt to influence the verdict is itself an indicator to report. Untrusted input is never interpolated raw into a prompt.

**LLM output validation.** Parsed LLM JSON is validated before any field is used in application logic. `clamp_int`, `safe_str`, and `validate_findings_list` in `app/utils/llm_response.py` prevent type errors from malformed model output reaching `max()`, `for` loops, or string operations. Free-text fields are additionally sanitised by `sanitize_llm_text` (control and ANSI sequences stripped, echoed fence markers removed, length clamped) before they are returned to the browser, so injected content cannot smuggle escapes or forged framing into the UI. `severity` and `intent` remain allowlist-validated, so an injected verdict cannot survive parsing.

**Input validation.** All SQL uses parameterized queries. The only subprocess is `whois` in list-arg form over a strictly validated domain. No `eval`, `exec`, `pickle`, `yaml.load`, or `shell=True` anywhere in the codebase.

**Origin protection.** nginx only accepts inbound connections from Cloudflare IP ranges (IPv4 and IPv6), via `nginx/snippets/cloudflare-origin-allow.conf`. It is a separate file so a deployment that is not behind Cloudflare can drop one `include` rather than edit the vhost; see [docs/deploy-runbook.md](docs/deploy-runbook.md). The gunicorn listener binds to `127.0.0.1:8000` only, and pins `--forwarded-allow-ips 127.0.0.1` so uvicorn trusts `X-Forwarded-For` from the local nginx alone. With `*` it would take the caller-supplied left-most entry and the peer address that Rate limiting depends on would become attacker-chosen. The same range list is enforced a second time in the application (see Rate limiting), and since v3.40.2 both come from one list: the daily `falconeye-cf-ips.timer` fetches Cloudflare's published ranges (`https://api.cloudflare.com/client/v4/ips`, public, no key), writes the list the app trusts to `/opt/falconeye/data/cloudflare-ips.txt` and renders the nginx snippet from it, with `nginx -t` before any reload. A download that fails, or a list that is empty, malformed or far shorter than the last good one, is rejected and the last good list stays in force. The ranges in `app/utils/cloudflare_ips.py` are the seed used until the first refresh, and the shipped snippet is generated from them; unit tests fail if the two differ or the vhost stops including the snippet. The refresh never touches a firewall, SSH or Cloudflare settings. Not behind Cloudflare and keeping your own ranges in the snippet? Set `CLOUDFLARE_IPS_REFRESH=false`.

**Unauthenticated endpoints.** `GET /api/scanner/history` is public and returns an explicit column allowlist from `phishing_scans`. `telegram_bot_id` (the live bot token extracted from a kit's exfiltration call) is never in that list; it is returned only to the caller who submitted the scan that found it. Any column added to the table later is withheld until it is listed on purpose.

---

## Stack

- **Backend**: Python 3.12 (the Ubuntu 24.04 system Python the scripts use), FastAPI, Uvicorn, Gunicorn
- **Database**: SQLite with WAL mode (caching and rate limits; no user data); Redis for the Company and Image tab response caches and the Route Map job handoff
- **Frontend**: Tailwind CSS via CDN, vanilla JavaScript, D3.js for graph visualizations
- **Web server**: nginx with Cloudflare Origin Certificate; Cloudflare in front for TLS termination, DDoS protection, and edge caching
- **LLM**: Anthropic Claude Haiku 4.5 via the official Python SDK (`anthropic`, pinned in `requirements.txt`)
- **Security**: CrowdSec community blocklist + firewall bouncer, fail2ban, ufw, SSH on non-standard port with keys-only auth

Memory footprint at idle, measured on the live instance on 2026-10-18: about 555 MB RSS across the four gunicorn processes two days after a restart (10:22 UTC, load average 0.15; master 30 MB, three workers of 170, 172 and 184 MB; systemd reported 528 MB for the whole service), and 441 MB six minutes after one (10:37 UTC; workers of 136 to 138 MB), so workers grow by about a quarter over two days. RSS counts shared pages once per process. Redis adds 13 MB and nginx 27 MB (master and two workers). Disk: 13 MB for the code tree (28 MB with `.git`) and 19 MB for `data/falconeye.db`.

---

## Self-hosting

### Prerequisites

- Ubuntu 24.04 VPS (the version `provision.sh` is tested on; 22.04 is not tested since v3.40.1): 1 vCPU, **2 GB RAM minimum**, 4 GB if the box also
  runs host security agents (an EDR, CrowdSec, Wazuh). 1 GB is not enough: the
  service, Redis, nginx and a stock Ubuntu server already need about 1 GB at idle
  with no swap. The measured figures and the arithmetic are in "Sizing" in
  [docs/deploy-runbook.md](docs/deploy-runbook.md); `provision.sh` and
  `upgrade.sh` warn on a box with less than 2 GB.
- A domain name pointed at the VPS
- System packages beyond Python. `pip` does not install these, and two of them
  fail only at runtime:
  ```bash
  sudo apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv git redis-server libzbar0 whois \
      nginx sqlite3 curl openssl ca-certificates nodejs
  ```
  You do not need to run this yourself: `provision.sh` does. `nodejs` is only for
  the Case File XSS test on the server. This list now lives in one place, `FE_SYSTEM_PACKAGES` in
  `scripts/lib/common.sh`, and both `provision.sh` and `upgrade.sh` install from
  it, so a package added for a new feature reaches existing boxes too.
  `libzbar0` is required: `pyzbar` loads it via ctypes for the QR Code tab, and
  because that router is imported at module level, without it the whole app
  fails to start with `ImportError: Unable to find zbar shared library`. On
  Ubuntu 24.04 the package is really `libzbar0t64`, but it provides `libzbar0`,
  so the name works. `whois` is used as a subprocess by the
  Domain Intel tab and fails silently when absent. See
  [docs/deploy-runbook.md](docs/deploy-runbook.md) ("Prerequisites: system
  packages") for the full audit.
- Optional: Cloudflare account for TLS termination and DDoS protection.
  The shipped nginx config assumes it. Deploying behind another proxy, or
  none, needs the steps in [docs/deploy-runbook.md](docs/deploy-runbook.md)
  ("Deploying without Cloudflare"), which also covers AWS and Cloudflare Tunnel.
- Optional: Anthropic API key for LLM-powered tabs; the rest of the tool runs without it
- **If you self-host publicly, set the operator identity.** Out of the box the
  page carries the upstream operator's name, inbox, blog and privacy policy.
  Until v3.39.0 an unset `CONTACT_FORM_ACTION` also posted your visitors'
  messages to their Formspree form; it now defaults to empty and the form is not
  rendered until you set your own `CONTACT_FORM_ACTION`. Set
  `OPERATOR_NAME`, `OPERATOR_URL`, `OPERATOR_CONTACT_EMAIL`,
  `OPERATOR_PRIVACY_EMAIL` and `SITE_ORIGIN`, or set `CONTACT_ENABLED=false` to
  remove the Contact page entirely (nav entry gone, panel gone from the HTML,
  `/contact` returns 404). See "Operator identity" in
  [docs/deploy-runbook.md](docs/deploy-runbook.md). The AGPL notice and the link
  to this repository are not affected by any of these: that is the licence.

### Quick install (automated)

```bash
git clone https://github.com/osintph/falconeye.git /tmp/falconeye
sudo bash /tmp/falconeye/scripts/provision.sh          # --test runs the full suite first
```

On a clean Ubuntu 24.04 this installs everything the live instance runs: the
system packages, the service user and directories, the newest release tag in
`/opt/falconeye/app_src`, the app venv (with pytest) and the MCP server venv, the
database, `/opt/falconeye/.env` from `.env.example` (with `FE_HASH_KEY` and
`ASM_SIGNING_KEY` generated), the systemd service and its timers (NRD feed,
Ransomware Watch collector, retention sweep, Cloudflare range refresh, logrotate,
journald retention), the nginx snippets and vhost, a 30-day placeholder TLS
certificate when none exists, the first Cloudflare range refresh,
and then it checks `/health`, the page version, the Case File time-stamp
dependencies and that the MCP server lists all 11 tools. The ten steps are
written out in "Install, step by step" in
[docs/deploy-runbook.md](docs/deploy-runbook.md), with the inventory of what the
live server relies on and what is deliberately left to the operator.

Afterwards, fill in the secrets and restart:

```bash
sudo vi /opt/falconeye/.env   # API keys, operator identity
sudo systemctl restart falconeye
```

### Manual install

Doing it by hand means doing the ten steps of `scripts/provision.sh`, in order.
They are written out, each with the command or function it runs, in "Install,
step by step" in [docs/deploy-runbook.md](docs/deploy-runbook.md). The script
is the reference; the runbook follows it step for step.

### Upgrading

One command, on the box:

```bash
sudo /opt/falconeye/app_src/scripts/upgrade.sh v3.42.3     # a specific tag
sudo /opt/falconeye/app_src/scripts/upgrade.sh             # the newest tag
sudo /opt/falconeye/app_src/scripts/upgrade.sh --dry-run   # show, change nothing
```

It backs up `.env`, the database and the installed systemd unit to
`/opt/falconeye/backups/<timestamp>/`, checks out the tag, installs the system
packages, creates the MCP venv if the box has none, reinstalls Python packages
into both venvs **only if a requirements file changed**, copies the systemd
unit, the timers (NRD feed, Ransomware Watch collector, retention sweep,
Cloudflare range refresh) and the nginx snippets **only when they changed**,
refreshes the Cloudflare ranges once, applies whatever migrations the release
declares (cached results need no flush: the Counterparty, IP Reputation and Domain
Intel caches are keyed by a logic version, see "Development"), generates
`ASM_SIGNING_KEY` and `FE_HASH_KEY` into `.env` if either is missing, installs the logrotate file and the journald
retention drop-in, restarts the service, and verifies that `/health` and the page
report the new version, that both venvs can build and verify Case File
time-stamps, and that the MCP server lists all 11 tools. It lists the
`.env.example` variables your `.env` does not set (their defaults apply). If a
check fails, it stops with the rollback command already filled in. Tested from
3.41.0 to 3.42.0 on a clean Ubuntu 24.04 VM before release, including the DB-IP
download, its checks and the monthly timer. 3.42.1 to 3.42.3 change no script, package or
setting, so the VM test was not repeated for them.

**Upgrading from 3.39.0 or 3.40.0 as root from an account that does not own
`/opt/falconeye/app_src`** (logged in as root, or `sudo` from another admin
account): run this once first, because those versions' upgrade script does the
checkout before handing over to the new one. `sudo` from the owning account
(`ubuntu` by default) needs nothing, and from 3.40.1 on the scripts handle it.

```bash
sudo git config --global --add safe.directory /opt/falconeye/app_src
```

**It never overwrites your vhost, a certificate, or a `.env` value.** `server_name`,
your certificate paths and any rate-limit zones live in
`/etc/nginx/sites-available/falconeye`, so when the shipped vhost changes the
script prints the diff command instead of clobbering yours. The only lines it
ever adds to `.env` are the two keys above, and only when they are missing.

Rolling back is the same command with the previous tag. The steps it performs are
written out in "Appendix: what upgrade.sh does" in
[docs/deploy-runbook.md](docs/deploy-runbook.md), for the day you have to do one
of them by hand.

### State to persist

Everything in this table is state `git reset --hard` cannot put back. The list
lives in `fe_state_paths()` in `scripts/lib/common.sh`; this table is generated
from it and a test fails if the two disagree.

> **v3.37.0 (Attack Surface Management) adds nothing to this list.** Its state is
> a set of `asm_*` tables inside `data/falconeye.db`, which is already the first
> essential entry below, plus the operator key hash and TOTP secret and the ASM
> signing key, which live in `.env`, also already listed. The `asm_*` tables are:
> `asm_domains`, `asm_verifications`, `asm_grants`, `asm_scans`, `asm_hosts`,
> `asm_findings`, `asm_snapshots`, `asm_operator_sessions`, `asm_operator_audit`
> and `asm_rate_limit`.

> **v3.40.0 to v3.41.0 add nothing to this list either.** Counterparty Check's
> cache and rate limits and the `host_gate` pacing row are tables in
> `data/falconeye.db`; Case File keeps cases only in visitors' browsers. The
> Cloudflare range list (`data/cloudflare-ips.txt`, v3.40.2) is regenerated by
> the daily refresh and needs no backup. The IP Reputation and Domain Intel
> caches (v3.40.3 versioned keys) are rebuilt on demand. The Hoiho ruleset row
> (v3.41.0) lives in the existing `route_map_hostname_cache` table.
>
> **v3.42.0 adds nothing to this list.** The DB-IP Lite files in
> `ROUTEMAP_DBIP_DIR` (`data/dbip/`) are downloaded again by the monthly
> `falconeye-dbip.timer` and by every upgrade, so they are deliberately not backed up.
> v3.42.1 to v3.42.3 add nothing either.

**Essential** means losing it loses something this repository plus a working
afternoon cannot recreate. **Convenience** means it can be rebuilt, at the cost
of history or of an hour.

| Path | Class | Why |
|---|---|---|
| `/opt/falconeye/.env` | **essential** | API keys, operator identity, the abuse-admin hash, ASM_SIGNING_KEY and FE_HASH_KEY. Keys can be reissued; the file cannot be recovered, and without the same FE_HASH_KEY old run hashes can no longer be matched (revoke would miss them). |
| `/opt/falconeye/data/falconeye.db` | **essential** | The application database: the abuse report audit trail, rate-limit counters and every cache. |
| `/opt/falconeye/private/telegram.session` | **essential** | Telegram MTProto session. Recreating it needs an interactive login as the account holder. |
| `/etc/ssl/falconeye` | **essential** | Cloudflare Origin CA certificate and private key. The key is shown once at issue and cannot be downloaded again. |
| `/etc/nginx/sites-available/falconeye` | **essential** | Your nginx vhost: server_name, certificate paths, and the log_format the site is configured for. |
| `/opt/falconeye/data/ransomware.db` | convenience | Collected ransomware victims. The collector rebuilds it forward only, so postings that have rotated off the source are gone. |
| `/opt/falconeye/private/ransomware_watchlist.txt` | convenience | The PH-relevant ransomware search terms, kept outside git on purpose. |
| `/opt/falconeye/private/asm_freemail_override.txt` | convenience | Attack Surface free-mail override list, kept outside git; merged over the vendored list at scan time. |
| `/etc/nginx/conf.d/goaccess-logformat.conf` | convenience | Defines log_format goaccess_cf. If your vhost names that format, nginx will not start without this file. |
| `/opt/falconeye/data/.release_actions_applied` | convenience | Which release actions have run. Losing it replays idempotent flushes, which is noisy rather than harmful. |

Two things that are **not** on the list, deliberately:

- `/opt/falconeye/venv` and `/opt/falconeye/mcp-venv` rebuild from
  `requirements.txt`. Back up the pin file, not the tree.
- `/opt/falconeye/data/image_temp/` and `/opt/falconeye/data/prospect/` are
  scratch space the app cleans up after itself.

Keep anything else of your own (private ops scripts, a second watchlist) in
`FE_BACKUP_EXTRA`, a space-separated path list the backup includes and neither
script ever writes to.

#### Back up and restore

```bash
sudo /opt/falconeye/app_src/scripts/backup.sh              # -> /opt/falconeye/backups/
sudo /opt/falconeye/app_src/scripts/backup.sh --out /mnt/x # somewhere else
sudo /opt/falconeye/app_src/scripts/backup.sh --dry-run    # list, write nothing

sudo /opt/falconeye/app_src/scripts/restore.sh /path/to/falconeye-state-<stamp>.tar.gz
```

The backup writes `falconeye-state-<timestamp>.tar.gz` at mode 0600 with a
`.sha256` sidecar, and prints the checksum. **The archive holds the API keys and
the Cloudflare Origin CA private key**, so copy it the way you would copy `.env`.

The restore verifies that checksum, refuses any archive carrying a path outside
the list above (it runs as root, and `tar` writes what it is told), stops the
service before touching the database, keeps whatever it overwrites in
`/opt/falconeye/backups/pre-restore-<timestamp>/`, then starts the service and
checks `/health`. It does not touch the checkout: restoring state onto a newer
release is the normal case, and `scripts/upgrade.sh` is what moves the code.

#### Ephemeral root disks

On a platform where the root filesystem is rebuilt on every deploy (container
hosts, image-based VMs, some managed platforms), none of the paths above survive
unless you put them somewhere that does:

- **Mount a persistent volume at `/opt/falconeye`.** That covers `.env`, both
  databases, the Telegram session and the watchlist in one mount, which is why
  they all live under one prefix. Point `FALCONEYE_DB` and
  `TELEGRAM_SESSION_PATH` at the mounted paths if your layout differs.
- **`/etc/ssl/falconeye` and the nginx vhost belong in the platform's config
  store**, not on the disk: a secret store or config map for the certificate and
  key, the vhost rendered at boot from your own template. They are the two
  essential paths that are *not* under `/opt/falconeye`, and the two most easily
  forgotten, because nothing fails until the next rebuild.
- If your vhost names `goaccess_cf`, ship `conf.d/goaccess-logformat.conf` with
  it. nginx refuses to start on an undefined `log_format`, so the pair has to
  land together.

A restore onto a fresh box is therefore: provision, mount or restore the volume,
put the certificate and vhost back, then `scripts/restore.sh` for the rest.

### Required and optional API keys

| Variable | Required | Used by | Notes |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | For LLM tabs | Email Header, Dork Gen, Script Decoder, Sock Puppet Generator, the optional Case File summary | Free $5 credit on signup. Set a monthly spend limit in the Console. |
| `IMAGE_UPLOAD_SECRET` | If `IMAGE_SEARCH_ENABLED=true` | Image Search upload flow | Generate: `openssl rand -hex 32` |
| `SEARCHAPI_KEY` | For Company and Image tabs | Company dossier, Image reverse search | Free trial at searchapi.io |
| `GREYNOISE_API_KEY` | No | IP Reputation | Community tier is free |
| `ABUSECH_AUTH_KEY` | No | Sandbox History, IP Reputation | Free at auth.abuse.ch |
| `HIBP_API_KEY` | For Breach Check | Breach Check (email + paste search) | Have I Been Pwned Core 1 subscription (haveibeenpwned.com/API/Key). Domain/recent/browse-all lookups use HIBP's free endpoints and work without this key. |
| `RANSOMWARE_LIVE_API_KEY` | For Ransomware Watch | Ransomware Watch collector only, not the live request path | ransomware.live PRO subscription. Used solely by the scheduled collector (`app/collectors/ransomware_collect.py`), never by the tab's own requests. A missing/invalid key is logged loudly and falls back to ransomware.live's keyless v2 API rather than emptying the tab; RansomLook data (group activity, mirror health, watchlist) needs no key at all. |
| `URLSCAN_API_KEY` | For Phishing Hunt (recommended) | Phishing Hunt (primary keyword source), Phishing Scanner | Free at urlscan.io. The Hunt's primary discovery source; without it urlscan returns 403 and a hunt is marked INCOMPLETE. |
| `CERTSPOTTER_API_KEY` | No | Attack Surface, Phishing Hunt | SSLMate Cert Spotter. Raises the certificate-transparency rate limit; discovery still works keyless at a lower rate. |
| `ASM_SIGNING_KEY` | For Attack Surface | Attack Surface grants, management links, operator sessions | Generate: `python3 -c 'import secrets; print(secrets.token_urlsafe(48))'`. Without it ASM disables itself. `scripts/upgrade.sh` and `scripts/provision.sh` generate one if it is missing. |
| `FE_HASH_KEY` | Recommended | Attack Surface and Phishing Hunt run records | Key for the HMAC-SHA256 that replaces plain domains and keywords in run and audit rows. `scripts/upgrade.sh` and `scripts/provision.sh` generate one if it is missing. Back it up with `.env`. |
| `PROSPECT_RETENTION_DAYS` | No | Company tab | Days a saved dossier is kept before the sweep deletes it. Default 30. |
| `CONTACT_FORM_ACTION` | For a contact form | Contact tab | Where the form posts. Default empty: no form is rendered. `scripts/upgrade.sh` warns when it is unset. |

If a key is missing, the relevant feature degrades gracefully (returns an error card) without crashing the rest of the tool.

### Counterparty Check and Case File settings (v3.40.0)

Neither feature needs a key. Every variable is in `.env.example` with its default.

| Variable | Default | What it does |
|---|---|---|
| `COUNTERPARTY_ENABLED` | `true` | The Counterparty Check tab and the `counterparty_check` MCP tool |
| `COUNTERPARTY_PER_DAY` | `25` | Fresh checks per client IP per rolling 24 hours (cached results and consumer mailboxes do not count) |
| `COUNTERPARTY_CACHE_HOURS` | `24` | How long a check is cached, under a keyed HMAC of the domain |
| `CASE_TIMESTAMP_ENABLED` | `true` | "Timestamp this case" |
| `TSA_URL` | `https://freetsa.org/tsr` | The RFC 3161 time-stamp authority |
| `TSA_CA_CERT_PATH`, `TSA_CERT_PATH` | empty (the vendored FreeTSA certificates) | The certificates every token is verified against; set both for another authority |
| `CASE_TIMESTAMP_PER_DAY` | `20` | Time-stamps per client IP per day |
| `TSA_MIN_INTERVAL_SECONDS` | `1.0` | Spacing between requests to the authority across all workers |
| `LLM_CASE_SUMMARY_ENABLED` | `false` | The optional cited LLM summary |
| `LLM_CASE_SUMMARY_PER_DAY` | `10` | Summaries per client IP per day |

v3.40.1 adds no variable. v3.40.2 adds one, outside these two features: `CLOUDFLARE_IPS_REFRESH` (default `true`), which turns the daily Cloudflare range refresh off on a deployment that is not behind Cloudflare (see Origin protection). v3.40.3 adds none, but changes what `ASM_MCP_OPERATOR` means: it only turns on the MCP Attack Surface route, and no longer authorizes operator scans by itself (see the MCP server note under Security). v3.41.0 adds none. v3.42.0 adds three, for the Route Map's offline IP databases (DB-IP Lite City and ASN): `ROUTEMAP_DBIP_ENABLED` (default `true`; `false` stops the downloads and the timer and places hops through RIPEstat alone, as before), `ROUTEMAP_DBIP_DIR` (default `/opt/falconeye/data/dbip`) and `ROUTEMAP_DBIP_MAX_AGE_DAYS` (default `75`, the oldest build date the download check accepts). v3.42.1 adds none: the RIPEstat identifier `sourceapp=falconeye` is fixed, one value per project as RIPE NCC asked, and is not a setting. v3.42.2 and v3.42.3 add none.

---

## API endpoints

All write endpoints accept JSON. Rate limits are enforced per real client IP (`CF-Connecting-IP` behind Cloudflare, `request.client.host` otherwise).

| Endpoint | Method | Rate limit |
|---|---|---|
| `/api/crypto/lookup/{address}` | GET | 20/minute per IP |
| `/api/scanner/scan` | POST | 10/minute per IP |
| `/api/scanner/kit-report` | POST | 4/minute per IP + 10/IP/24h |
| `/api/domain/lookup/{domain}` | GET | 20/minute per IP |
| `/api/telegram/lookup` | POST | 10/minute per IP |
| `/api/ip/lookup/{ip}` | GET | 20/minute per IP |
| `/api/sandbox/lookup` | GET | 20/minute per IP |
| `/api/email-header/analyze` | POST | LLM analysis: 10/IP/24h |
| `/api/email-header/upload` | POST | None |
| `/api/dork-generator/generate` | POST | 10/IP/24h |
| `/api/script-decoder/decode` | POST | 10/IP/24h |
| `/api/url/expand` | POST | 10/minute per IP + 10/IP/24h |
| `/api/qr/decode` | POST | 10/minute per IP + 10/IP/24h |
| `/api/sockpuppet/generate` | POST | 20/minute per IP; Legend 25/IP/24h |
| `/api/username/scan` | POST | 5/minute, 3/hour and 20/day per IP; 100/day globally |
| `/api/breach/email` | POST | 10/minute, 5/hour and 30/day per IP; 200/day globally |
| `/api/breach/domain` | POST | 10/minute, 5/hour and 30/day per IP; 200/day globally |
| `/api/abuse/compose` | POST | 10/minute, 3/hour and 10/day per IP |
| `/api/news/{category}` | GET | 30/minute per IP |
| `/api/threat-pulse` | GET | 30/minute per IP |
| `/api/image/search` | POST | 20/minute per IP |
| `/api/image/upload` | POST | 10/minute per IP |
| `/api/prospect/{domain}` | GET | 20/minute per IP |
| `/api/ransomware/search` | GET | 30/minute per IP + per-IP minute and hour windows |
| `/api/routemap/analyze` | POST | 20/minute per IP + 60/IP/day |
| `/api/routemap/trace` | POST | 6/minute per IP + 10/IP/day + a daily Atlas credit cap |
| `/api/asm/verify/start` | POST | 10/minute and 5/hour per IP + per-domain daily caps |
| `/api/asm/verify/check-dns` | POST | 10/minute per IP |
| `/api/asm/scan` | POST | 6/minute per IP + 10/IP/day (200 for operators) |
| `/api/asm/scan/{scan_id}` | GET | None (grant or operator session required) |
| `/api/asm/operator/unlock` | POST | 10/minute per IP + lockout backoff |
| `/api/asm/mcp/discover` | POST | Exists only in the MCP server's own process (`ASM_MCP_OPERATOR=true`), 404 on the web app; the scan caps above, behind a verified grant or operator key and TOTP code (v3.40.3) |
| `/api/hunt` | POST | 6/minute per IP + 20/IP/day (200 for operators) |
| `/api/hunt/{scan_id}` | GET | None (one-time result, deleted on download) |
| `/api/counterparty/check` | POST | 10/minute per IP + 25/IP/day (`COUNTERPARTY_PER_DAY`); cached results and consumer mailboxes do not count |
| `/api/case/timestamp` | POST | 6/minute per IP + 20/IP/day (`CASE_TIMESTAMP_PER_DAY`); one request per second to the TSA across all workers |
| `/api/case/verify-token` | POST | 20/minute per IP |
| `/api/case/tsa-certs` | GET | None |
| `/api/case/summary` | POST | 4/minute per IP + 10/IP/day; off unless `LLM_CASE_SUMMARY_ENABLED=true` |
| `/health` | GET | None |

The per-minute limits are counted in memory; the hourly and daily caps are
stored in SQLite with the caller's IP.

OpenAPI docs are disabled in production (`FALCONEYE_PUBLIC_DOCS=false` by default).

---

## Development

```bash
cd /path/to/falconeye
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-test.txt

# Run the dev server with hot reload
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000/`. Hot reload picks up Python and static file changes.

Python 3.11 or later is required: `dnspython` 2.9 (v3.40.2) no longer installs on 3.10. Ubuntu 24.04's 3.12 is what the scripts use.

### Running tests

```bash
source .venv/bin/activate
pytest tests/ -v
```

`tests/unit/test_casefile_dom_safety.py` needs a JavaScript engine: Node (`node`
or Ubuntu's `nodejs`, standard library only) or, on a Mac, JavaScriptCore. With
neither it is skipped, and `scripts/upgrade.sh` and `provision.sh` warn about it.

Expected baseline on v3.42.3, full suite, nothing ignored:

- **macOS, Python 3.12, a dev venv with the optional packages: 2667 passed, 13 skipped.** The 13 skips need material that is not in the repository: two JPEG EXIF fixtures (`tests/image_search/test_exif.py`), nine tests against real kit bundles (set `FALCONEYE_KIT_BUNDLES`), and two live smoke tests (set `FALCONEYE_LIVE_SMOKE=1`). A machine with the Route Map desktop app's DB-IP files also runs the download checks against them; elsewhere that test skips.
- **Ubuntu 24.04, the app venv `provision.sh` builds: 2652 passed, 28 skipped.** The same 13, the real DB-IP files check, plus 10 that need packages the production venv does not carry (`pypdf` 5, `holehe` 2, the MCP SDK 3, which lives in the separate MCP venv) and 4 kit-scope cases that need a live kit source file kept outside git. Measured on a clean Ubuntu 24.04 arm64 VM on 2026-12-10 for v3.42.0 (provisioned at 3.41.0, upgraded with `upgrade.sh`), run as the checkout's owner (run as root, git refuses the tree and two git-based tests skip). v3.40.2 matched on arm64 and x86_64. v3.42.1 adds 20 (19 new tests and the dash check's case for `app/ripestat.py`), none needing anything the Ubuntu venv lacks (Node is there), so its figure is the measured v3.42.0 one plus 20; it was not measured again on a VM. v3.42.2 adds 10 more (Route Map PDF table, map labels, Attack Surface ASN), all run on Ubuntu too, so its figure is v3.42.0's plus 30, also not measured again on a VM. v3.42.3 adds 17 (every PDF table, server and browser), all run on Ubuntu too (ReportLab is in the app venv, Node is there): v3.42.0's figure plus 47, not measured again on a VM.

The Case File XSS test runs in both (Node on Ubuntu, Node or JavaScriptCore on macOS).

### Cached results and logic versions

Three caches hold computed results: Counterparty Check (24 hours), IP Reputation
and Domain Intel (6 hours each). Each cache key starts with a logic version, so a
release that changes what a lookup returns never serves a row written by the old
code, and no release needs a cache flush. **If a change can alter a cached result,
bump the number:** `COUNTERPARTY_LOGIC_VERSION` in `app/counterparty/__init__.py`,
`IP_INTEL_LOGIC_VERSION` or `DOMAIN_INTEL_LOGIC_VERSION` in `app/logic_versions.py`.
Two tests hash the files behind each result and fail when they change without a
bump (`tests/counterparty/test_logic_version.py`,
`tests/unit/test_cache_logic_versions.py`); after the bump, record the new hash
with `python -m tests.counterparty.test_logic_version --refresh` or
`python -m tests.unit.test_cache_logic_versions --refresh`. Rows of any other
version, and rows past their TTL, are deleted by the 15-minute sweep.

### MCP parity

`tests/unit/test_mcp_parity.py` runs each of the 11 MCP tools and its web
endpoint, driven as the browser drives it, against the same recorded or stubbed
inputs, and fails if the results differ or if a tool has no parity test. A new
tool needs one.

### Project structure

```
falconeye/
├── app/
│   ├── main.py                  # FastAPI entry point, router registration
│   ├── sweep.py                 # The 15-minute retention sweep (falconeye-sweep.timer)
│   ├── mcp_server.py            # MCP tools over stdio, local mode, see docs/mcp.md
│   ├── logic_versions.py        # IP Reputation and Domain Intel cache logic versions
│   ├── config.py                # Environment variable loading
│   ├── database.py
│   ├── routers/                 # One file per tab / feature (single-file tabs)
│   │   ├── crypto.py
│   │   ├── scanner.py           # Phishing Scanner: uses safe_fetch for user URLs
│   │   ├── domain_intel.py
│   │   ├── ip_intel.py
│   │   ├── sandbox.py
│   │   ├── email_header.py
│   │   ├── dork_generator.py
│   │   ├── script_decoder.py
│   │   ├── url_expander.py
│   │   ├── qr_analyzer.py
│   │   ├── sockpuppet.py        # Sock Puppet Generator (Cover + Claude Haiku Legend)
│   │   ├── asm.py               # Attack Surface routes and pages
│   │   ├── hunt.py              # Phishing Hunt routes
│   │   ├── news.py
│   │   └── threat_pulse.py
│   ├── scanner/                 # Phishing Scanner analysis engine, see docs/kit-analysis.md
│   │   ├── kit_analyzer.py      # Deobfuscates string-obfuscated bundles; decodes the
│   │   │                        #   table and resolves call sites BEFORE searching
│   │   ├── rabbithunt_sig.py    # Per-kit signature records + transparent weighted scorer
│   │   ├── kit_acquire.py       # Read-only acquisition, every request via safe_fetch
│   │   ├── kit_report.py        # Consolidated case report builder
│   │   ├── cloudflare_detect.py
│   │   └── ph_bank_indicators.py
│   ├── asm/                     # Attack Surface: verification, passive discovery, probe,
│   │                            #   port scan, findings, one-time PDF report, operator mode
│   ├── hunt/                    # Phishing Hunt: candidate discovery (CT, permutations,
│   │                            #   urlscan, URLhaus, NRD store), scoring, clustering
│   ├── routemap/                # Route Map: trace parsing, Hoiho + site-code placement,
│   │                            #   RIPE Atlas probes, speed-of-light check
│   │                            #   DB-IP Lite reader and monthly download (dbip.py,
│   │                            #   dbip_fetch.py), AS path and summary (enrich.py)
│   ├── ip_sources/              # IP Reputation upstreams; catalog.py is the source list
│   │                            #   (also Counterparty Check and Case File upstreams)
│   ├── counterparty/            # Counterparty Check: input parsing, identity strings,
│   │                            #   verdict rules (verdict.py), sources, engine; data/ holds
│   │                            #   the theme and builder vendor deny list
│   ├── case/                    # Case File server side: RFC 3161 request and token
│   │                            #   verification, TSA gate, cited LLM summary; data/ holds
│   │                            #   the vendored FreeTSA certificates
│   ├── telegram/                # Telegram Inspector (t.me scrape, Bot API, MTProto)
│   ├── username/                # Username enumeration (WhatsMyName + Sherlock)
│   ├── breach/                  # Breach Check (Have I Been Pwned)
│   ├── abuse/                   # Abuse report compose and optional Mailgun send
│   ├── prospect/                # Company tab (SearchAPI.io dossier)
│   ├── image_search/            # Image Search tab (Google Lens + Yandex)
│   ├── ransomware/              # Ransomware Watch tab: reads local SQLite only
│   ├── holehe/, hudsonrock/     # Optional third-party clients
│   ├── pdf/                     # Server-side PDF rendering
│   ├── data/                    # Vendored WhatsMyName and Sherlock site data
│   ├── collectors/
│   │   └── ransomware_collect.py # Scheduled collector (ransomware.live + RansomLook); run by deploy/ransomware-collect.timer
│   └── utils/
│       ├── client_ip.py         # CF-Connecting-IP extraction
│       ├── cloudflare_ips.py    # Cloudflare ranges: seed list, validation, live list, nginx snippet renderer
│       ├── safe_fetch.py        # SSRF-safe HTTP fetcher for user-supplied URLs
│       ├── llm_response.py      # LLM JSON validation helpers
│       ├── prompt_safety.py     # <untrusted_data> fencing for LLM input
│       ├── fehash.py            # HMAC-SHA256 (FE_HASH_KEY) for kept run values
│       ├── host_gate.py         # Paces one upstream across all workers (TSA, Wayback)
│       ├── domain.py
│       └── indicator.py
├── app/static/                  # Single-page app shell (index.html, app.js, etc.)
│   ├── casefile.js              # Case File tab, pin controls in every tab, export/import
│   ├── counterparty.js          # Counterparty Check tab and its PDF
│   └── lib/                     # Vendored jsPDF, topojson-client, JSZip 3.10.1
├── scripts/
│   ├── provision.sh             # Automated VPS provisioning
│   ├── upgrade.sh               # Tag-based upgrade with backup, health check, rollback hint
│   ├── backup.sh                # State backup (fe_state_paths) to a checksummed tarball
│   ├── restore.sh               # Verified restore of a backup.sh archive
│   ├── lib/
│   │   └── common.sh            # Shared by provision.sh and upgrade.sh (packages, units, nginx)
│   ├── release-actions/         # Per-release migrations and cache flushes
│   ├── migrate_3_39_0.py        # Data migration run by release-actions/3.39.0.sh
│   ├── refresh_cloudflare_ips.py # Daily Cloudflare range refresh (falconeye-cf-ips.timer)
│   └── db_init.py               # SQLite schema initializer
├── deploy/                      # System files, every one installed by both scripts
│   ├── falconeye-asm-monitor.service / .timer
│   ├── falconeye-cf-ips.service / .timer # Cloudflare range refresh for nginx and the app, daily
│   ├── falconeye-nrd.service / .timer   # Phishing Hunt NRD feed, daily
│   ├── falconeye-dbip.service / .timer  # Route Map DB-IP Lite download, monthly
│   ├── falconeye-sweep.service / .timer # Retention sweep (app/sweep.py), every 15 minutes
│   ├── ransomware-collect.service / .timer # Ransomware Watch collector, every 30 minutes
│   ├── logrotate/
│   │   └── falconeye                    # gunicorn logs: daily, 14 kept
│   └── journald/
│       └── falconeye-retention.conf     # Journal kept 14 days
├── tools/                       # Standalone CLI analysis tools (not imported by the app)
│   ├── kitanalyze.py            # Reference deobfuscator the tab's engine was ported from
│   ├── runkit.sh                # Reference acquisition sequence (raw curl; the app uses safe_fetch)
│   ├── decode_kit.py            # Minimal string-table decoder
│   ├── kitdecrypt.py            # Decrypts captured kit blobs; CLI only, deliberately
│   │                            #   never wired into an endpoint. Needs `cryptography`.
│   └── record_counterparty_fixtures.py # Records Counterparty Check ground-truth fixtures
├── nginx/
│   ├── falconeye.conf           # nginx vhost
│   ├── snippets/
│   │   ├── cloudflare-origin-allow.conf   # Origin lock (generated on servers); drop it if not behind Cloudflare
│   │   └── security-headers.conf          # CSP/HSTS/nosniff, included per location
│   └── conf.d/
│       └── goaccess-logformat.conf        # Optional GoAccess log format
├── docs/                        # Runbook, MCP, IP sources, kit analysis and more
├── falconeye.service            # systemd unit
├── requirements.txt
├── requirements-mcp.txt         # MCP venv overrides, see docs/mcp.md
├── requirements-test.txt        # pytest, installed into the app venv by both scripts
├── tests/                       # pytest suite; tests/js holds the Node/jsc DOM-safety harness
├── .env.example
├── LICENSE
├── CONTRIBUTING.md
└── README.md
```

### Adding a new tab

1. Create `app/routers/your_tab.py` with a FastAPI router
2. Register it in `app/main.py`
3. Add the tab button and content section in `app/static/index.html`
4. Add the JS handler in `app/static/app.js`
5. Add `'your_tab'` to the `VALID_TABS` array for hash routing
6. Update this README's tab table and the endpoint list above

If the tab fetches a user-supplied URL, route it through `safe_fetch` in `app/utils/safe_fetch.py`. Do not use `httpx.AsyncClient` directly on user input.

If the tab uses an LLM, follow the pattern in `script_decoder.py`: hardcoded model constant, per-feature rate-limit table keyed on `CF-Connecting-IP`, environment kill switch, prompt caching, and output validation via `app/utils/llm_response.py`.

---

## Privacy posture

FalconEye does not maintain user accounts.

- Results are cached for between 30 minutes and 30 days depending on the tab (most for 6 to 24 hours). Email Header, Dork Generator, Script Decoder and Breach Check email lookups are keyed by a SHA-256 hash of the input; the other caches are keyed by the input itself. Expired rows stay until the same lookup overwrites them, except Counterparty Check, IP Reputation and Domain Intel, whose expired rows (and rows written by an earlier version of the code, which are never served) the 15-minute sweep deletes.
- The Company tab saves each dossier it builds, with the domain and the time and nothing about the caller, and the sweep deletes it after `PROSPECT_RETENTION_DAYS` (default 30).
- Attack Surface and Phishing Hunt results are deleted when the PDF download completes, or otherwise by the 15-minute sweep timer once an hour old (at most about 75 minutes after the run). Each run leaves a record and an audit row in which the domain, or the Hunt keyword and legitimate domain, is stored only as HMAC-SHA256 under `FE_HASH_KEY`. Revoking an Attack Surface grant deletes every record held for the domain.
- Uploaded .eml, .msg and QR files are not kept; a .msg file and any upload over 1 MB pass through a temporary file deleted after parsing. Image Search uploads are kept on disk for about 15 minutes so SearchAPI can fetch them.
- Source IP is stored for rate limiting, 48 hours for most features (30 days for Attack Surface and Phishing Hunt), pruned the next time that feature records a call.
- Request logs (nginx, kept 14 days by the distribution's logrotate on the live instance; gunicorn's own logs, rotated daily and kept 14 days by `deploy/logrotate/falconeye`) contain the looked-up value for tabs that put it in the URL. Route Map coordinates never travel in a URL.
- Functional cookies only: `fe_theme`, `fe_sidebar_collapsed`, and for Attack Surface `asm_grant` and the operator's `asm_operator`. Cloudflare sets its own security cookies.
- Counterparty Check uses the domain only: the part of an email address before the @ is dropped in the browser and again on the server, and is never logged, cached or sent anywhere. Results are cached 24 hours under a keyed HMAC of the domain and deleted by the 15-minute sweep after that. A consumer mailbox (gmail.com and the like) is answered with no lookup.
- Case File keeps cases only in the browser (IndexedDB, and `fe_case_active` in local storage) and in exported files. The server stores nothing about a case; a time-stamp sends only the manifest SHA-256, and the optional summary (off by default) sends pin contents to Anthropic only when the visitor presses its button.
- No third-party advertising or analytics

The in-app privacy policy is the authoritative statement and lists every third party per tab.

When you use the LLM-powered tabs, your input is sent to Anthropic's API. See [Anthropic's privacy policy](https://www.anthropic.com/legal/privacy). At time of writing, Anthropic does not train on API input by default.

---

## Roadmap

- IoC enrichment pipeline (one URL in, full report from all tabs out)
- Hash-based artifact deduplication across investigation history
- Maltego transform export for the crypto graph
- Public API tokens for trusted integrations

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

Bug reports and feature requests go to the [Contact tab](https://falconeye.osintph.info/#contact) or as a GitHub issue.

---

## License

AGPL-3.0. Strong copyleft: if you run a modified version as a network service, you must offer the modified source to users of that service. See [LICENSE](LICENSE).

---

## Acknowledgments

- abuse.ch (URLhaus, MalwareBazaar)
- GreyNoise (IP intelligence)
- Shodan InternetDB (free, no-key endpoint)
- crt.sh, Cert Spotter (certificate transparency)
- RDAP.org (RDAP queries)
- RIPEstat (ASN, routing and IP geolocation data; every request carries `sourceapp=falconeye`)
- Cloudflare's published IP range list (the origin allow list and the trusted-proxy check)
- Internet Archive Wayback Machine (archive history for Counterparty Check)
- FreeTSA (RFC 3161 time-stamps for Case File)
- JSZip (Case File export and import, vendored, MIT)
- Blockstream, BlockCypher, TronGrid (blockchain APIs)
- Anthropic Claude Haiku 4.5 (LLM analysis)
- D3.js (graph visualization)
- Tailwind CSS (styling)

Built and maintained by [OSINTPH](https://blog.osintph.info).

- City list from [GeoNames](https://www.geonames.org/) (`cities15000`, plus four towns
  with OVHcloud data centres from `cities500` and `US.txt`), used under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Bundled offline in the
  [routemap-engine](https://github.com/osintph/routemap-engine) package for the Route Map origin picker.
- Router hostname geolocation from [CAIDA Hoiho](https://api.hoiho.caida.org/),
  the published ruleset behind the Route Map tab's hostname-first placement.
- Carrier site codes derived from [Arelion's public looking glass](https://lg.twelve99.net/)
  and [OVHcloud's public network weathermap](http://weathermap.ovh.net/).
  The table ships in the routemap-engine package; see its
  `routemap_engine/data/README.md` to regenerate it or add a carrier.
- Traceroute measurements from [RIPE Atlas](https://atlas.ripe.net/). Measurements
  created by this tool are public.
- [IP Geolocation by DB-IP](https://db-ip.com): DB-IP Lite City and DB-IP Lite ASN,
  used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), downloaded
  monthly to the server for the Route Map's city-level placement and AS path. Part of
  the DB-IP data comes from [GeoNames](https://www.geonames.org/), under
  [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/), as DB-IP's terms state.
