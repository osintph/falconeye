# Case File (v3.40.0)

Collect results from every tab into one investigation, keep the raw evidence with
hashes and a trusted time-stamp, and export a report that only states what the
evidence shows.

## Storage and privacy

- Cases live only in the browser (IndexedDB database `falconeye-cases`) and in the
  files the user exports. The open case is remembered in local storage
  (`fe_case_active`). Nothing about a case is stored on the server.
- Every storage access is guarded; when the browser refuses storage the tab says so
  and can still import and verify a `.fecase` for reading.
- Limits: 2 MB per pin, 50 MB per case. The tab warns at 80 percent and refuses a pin
  past the limit.
- Multiple cases, each with a name, a created time and free-text notes. Deleting a
  case asks for a second press.

## Pins

Every result card in every investigative tab has a "Pin to case" control, plus one
for the whole result. Pinning makes no network request: `casefile.js` keeps the
last API response each tab received, exactly as received, and pins that.

| Tab | How it is wired | Refresh all pins |
|---|---|---|
| Counterparty Check | every card and the verdict | re-run (counts against the limit) |
| Domain, IP Reputation | every card; response of `/api/domain/lookup`, `/api/ip/lookup` | re-run with `refresh=1` |
| URL Expander, Phishing, Telegram, Username, Breach Check (email, domain), Crypto, Company, Ransomware Watch (search results) | every card and the whole result; the tab's API response | re-run |
| Email Header, Script Decoder, Dork Gen | every card and the whole result | re-run; may use the LLM budget, and the confirmation says so |
| QR, Image | the decoded or search result | not re-run: the image is not kept |
| Route Map | the analysed hop table JSON from `/api/routemap/analyze` or a trace, not the map drawing | not re-run: a trace needs a new traceroute |
| Phishing Hunt, Attack Surface | the one-time job result | not re-run: one-time jobs |
| Sock Puppet Generator | the generated persona | not re-run: a re-run makes a different persona |
| Breach Check password | not pinnable by design: the check runs in the browser against Pwned Passwords and a password must never be stored | |
| Home, Contact | not investigative tabs | |

A pin stores: `id` (P1, P2, ...), `tab`, `tab_label`, `card`, `query`, `request`
(method, path, body), `response` (the API response as received), `sources` (the
sources the response names plus the endpoint), `received_at`, `pinned_at` (UTC),
`app_version`, `version`, `version_of`, `size_bytes` and `sha256`.

## Canonical JSON and hashes

Every hash in a case is SHA-256 over this canonical form:

- object keys sorted by Unicode code point, at every depth;
- no whitespace between tokens;
- strings and numbers exactly as JavaScript `JSON.stringify` writes them;
- encoded as UTF-8.

A pin's hash covers every field of the pin except `sha256` itself. The bytes of
every `pins/<id>.json` and of `manifest.json` in an export are this canonical form,
so anyone can check a hash with `sha256sum` without reimplementing it. The browser
computes SHA-256 in plain JavaScript (`feSha256Hex`), so it works without
`crypto.subtle`.

## Manifest and time-stamp

The manifest lists every pin (id, tab, pinned_at, sha256), the case metadata (id,
name, created and the SHA-256 of the notes) and the app version. Its own hash is
in `manifest.sha256`.

"Timestamp this case" sends only the manifest hash to `POST /api/case/timestamp`.
The server builds an RFC 3161 request (SHA-256 imprint, a random nonce, certReq),
waits for a slot in the host-wide gate (one request per second to FreeTSA across
all workers), sends it to `TSA_URL`, and verifies the reply before returning it:
status granted, a CMS SignedData token with TSTInfo, the imprint equal to the hash
sent, the nonce equal to ours, the signer's message digest, the signature against
the TSA certificate, the chain to the CA certificate and the validity at genTime.
A token that fails any check is never returned. If the authority fails, the case
stays usable without a token. The browser cannot call the authority, and the CSP
is unchanged.

## Export (.fecase)

A zip containing:

```
case.json                 name, created, notes, version, time-stamp summary
manifest.json             canonical manifest (current pins)
manifest.sha256           "<hash>  manifest.json"
pins/P1.json ...          canonical pins
timestamp/manifest.json   the manifest as it was when time-stamped
timestamp/manifest.tsr    the RFC 3161 token
timestamp/manifest.tsq    the request that was sent (for the nonce check)
cacert.pem, tsa.crt       the authority's certificates
VERIFY.txt                the exact commands below
```

JSZip 3.10.1 is vendored at `/static/lib/jszip.min.js` (integrity checked against
the npm registry, sha512 `xXDvecyT...pN4g==`).

### Verifying offline

```bash
unzip case.fecase -d case && cd case
sha256sum pins/*.json        # macOS: shasum -a 256; each equals its sha256 in manifest.json
sha256sum manifest.json      # equals manifest.sha256
openssl ts -reply -in timestamp/manifest.tsr -text
openssl ts -verify -data timestamp/manifest.json -in timestamp/manifest.tsr \
  -CAfile cacert.pem -untrusted tsa.crt
openssl ts -verify -queryfile timestamp/manifest.tsq -in timestamp/manifest.tsr \
  -CAfile cacert.pem -untrusted tsa.crt
```

Both openssl commands must print `Verification: OK`. If `timestamp/manifest.json`
differs from `manifest.json`, pins were added or changed after the time-stamp and
those pins are not covered by it.

## Import

The file is untrusted input. The archive may contain only the files listed above;
`case.json`, `manifest.json` and every pin are validated against a strict schema
(unknown fields refused). Every pin's hash is recomputed and shown as **verified**,
**hash mismatch** or **missing**; a pin file not in the manifest is not imported. A
time-stamp token is verified on the server (`POST /api/case/verify-token`, only the
token and the hash are sent, 20 requests per minute per IP, nothing stored). Everything is rendered as text: `casefile.js` and
`counterparty.js` never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
`document.write` or `eval`. `tests/unit/test_casefile_dom_safety.py` runs the real
code against a malicious case file with script tags and HTML in every string
field.

## Pivot graph

Entities extracted from pins: domains, IP addresses, ASNs, certificate
fingerprints, Microsoft tenant IDs, email domains (never the part before the @)
and URLs. Archive, registry and lookup-service links are left out. Drawn with the
D3 already in the page. Selecting a node offers "Open in <tab>" for each tab that
takes it as input, with the input filled in; it never runs the lookup, because a
lookup costs rate limit. The popover is placed so it never covers its node or the
node's label. After the force layout, every node and its label are placed as
boxes inside a margin so none overlaps another; a box that cannot fit goes to a
new row and the graph grows (v3.40.1). The busiest 24 nodes are labelled; every
node's value is in its popover.

## Report

PDF and Markdown: case summary, findings grouped by entity, methodology (tabs and
sources, generated from the pins), evidence appendix (each pin with its time and
hash) and the integrity section (manifest hash, token details, or "not
timestamped").

The optional LLM summary (`LLM_CASE_SUMMARY_ENABLED`, default false) sends pin
contents to the server only when the user presses the button, fenced through
`prompt_safety.wrap_untrusted`, to Claude Haiku 4.5, 10 per IP per day. The model
must cite a pin id like [P3] in every sentence. The server then checks each
sentence: a missing or non-existent citation, or any date, number, domain, IP,
ASN, hash or email domain that is not in the raw content of a pin the sentence
cites, replaces it with "removed: unsupported by evidence". Each pin's data is sent as JSON text, cut to its share of a 1.5 MB budget
to stay under the 2 MB request limit; the tab names any pin that was cut, and
the check runs on exactly what was sent. The tab says that
citations and quoted values are checked but the reasoning is not.

## Refresh all pins

Re-runs each pin's original request through its normal API, after showing what it
will cost. The new result is stored as a new pin version (`version_of` names the
original) and a field-level diff is shown ("dns.A changed from X to Y"). Volatile
fields (cache flags, check times, RDAP's own database-update event) are ignored
and lists of plain values compare as sets.

## Not in this release

Server-side cases, accounts or sharing; MCP access to cases.
