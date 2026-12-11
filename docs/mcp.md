# FalconEye over MCP (local mode)

`app/mcp_server.py` serves eleven FalconEye tools over the Model Context Protocol
on **stdio**, so an operator can drive their own instance from Claude Code or
Claude Desktop.

**This is for self-hosters and private instances. It is not for exposing to the
internet.** There is no listener, no authentication, no key table and no
per-investigator anything: the transport is the parent process's stdin and
stdout, so the only caller is the user who launched it. Do not put it behind a
socket, a tunnel or a reverse proxy. It reads the same `.env` as the web app, so
whoever can call it spends the operator's API quotas and the operator's LLM
budget.

## The tools

| Tool | Input | Route it calls | Cached |
|---|---|---|---|
| `ip_reputation` | public IPv4/IPv6 address | `GET /api/ip/lookup/{ip}` | 6 h |
| `domain_intel` | hostname | `GET /api/domain/lookup/{domain}` | 6 h |
| `email_header_analyze` | raw email header (+ optional body) | `POST /api/email-header/analyze` | 24 h |
| `script_decode` | script source (+ optional hint) | `POST /api/script-decoder/decode` | 24 h |
| `url_expand` | http/https URL | `POST /api/url/expand` | no |
| `qr_analyze` | local image path or base64 data URI | `POST /api/qr/decode` | no |
| `ransomware_watch_search` | search term, 3+ chars | `GET /api/ransomware/search` | 1 h |
| `route_map` | a pasted traceroute (tracert/traceroute/mtr) | `POST /api/routemap/analyze` | no |
| `asm_discover` | a domain; for a domain not verified in the tab, operator key, TOTP code and engagement reference | `POST /api/asm/mcp/discover` | no |
| `phishing_hunt` | a brand keyword (+ optional legit domain) | `POST /api/hunt/mcp` | no |
| `counterparty_check` | a domain, URL or email address (+ optional refresh) | `POST /api/counterparty/check` | 24 h |

Every tool is a call onto that route, made in-process through httpx's ASGI
transport, so the per-IP rate limits, the SSRF guard, the MIME and size caps, the
prompt-safety wrapping and the output sanitisation all apply unchanged, and a
tool returns exactly the JSON the HTTP API returns.

**Parity is tested (v3.40.3).** `tests/unit/test_mcp_parity.py` runs every tool
and its web endpoint, driven the way the browser drives it, against the same
recorded or stubbed inputs, and fails if the two results differ in anything but
the per-run identity, clock and per-caller quota fields it lists. It also fails if
a tool is added without a parity test. It exists because `asm_discover` returned
no hosts and no findings from v3.38.0 to v3.40.2 while the web tab worked: its
route read the durable host and findings tables, which the one-time pipeline
stopped writing in v3.38.0. In the same release, an error answered as
`{"error": ...}` (the Attack Surface, Hunt, Counterparty and other feature routes)
now reaches the client with its own message; before, only FastAPI's `detail` was
read and every such error came back as "request rejected".

**`asm_discover` sits behind the web tab's own gate (v3.40.3); `phishing_hunt` is
public.** The Attack Surface discovery route returns 404 unless `ASM_MCP_OPERATOR`
is true, and that variable must be set in **this MCP server's own process
environment only**, never in the web app's gunicorn/systemd environment. The switch
only makes the route exist; it authorizes nothing. A run is allowed exactly when
the web tab would allow it:

- **Ownership.** The domain's owner verified it in the Attack Surface tab (DNS TXT
  record or role email) and the grant is still live. A DNS grant is re-checked
  before the run, as the web scan re-checks it, so a removed TXT record ends it.
  Pass just the domain.
- **Operator.** Pass `operator_key` and `operator_code` (the current TOTP code),
  plus a non-empty `engagement_reference`. They are checked by the same code as
  the web unlock: the key hash, the TOTP window, `ASM_OPERATOR_ALLOWED_CIDRS`
  (MCP calls arrive from 127.0.0.1, so include `127.0.0.1/32` if you set a list),
  the failure lockout, the audit row and the notice email.

Anything else is refused with `needs_verification`. Before v3.40.3 setting
`ASM_MCP_OPERATOR` made every call operator context, so MCP was a way around
verification; it no longer is. Blocked, free-mail and public-suffix domains are
refused on both paths: unlike the interactive operator unlock in the UI there is
no retype confirmation. The run goes through the tab's job runner and the
response is the tab's own result view. `phishing_hunt` is not gated: it only
checks `HUNT_ENABLED` and the public per-IP daily cap, runs inline and stores
nothing (no job row, cache or PDF).

**`counterparty_check` (v3.40.0) takes a domain, a URL or an email address, and
uses the domain only.** For an email address the tool itself drops everything up
to the last "@" before calling the route, and the route drops it again, so the
local part never reaches a log line, the cache or any upstream. A consumer mailbox
provider (gmail.com and the like) returns `CONSUMER MAILBOX` with no lookup. It
returns the same JSON as the tab: the deterministic verdict (ESTABLISHED,
CONSISTENT, NEW, NEW, NO PRESENCE, RE-REGISTERED, IDENTITY CONFLICT, INCONCLUSIVE),
each verdict sentence with the card it comes from, "N of M sources responded"
(since v3.40.2 the Wayback snapshot fetches count as a source of their own, with a
`failed_note` naming any snapshot that failed, and the title test reports
`"evidence": "not_run"` when a failed fetch kept it from running), and the
evidence for every card. A fresh check counts against `COUNTERPARTY_PER_DAY`
(in-process calls share the 127.0.0.1 client bucket, as for every tool); a cached
result does not. It checks organisations, never people. Case File is not exposed
over MCP in this release.

**`route_map` placements (v3.41.0, routemap-engine 0.9.1).** Each hop's
`source` is one of `hoiho`, `site-code`, `ip-db`, `anycast`, `neighbours`,
`local` or `unresolved`, and `reason` says why. Two are inferred rather than
looked up: `anycast` is a destination that answered faster than its registered
place allows, placed at the largest city its round trip reaches; `neighbours` is
a hop no source placed, between two placed hops within 50 km of each other,
placed there when its own round trip allows it. An `ip-db` hop also carries
`ip_provider` (`ripestat` on this instance). The carrier site-code table now
covers OVHcloud (AS16276) as well as Arelion (AS1299), so OVH backbone hops
are placed by their router names. A trace line longer than 1,000 characters is
refused as not a trace line.

**`route_map` fields added in v3.42.0 (routemap-engine 0.10.0, DB-IP Lite).**
IP geolocation now reads the DB-IP Lite City file kept on the server first and
asks RIPEstat only for the addresses that file does not cover, so an `ip-db`
hop's `ip_provider` is `dbip` or `ripestat`. New per hop: `asn`, `as_org` and
`as_network` from DB-IP Lite ASN (`as_network` is the database's range, not the
BGP prefix; the three are absent for private, CGNAT and reserved hops and when
the ASN file is not installed) and `rtt_floor_ms`, the lowest round-trip time
the hop's placement allows (its distance from the origin at 100 km per ms, or
null). New on the result:

| Field | What it is |
|---|---|
| `as_path` | `[{asn, org, hops}]`, the ASNs in the order the packets met them (routemap_engine.osint.as_path) |
| `countries` | `[{cc, hops, country_only, sensitive}]`, the countries transited in order; `country_only` means every placement in it was to a country, not a city |
| `loss` | the engine's loss verdict: `text`, `reached`, `rate_limited` (hops whose loss is ICMP rate limiting), `last_hop`, `loss_pct` |
| `anycast` | the engine's own sentence when it placed the destination as anycast, else null |
| `databases` | `{city, asn}`, the DB-IP months in use (`"2026-12"`) or null |
| `attribution` | the DB-IP credit ("IP Geolocation by DB-IP", https://db-ip.com, CC BY 4.0) and the GeoNames credit (CC BY 3.0) when a DB-IP file was used; anything that shows these results must carry them |
| `sources` | what placed this route, as the Case File names it |

Every string is returned as plain JSON text; a client that renders it as HTML
must escape it, as the web tab does. No RIPEstat call was added: the AS path and
countries come from the offline files and the engine.

**RIPEstat identifier (v3.42.1).** The tools that reach RIPEstat
(`ip_reputation`, `domain_intel`, `counterparty_check`, `email_header_analyze`,
`asm_discover`, `phishing_hunt` and `route_map`) send `sourceapp=falconeye` with
every RIPEstat request, from the server, with nothing about the MCP client
beyond the address, prefix or AS number being looked up. No tool's input or
output changed. The `ip_reputation` and `domain_intel` cache keys move to logic
version 2, so a result cached by 3.42.0 is fetched again once.

**`asm_discover` ASN context (v3.42.2).** Up to v3.42.1 the RIPEstat entry in
every run's `source_status` was `skipped` ("RIPEstat did not return routing
context"): a missing cache connection made the AS overview and announced
prefixes fail without a word. It is now `answered`, with a `note` such as
"AS13335, Cloudflare, Inc., prefix 1.1.1.0/24, 1,234 announced prefixes". The
note is plain text from RIPEstat; a client that renders it as HTML must escape
it, as the tab and the PDF do. `ip_reputation` moves to logic version 3 (its
result is unchanged).

**What `asm_discover` leaves behind (v3.39.0).** It runs through the normal job
row (an operator scan with credentials, an owner scan with a grant), so once it finishes the `asm_scans` row and the audit
row hold the domain only as HMAC-SHA256 under `FE_HASH_KEY`, as for a scan from
the tab; the engagement reference stays as given. The tool's response still names
the domain you passed. It also writes the domain in plain text to the
`asm_domains` row and the operator audit log, as before.

**Not exposed, deliberately:** username enumeration, phone, Telegram, reverse
image search, sockpuppet generation and the dork generator. Behind an agent those
turn an indicator check into people-search, which is the same line
`app/hudsonrock/client.py` draws. `tests/unit/test_mcp_server.py` fails if one of
them appears.

So eleven of the 21 investigative tabs have a tool. Phishing Scanner, Crypto,
Breach Check, Company and Case File have none either. The count in this page, the README
and the runbook is checked against the `Tool(...)` list in `app/mcp_server.py`
by `tests/unit/test_doc_counts.py`.

**Two tools spend money.** `script_decode` and `email_header_analyze` call
Anthropic with this instance's `ANTHROPIC_API_KEY`, under the existing per-day cap
(`LLM_RATE_LIMIT_PER_DAY`). Behind MCP that key is the operator's own, so the
behaviour is unchanged from the tabs; the tool descriptions say so, because
nobody reads the tab's warning when a model is calling the tool.

## Installing the SDK (its own venv)

Verified 2026-09-27:

| Fact | Value | Source |
|---|---|---|
| Package | `mcp` (the official Python SDK; `mcp[cli]` adds the `mcp` CLI) | <https://pypi.org/project/mcp/> |
| Current version | 2.2.0 | PyPI JSON API |
| Python | >= 3.10 | PyPI metadata |
| Transports | stdio, Streamable HTTP, SSE | <https://py.sdk.modelcontextprotocol.io/> |
| API | `from mcp.server import MCPServer`; `server.run(transport="stdio")` | SDK README at tag v2.2.0 |

In the 2.x line **FastMCP was renamed `MCPServer`** and `mcp.server.fastmcp` no
longer exists, so v1 snippets (`from mcp.server.fastmcp import FastMCP`) do not
apply.

`mcp` is **not** in `requirements.txt`, on purpose. It declares
`uvicorn>=0.31.1`, and this deployment pins `uvicorn==0.29.0` because the service
runs `gunicorn --worker-class uvicorn.workers.UvicornWorker` and the whole
client-IP trust model in `docs/deploy-runbook.md` is verified against that
version. Installing the SDK into the app venv would drag uvicorn forward for a
feature the web app does not use. So the MCP server gets its own venv.

**Since v3.40.1 the scripts create it.** `scripts/provision.sh` (step 5) and
`scripts/upgrade.sh` (step 3, on a box that has none) run `fe_ensure_mcp_venv`,
which does exactly the following; you only need it by hand on a box set up some
other way:

```bash
sudo python3 -m venv /opt/falconeye/mcp-venv
cd /opt/falconeye/app_src
sudo bash -c 'source scripts/lib/common.sh; /opt/falconeye/mcp-venv/bin/pip install \
  -r <(fe_mcp_requirements requirements.txt requirements-mcp.txt)'
```

`requirements-mcp.txt` names the SDK and the uvicorn it needs, and every package
it names **overrides** that package's line in `requirements.txt` for this venv
only. Both are installed in one pip run, so uvicorn is never downgraded under the
SDK. Nothing in this venv runs gunicorn; the app venv is untouched.

`scripts/upgrade.sh` does exactly this on every upgrade that changes either file
(`fe_pip_sync`), and then proves the server works (`fe_check_mcp`, step 9): pip
must find no unmet requirement of `mcp`, and `scripts/mcp_check.py` must start
the server over stdio and get every declared tool back from `tools/list`. Either
failure stops the upgrade with a repair command. `scripts/mcp_check.py` also
fails unless the server declares the documented count, 11 tools
(`DOCUMENTED_TOOL_COUNT`, guarded by `tests/unit/test_doc_counts.py`), and
`provision.sh` runs the same check as its last step. Before v3.36.1 the upgrade
installed `requirements.txt` alone here, which silently downgraded uvicorn below
the SDK's minimum on v3.36.0.

Check it:

```bash
/opt/falconeye/mcp-venv/bin/python -c 'import mcp; from mcp.server import MCPServer; print("mcp ok")'
```

The server imports the app, so it needs what the app needs: a readable `.env`
(`FALCONEYE_DB`, the API keys) and a writable data directory. Run it as the same
user as the service (`ubuntu`), or it will not be able to open the SQLite
database.

## Registering it with Claude Code

Verified against Claude Code 2.1.274 (`claude mcp add --help`): the command is
`claude mcp add <name> [options] -- <command> [args...]`, stdio is the default
transport, `-e KEY=value` sets environment variables and `-s/--scope` picks
`local` (default), `user` or `project`.

```bash
claude mcp add falconeye \
  -e FALCONEYE_DB=/opt/falconeye/data/falconeye.db \
  -- /opt/falconeye/mcp-venv/bin/python -m app.mcp_server
```

Run it from the checkout (`/opt/falconeye/app_src`), or add `--scope user` and
rely on the server's own `chdir` to the package root, which it does because
`app/main.py` mounts `app/static` relative to the working directory.

Verify, then use it:

```bash
claude mcp list          # falconeye should be listed and health-checked
claude mcp get falconeye # shows the command and the connection state
claude mcp remove falconeye
```

Inside a session the tools appear as `mcp__falconeye__ip_reputation` and so on.

If the keys live in the service's `.env` rather than the shell, pass the ones the
tools need with repeated `-e` flags, or launch the server through a wrapper that
sources the file. Do not put keys on the command line of a shared machine: they
land in the process list.

## Registering it with Claude Desktop

Claude Desktop is macOS and Windows only, so this applies when FalconEye runs on
the same desktop machine, not on the VPS. Claude menu → **Settings** →
**Developer** → **Edit Config**, which opens:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "falconeye": {
      "command": "/opt/falconeye/mcp-venv/bin/python",
      "args": ["-m", "app.mcp_server"],
      "env": {
        "PYTHONPATH": "/opt/falconeye/app_src",
        "FALCONEYE_DB": "/opt/falconeye/data/falconeye.db"
      }
    }
  }
}
```

Paths must be absolute. Quit Claude Desktop completely and reopen it; the server
then appears under the **+** button in the composer → Connectors → Manage
connectors. Its stderr is written to
`~/Library/Logs/Claude/mcp-server-falconeye.log` (macOS) or
`%APPDATA%\Claude\logs\` (Windows), which is where to look when it does not
connect. Stdio servers log everything to stderr, so that file is not only errors.

Source for the config path, the JSON shape and the UI path:
<https://modelcontextprotocol.io/docs/develop/connect-local-servers>.

## Driving a remote instance over SSH

stdio means the client launches the server as a subprocess and talks to its
stdin and stdout. Nothing says that subprocess has to be local. `ssh` is a
perfectly good stdio pipe, so a client on a laptop can drive an instance on a VPS
**without opening a port, adding an auth layer or exposing anything**:

```bash
claude mcp add falconeye -- ssh -T -q -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519 \
  -p 22 user@your-vps \
  'cd /opt/falconeye/app_src && set -a && . /opt/falconeye/.env && set +a && \
   exec /opt/falconeye/mcp-venv/bin/python -m app.mcp_server'
```

Use your own host, port, user and key. **On the public instance (vps-e7d7933f)
SSH is reachable over the tailnet only**, so its registration names the tailnet
address and port, never the public IP:

```bash
claude mcp add falconeye -- ssh -T -q -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519 \
  -p 9999 ubuntu@100.70.63.15 \
  'cd /opt/falconeye/app_src && set -a && . /opt/falconeye/staging.env && set +a && \
   exec /opt/falconeye/mcp-venv/bin/python -m app.mcp_server'
```

and the matching Claude Desktop entry:

```json
{
  "mcpServers": {
    "falconeye": {
      "command": "ssh",
      "args": ["-T", "-q", "-o", "IdentitiesOnly=yes", "-i", "~/.ssh/id_ed25519",
               "-p", "9999", "ubuntu@100.70.63.15",
               "cd /opt/falconeye/app_src && set -a && . /opt/falconeye/staging.env && set +a && exec /opt/falconeye/mcp-venv/bin/python -m app.mcp_server"]
    }
  }
}
```

The Mac must be on the tailnet for either to connect. Check the registration
with `claude mcp get falconeye`.

Four details matter:

- **`-T`** disables TTY allocation. A pty would mangle the byte stream: the
  protocol needs raw newline-delimited JSON on stdout, and a terminal layer
  rewrites line endings.
- **`-o IdentitiesOnly=yes -i <key>`** offers exactly one key. Without it SSH
  offers every key the agent holds, and a host with fail2ban or CrowdSec counts
  each refused key as a failed login.
- **`-q`** suppresses SSH's own chatter. SSH writes banners and warnings to
  stderr, which the binding allows, but quiet keeps the client's log readable.
- **`set -a; . /opt/falconeye/.env; set +a`** loads the same environment the
  systemd unit loads via `EnvironmentFile=`. Without it the tools run with no API
  keys and every source reports `no_key`. Do not pass keys as `-e` flags on a
  shared machine: they land in the process list.

The same command works as a Claude Desktop entry, with `ssh` as `command` and
each argument as its own element of `args`.

Authentication is SSH's, which is the point: access to the tools is exactly
access to the account that can run them, and revoking a key revokes both. Do not
"simplify" this into an HTTP listener, which is a different security model
needing an auth layer this server deliberately does not have.

**Memory.** Each attached client is one server process on the box, alive for as
long as the client session: 66 MB RSS measured on the live instance on
2026-10-18, on top of the web service. Two clients attached is two processes.
It is counted in "Sizing" in [deploy-runbook.md](deploy-runbook.md), which is
why the 2 GB minimum leaves room for it.

## Why stdout must stay clean

The stdio binding
(<https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio>)
requires newline-delimited JSON-RPC on stdout, one message per line, and says the
server "MUST NOT write anything to its `stdout` that is not a valid MCP message",
while `stderr` MAY carry any logging. The app configures logging on import, so
`silence_stdout_logging()` moves any handler pointing at stdout over to stderr
before a record can be written, and a test asserts that importing the module
writes nothing to stdout. **Never add a `print()` to anything the server imports.**

The spec also says servers SHOULD exit when stdin closes, which the SDK's stdio
runner handles.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `Directory 'app/static' does not exist` | started outside the checkout with an old copy; the module chdirs to its own package root, so this means `app/` is not next to `app/mcp_server.py` |
| `unable to open database file` | `FALCONEYE_DB` unset or not writable by this user |
| Tool returns `HTTP 429: Daily limit reached` | the tab's own per-day cap; MCP calls share the 127.0.0.1 bucket |
| `asm_discover` returns `HTTP 403: Ownership of this domain is not verified` | verify the domain in the Attack Surface tab, or pass `operator_key`, `operator_code` and `engagement_reference` |
| `asm_discover` returns `HTTP 403: Operator mode is not available to this caller` | operator mode is not configured, or `ASM_OPERATOR_ALLOWED_CIDRS` is set without `127.0.0.1/32` |
| The client shows the server as failed after an upgrade | `upgrade.sh` reinstalls the MCP venv, which ends the running server process; reconnect (`/mcp` in Claude Code, or restart Claude Desktop) |
| Tool returns `HTTP 503: ... not configured` | the key that tab needs is missing from the environment the server was launched with |
| Client reports a JSON parse error on every call | something wrote to stdout; check for a `print()` or a new log handler |
