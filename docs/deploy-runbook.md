# FalconEye deploy / release runbook

The canonical, verified deploy sequence for FalconEye. This is the **real**
mechanism the production box uses. Earlier briefs that described a `git pull`
deploy did not match it. Keep this doc in sync with reality.

## Where it runs

- Host: a single VPS. How to reach it is in the operator's private notes, not in this repository.
- App: gunicorn under systemd unit **`falconeye`**: `User=ubuntu`,
  `WorkingDirectory=/opt/falconeye/app_src`, bound `127.0.0.1:8000`, 3 workers,
  `--timeout 90`. nginx in front; Cloudflare at the edge.
- Code tree: `/opt/falconeye/app_src` (a git checkout, deployed by resetting to a
  **tag** since v3.28.0, see below). Runtime data/config live **outside** the tree:
  `/opt/falconeye/data/` (SQLite DBs), `/opt/falconeye/private/` (watchlist etc.),
  `/opt/falconeye/venv/` (Python), `/opt/falconeye/backups/`.
- Staging tree: `/opt/falconeye/staging_src`, a second independent git checkout.
  **There is no staging systemd unit** and nothing normally listens on `:8001`.

## Sizing

**2 GB RAM minimum. 4 GB if the box also runs host security agents.** Before
v3.38.29 the README said 1 GB minimum, 2 GB recommended, which the measurements
below do not support.

Measured read-only on the live instance (Ubuntu 24.04, 2 vCPU, 3.7 GiB, no swap)
on 2026-10-18 with `ps -o rss`, `free -m` and `/proc/meminfo`. RSS counts a
shared page once per process, so these sums are an upper bound.

| Component | Idle RSS | Notes |
|---|---|---|
| FalconEye (gunicorn master + 3 workers) | 555 MB | two days after a restart; 441 MB six minutes after one |
| Redis | 13 MB | |
| nginx (master + 2 workers) | 27 MB | |
| Stock Ubuntu server userspace | 200 MB | systemd, journald, multipathd, unattended-upgrades, resolved, networkd, logind, sshd, polkit, timesyncd, udevd, rsyslog, dbus, qemu-ga, cron, getty |
| Kernel (slab, stacks, page tables) | 217 MB | `Slab` 203 MB + `KernelStack` 5 MB + `PageTables` 9 MB |
| **Steady state, FalconEye only** | **about 1,012 MB** | 555 + 13 + 27 + 200 + 217 |
| Ransomware collector, while it runs | 44 MB | scheduled, a few minutes at a time |
| MCP server, while a client is attached | 66 MB | optional, separate venv |
| Sweep (`falconeye-sweep.service`), while it runs | about 26 MB | v3.39.0; every 15 minutes, under a second; peak RSS measured locally (macOS, `/usr/bin/time -l`), not on the box |

So a box that runs nothing but FalconEye sits at about 1 GB before any
request, page cache or upgrade. On a 1 GB box that leaves nothing, and with no
swap the OOM killer takes a worker. On 2 GB it leaves about 1 GB for the
worker growth seen above, PDF rendering, a full username scan, the scheduled
jobs, the MCP server and a `pip install` during an upgrade.

The live box also runs CrowdSec, its firewall bouncer, an EDR sensor, Wazuh,
Tailscale, Beszel, Action1 and GoAccess: about 541 MB more RSS, which is why
4 GB is the figure for a box like that.

`scripts/provision.sh` and `scripts/upgrade.sh` warn (they do not stop) when
`MemTotal` is under 1.8 GiB, which is what a 2 GB plan reports once the kernel
has reserved its share, through `fe_check_memory` in `scripts/lib/common.sh`.
`FE_MIN_MEM_KB` changes the threshold.

## Prerequisites: system packages

> **Redis is required, not optional, from v3.35.0.** `redis-server` has been in
> the package list since before Route Map (it backed the Company and Image
> caches, where losing it only cost caching). Route Map's Atlas and upload paths
> now *depend* on it: both hand a job between two requests that land on two
> different gunicorn workers, so they need a store both can see. Without Redis
> those two paths report themselves unavailable and the tab offers pasting,
> which needs no store. Check with `systemctl is-active redis-server` and
> `curl -s localhost:8000/api/routemap/capabilities`.

> **v3.35.0: there is now one list.** The package list lives in
> `FE_SYSTEM_PACKAGES` in `scripts/lib/common.sh`, and **both** `provision.sh`
> and `upgrade.sh` install from it via `fe_install_system_packages()`. Before
> that the list existed only in the installer, so a package added for a new
> feature reached fresh boxes and never reached existing ones. Add a package
> there, not to a script. The Route Map tab adds none: it never runs a
> traceroute, so there is no traceroute or mtr binary and no raw-socket
> capability involved.


`requirements.txt` does not cover everything the app needs. Two kinds of native
dependency exist outside pip, both invisible to `ldd` and to `pip install`, and
both failing only later:

- a shared library **dlopened at runtime through ctypes**, which fails at import
- a **binary invoked as a subprocess**, which fails when the feature is used

Compiled extension modules are not the problem. The wheels for `lxml` (6.2.0 from
v3.40.3), `Pillow`
and `rapidfuzz` statically link what they need, verified with `ldd` against the
installed venv: every `.so` resolves only `libc`, `libm`, `libstdc++`, `libgcc_s`
and `libz`, all of which are on any Ubuntu. routemap-engine 0.9.1 (v3.41.0) is
pure Python; its ctypes calls (libc, and Windows and macOS system libraries) sit
inside the desktop prober and adapter functions, which load nothing at import and
which FalconEye never calls, so it adds nothing here. So the full list is short:

```
sudo apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv \
    git redis-server \
    libzbar0 whois \
    nginx sqlite3 curl openssl ca-certificates nodejs
```

| Package | Needed by | Failure if missing |
|---|---|---|
| `python3`, `python3-pip`, `python3-venv` | the venv | provisioning cannot start |
| `git` | `scripts/provision.sh` clone, and tag deploys | provisioning cannot start |
| `redis-server` | Company tab (`app/prospect/`) response cache, Route Map job handoff | Company cache disabled; Route Map Atlas and upload paths report themselves unavailable (paste still works) |
| `libzbar0` | `pyzbar`, QR Code tab | **`ImportError: Unable to find zbar shared library`, and the whole app fails to import** |
| `whois` | `app/routers/domain_intel.py`, `app/utils/domain_age.py` | silent: the whois fallback returns nothing |
| `nginx` | the vhost and snippets in `nginx/` | no web server; until v3.40.1 no script installed it and a clean box failed at `nginx -t` |
| `sqlite3` | the release actions and the verification commands in this runbook | release actions that use the CLI fail |
| `curl`, `openssl`, `ca-certificates` | the health checks, the provisioning placeholder certificate, offline `.fecase` verification (`openssl ts`) | the scripts cannot verify the install |
| `nodejs` | `tests/unit/test_casefile_dom_safety.py` (the Case File XSS test) on the server, v3.40.1; not used by the running app | the XSS test is skipped and both scripts print a warning |

Two traps in that table.

**`libzbar0` is the one that takes the app down completely.** `pyzbar` loads the
library with `ctypes.util.find_library("zbar")` rather than linking it, so
nothing in `pip install` or `ldd` reveals the dependency. `app/main.py` imports
the QR router at module level, so the failure is not confined to that tab: the
process will not start at all. On Ubuntu 24.04 the real package is
`libzbar0t64` after the `time_t` transition, but it declares
`Provides: libzbar0`, so the name `libzbar0` resolves correctly on 22.04 and
24.04 alike. Use that name.

**`whois` fails quietly, which is worse to diagnose.** Both call sites wrap the
subprocess in a broad `except` and log, so a missing binary shows up
as a Domain Intel tab that simply has no whois text, with nothing in the UI to
say why. Its Debian priority is `standard`, meaning it is present on a full
Ubuntu install but **not** on the minimal cloud images most VPS and AWS
instances boot from, which is exactly where this bites.

Optional, not required by the service:

- `build-essential` and `python3-dev` only if pip has to build a wheel from
  source, which happens on architectures without prebuilt wheels. On amd64 and
  arm64 every pinned dependency ships one, so these are not installed by
  default.

### The provisioning smoke test

`scripts/provision.sh` step 7 runs `venv/bin/python -c "import app.main"` before
enabling the service, and aborts if it fails. This exists because a missing
native library otherwise surfaces inside a gunicorn worker: systemd restarts it
every 5 seconds, the real traceback scrolls past in the journal, and the
operator sees a restart loop rather than an error. Run it by hand any time the
service will not start:

```
cd /opt/falconeye/app_src && /opt/falconeye/venv/bin/python -c "import app.main"
```

Clean output and exit 0 means every native dependency resolved. An `ImportError`
naming a shared library means a missing apt package, not a missing Python one.

## Install, step by step (`scripts/provision.sh`, v3.40.1, updated v3.40.2)

One command on a clean Ubuntu 24.04, as root. The only thing left afterwards is
filling in the secrets in `/opt/falconeye/.env`.

```bash
git clone https://github.com/osintph/falconeye.git /tmp/falconeye
sudo bash /tmp/falconeye/scripts/provision.sh            # add --test to run the suite first
```

Each step below is the script's own step, in order, with the function it calls
from `scripts/lib/common.sh`. Doing it by hand means doing exactly these.

1. **System packages.** `fe_install_system_packages` installs `FE_SYSTEM_PACKAGES`
   (the table above). `fe_check_binaries` confirms `whois`, and warns when no
   JavaScript engine is present, because the XSS test would then be skipped.
2. **Service user and directories.** `fe_ensure_service_user` creates
   `FE_SERVICE_USER` (default `ubuntu`) as a system user with no login shell
   when it does not exist, and never modifies an existing one. `fe_ensure_dirs`
   creates `/opt/falconeye` (0755), `data/` and `private/` (0700), owned by that
   user. `fe_ensure_log_dir` creates `/var/log/falconeye`.
3. **Source code.** Clones `FE_REPO_URL` to `/opt/falconeye/app_src` and checks
   out `FE_INSTALL_REF`, or the newest `v*` tag when it is not set. A box never
   runs whatever the default branch happens to hold.
4. **App venv.** `/opt/falconeye/venv`, then `fe_pip_sync`: `requirements.txt`
   and `requirements-test.txt` (pytest). This vendors nothing: the static
   libraries (jsPDF, topojson-client, JSZip 3.10.1 under `app/static/lib/`) and
   the FreeTSA certificates (`app/case/data/`) arrive with the checkout.
5. **MCP venv.** `fe_ensure_mcp_venv` creates `/opt/falconeye/mcp-venv` with
   `requirements.txt` plus `requirements-mcp.txt` in one pip run (see
   `docs/mcp.md` for why it is separate).
6. **Database and keys.** `fe_db_init` creates `data/falconeye.db`;
   `fe_baseline_release_actions` marks every release action as already applied.
   `fe_ensure_env_file` copies `.env.example` to `/opt/falconeye/.env` (0600)
   only when no `.env` exists. `fe_preflight_env` and `fe_report_missing_env`
   report, `fe_check_memory` warns under 2 GB, and `fe_ensure_hash_key` and
   `fe_ensure_asm_signing_key` generate `FE_HASH_KEY` and `ASM_SIGNING_KEY` into
   `.env` when they are missing (no other variable is ever written). With
   `--test`, the full suite runs here, and any failure stops the install.
7. **Smoke test.** `python -c "import app.main"`, so a missing native library
   fails here instead of in a gunicorn restart loop.
8. **systemd.** `fe_install_unit`, `fe_enable_service`, `fe_restart_service`, then
   the timers: `fe_install_asm_timer` (only with `ASM_MONITORING_ENABLED=true`),
   `fe_install_nrd`, `fe_install_dbip` (v3.42.0: the DB-IP Lite unit and monthly
   timer, then one download and check, see "Offline IP databases"),
   `fe_install_ransomware_collect` (v3.40.1; it was a manual
   step), `fe_install_sweep`, and `fe_install_logrotate` and
   `fe_install_journald`.
9. **nginx.** `fe_install_nginx_snippets` (the Cloudflare origin allow list and
   the security headers, before the vhost that includes them);
   `fe_ensure_tls_placeholder` creates a 30-day self-signed certificate in
   `/etc/ssl/falconeye` only when no certificate is there; the vhost is copied
   only when `/etc/nginx/sites-available/falconeye` does not exist; then
   `nginx -t` and a reload. `conf.d/goaccess-logformat.conf` is not installed:
   it is for operator log tooling behind Cloudflare. Then `fe_install_cf_ips`
   (v3.40.2) installs `falconeye-cf-ips.service` and `.timer` and runs the
   refresh once, after the vhost and certificate exist so its `nginx -t` covers
   the whole configuration (see "Cloudflare ranges: one list, refreshed daily").
10. **Checks.** `fe_health_check` (`/health` reports the checked-out version),
    `fe_check_page_version` (the page carries it in every asset query string),
    `fe_check_contact_form`, `fe_check_case_file` (both venvs can build and
    verify RFC 3161 tokens) and `fe_check_mcp` (the MCP server starts over stdio
    and lists all 11 tools, `scripts/mcp_check.py`).

`scripts/upgrade.sh` runs the same functions where they apply to an existing box
(its own sequence is the appendix at the end of this runbook): it never creates `.env`, never writes a
variable other than the two keys, never replaces the vhost or a certificate, and
copies the unit, the timers and the snippets only when they changed.

### What the live server relies on, and who installs it (v3.40.1 audit, updated v3.40.2, v3.40.3, v3.41.0 and v3.42.0)

| Item | Needed by | `provision.sh` installs it | Fixed in v3.40.1 |
|---|---|---|---|
| python3, python3-pip, python3-venv, git | venvs, checkout | yes | no (already) |
| redis-server | Company and Image caches, Route Map handoff | yes | no (already) |
| libzbar0 (libzbar0t64 on 24.04) | QR tab, app import | yes | no (already) |
| whois | Domain Intel, domain age | yes | no (already) |
| nginx | the web server | yes | yes (was never installed by a script) |
| sqlite3, curl, openssl, ca-certificates | release actions, checks, certificates, `.fecase` verification | yes | yes |
| nodejs | the Case File XSS test on the server | yes | yes |
| App venv packages (`requirements.txt`) | the app | yes (v3.40.3: lxml 6.2.0; v3.41.0: routemap-engine 0.9.1; v3.42.0: routemap-engine[offline] 0.10.0 and maxminddb 3.3.0; each reinstalled by `upgrade.sh` because the file changed) | no (already) |
| pytest (`requirements-test.txt`) | the test suite on the box | yes | yes (was installed by hand on the live box) |
| The MCP venv and its packages | the MCP server | yes | yes (was a manual step) |
| Service user | every unit (`User=ubuntu`) | yes, created when missing | yes |
| `/opt/falconeye`, `data/`, `private/` | databases, Telegram session, operator files | yes | yes (`private/` was manual) |
| `/var/log/falconeye` | gunicorn logs | yes | no (already) |
| `/opt/falconeye/backups` | `upgrade.sh` and `backup.sh` | created by those scripts (root, 0700) | no |
| `falconeye.service` | the app | yes | no (already) |
| `falconeye-nrd` timer, `falconeye-sweep` timer | NRD feed, retention sweep | yes | no (already) |
| `falconeye-asm-monitor` timer | ASM monitoring (off by default) | yes, only when enabled | no |
| `falconeye-dbip` service and timer, `data/dbip/` (DB-IP Lite City and ASN) | Route Map city-level placement and ASNs | yes, and run once; unless `ROUTEMAP_DBIP_ENABLED=false` | **v3.42.0** (new) |
| `ransomware-collect` service and timer | Ransomware Watch data | yes | yes (was installed by hand) |
| journald retention drop-in, logrotate file | log retention | yes | no (already) |
| nginx snippets: Cloudflare origin allow list, security headers | the vhost | yes; since v3.40.2 the allow list is rendered by the Cloudflare range refresh once it has run | no (already) |
| `falconeye-cf-ips` service and timer, `data/cloudflare-ips.txt` | the Cloudflare ranges nginx and the app trust | yes, and run once | **v3.40.2** (replaces the hand-installed `refresh-cf-cidr` cron) |
| nginx vhost | the site | yes, only when absent | no |
| TLS certificate in `/etc/ssl/falconeye` | nginx | a placeholder, only when absent | yes (nginx could not start without one) |
| Vendored static libraries (jsPDF, topojson-client, JSZip) | the frontend | yes (in the checkout) | no |
| FreeTSA certificates (`app/case/data/`) | Case File time-stamps | yes (in the checkout), checked by `fe_check_case_file` | no |
| Database and migrations | the app | yes (`fe_db_init`, release actions) | no |
| `.env` | every unit | yes, from `.env.example` when absent | yes (the service could not start without one) |
| Every `.env.example` variable | the app | listed by `fe_report_missing_env`; defaults in `app/config.py` | yes (report) |
| `conf.d/goaccess-logformat.conf`, the `goaccess_cf` access_log token in the live vhost | operator log tooling | **no, deliberately** | operator-only, stays out of the repo |
| `/opt/falconeye/ops` (daily report, firewall refresh), goaccess, its cron jobs | operator tooling | **no, deliberately** | operator-only |
| `/etc/cron.d/refresh-cf-cidr`, `/usr/local/bin/refresh-cf-cidr.sh`, `/etc/nginx/cloudflare-cidrs.conf` | nothing: it wrote `set_real_ip_from` lines no nginx file included | no | **v3.40.2**: retired by `fe_install_cf_ips` (moved into `/opt/falconeye/backups/retired-cf-cidr-<time>/`, not deleted) when nothing in nginx includes its output |
| The `falconeye` system user on the live box | nothing: every unit runs as `ubuntu` | no | left alone, unused |
| Host security agents, SSH and firewall configuration | the host | **no, deliberately** | outside FalconEye |
| The MCP client registration (`claude mcp add`, `claude_desktop_config.json`) | an operator's own machine driving the box over SSH | **no**: it lives on the client, see `docs/mcp.md` | v3.40.3: the documented form names the tailnet address and offers one key |

## Ownership invariant (root cause of past deploy friction, normalized 2026-07-25)

The whole tree under `/opt/falconeye/app_src` must be owned by **`ubuntu:ubuntu`**
(the service user). For a long time the tracked **files** were `ubuntu`-owned but
several **directories** (`app/`, `app/static/`, `app/utils/`, `app/ip_sources/`,
`tests/`) were owned by uid **501** (the Mac account), the leftover of an
`rsync -a` run as root whose follow-up `chown` step was skipped (macOS `rsync`
has no `--chown`, so the chown is a *separate* step and is easy to miss). Effect:
`ubuntu` could edit existing files in place but **could not create or delete**
files in those dirs, so `git pull` / `git reset --hard` and any new-file or
deletion deploy failed with permission errors, which is why deploys quietly
became "overwrite existing files in place" and the git checkout drifted.

**Fixed once, on 2026-07-25:**

```
sudo chown -R ubuntu:ubuntu /opt/falconeye/app_src
```

After this, `git reset --hard origin/main` works cleanly (verified), and the
checkout was reconciled from a stale v3.19.0 HEAD back to `origin/main`. **If a
future deploy ever reintroduces uid-501 on a directory (an `rsync` as root without
the chown), re-run the chown above.** Verify with:
`ssh … 'stat -c "%U:%G %n" /opt/falconeye/app_src/app /opt/falconeye/app_src/app/utils'`,
or count offenders directly:
`ssh … 'find /opt/falconeye/app_src ! -user ubuntu | wc -l'` (expect `0`).

**`staging_src` drifts independently and was still broken until 2026-08-23.**
`app_src` was normalized in July but `/opt/falconeye/staging_src` was not, so the
first staged deploy failed with `unable to unlink old 'app/config.py': Permission
denied` and `cannot create directory at 'tests/scanner'`. Fixed with the same
command against the staging path. **Check both trees.**

**Corollary: never run the deploy git commands under `sudo`.** With ownership
normalized they do not need root, and `sudo git` is what created the ~180
root-owned loose objects under `.git/objects/` that later made ordinary commits
fail with `insufficient permission for adding an object to repository database`.
Verify none exist: `ssh … 'sudo find /opt/falconeye/app_src/.git/objects -user root | wc -l'`
(expect `0`).

## Standard release sequence

Author on the Mac (`/Users/sigmund/code/falconeye`); the VPS checkout is a mirror.

1. **Make the change** on the Mac.
2. **Version bump, 5 places** (only when cutting a release). There is no shared
   version constant; every one of these is hand-edited, so grep before you push:
   `grep -rn "<old-version>" README.md app/main.py app/static/index.html`.
   - `app/main.py`: `FastAPI(version=…)` **and** the `/health` return.
   - `app/static/index.html`: JSON-LD `softwareVersion`.
   - `app/static/index.html`: the `?v=` cache-bust on **both** `app.js` and
     `style.css` (this is what makes browsers/Cloudflare refetch, no manual
     purge needed).
   - `README.md`: the `Current version: **x.y.z**` line near the top, **and**
     the "controls are in place as of vX.Y.Z" line under Security posture. This
     one is easy to miss and silently drifted from v3.20.0 to v3.28.0, eight
     releases, before anyone noticed.

   Version strings that are **not** part of the bump: `vX.Y.Z` references inside
   code comments, docstrings, HTML comments and `.env.example` are historical
   ("introduced in vX.Y.Z") and must be left alone. `Description=` in
   `falconeye.service` and the banner `echo` in `scripts/provision.sh` used to
   carry a version and sat at v3.5.0 for 23 releases; both are version-less now,
   so neither is a bump location.

   **Counterparty logic version (v3.40.2).** If the release changes anything
   that can alter what a Counterparty Check returns (anything under
   `app/counterparty/`, or Hunt's `detect_parked`), bump
   `COUNTERPARTY_LOGIC_VERSION` in `app/counterparty/__init__.py` and run
   `python -m tests.counterparty.test_logic_version --refresh`. The number is part
   of the cache key, so results from the old logic are never served after the
   upgrade and no flush or release action is needed; the sweep deletes the old
   rows after `COUNTERPARTY_CACHE_HOURS`. `tests/counterparty/test_logic_version.py`
   fails when the files change and the number does not.

   **IP Reputation and Domain Intel logic versions (v3.40.3).** The same rule for
   the other two result caches. If the release changes anything that can alter
   what an IP or Domain lookup returns (`app/routers/ip_intel.py`,
   `app/ip_sources/`, `app/utils/abusech.py`; `app/routers/domain_intel.py`,
   `app/utils/domain.py`), bump `IP_INTEL_LOGIC_VERSION` or
   `DOMAIN_INTEL_LOGIC_VERSION` in `app/logic_versions.py` and run
   `python -m tests.unit.test_cache_logic_versions --refresh`. The number is the
   key prefix (`v<N>|<ip>`, `v<N>|<domain>`), so old rows never match after the
   upgrade, and the sweep deletes them. No release action, no flush step in the
   notes: the 3.34.0 and 3.34.1 flush actions are the last of their kind.
   `tests/unit/test_cache_logic_versions.py` fails when the files change and the
   number does not.

   From v3.38.28 the three `index.html` spots are also checked on the box:
   `upgrade.sh` and `provision.sh` fetch the served page after the health check
   and warn, naming the string, if the JSON-LD `softwareVersion` or either `?v=`
   query string does not carry the new version. The counts the docs publish (tab
   count, MCP tool count, IP verdict sources, username platforms) are checked by
   `tests/unit/test_doc_counts.py`, which reads each figure from the code.

   **Never remove `--forwarded-allow-ips 127.0.0.1` from the ExecStart line, and
   never set `FORWARDED_ALLOW_IPS` in `.env`.** Every per-IP rate limit depends
   on it. uvicorn rewrites the client peer from `X-Forwarded-For` only for peers
   in that list, taking the **right-most** entry, which nginx sets to the
   Cloudflare edge IP, and which `app/utils/client_ip.py` then checks against the
   Cloudflare ranges. With `*` uvicorn takes the **left-most** entry instead,
   which is fully caller-supplied: the peer becomes attacker-chosen and the paid
   LLM endpoints lose their limits. An explicit CLI flag beats the env var, which
   is why the flag is there rather than a comment. `tests/unit/test_client_ip.py`
   fails if it is removed. If the unit file changed, `sudo systemctl
   daemon-reload` before restarting or systemd keeps running the old ExecStart.
3. **CHANGELOG.md**. Keep a Changelog format: `## [x.y.z] - YYYY-MM-DD`, newest
   on top, `---` between entries. That separator is a **plain ASCII hyphen**, not
   an en/em dash; check an existing heading before writing a new one.
4. **Merge, tag, push: all from the Mac** (Mac `origin` is SSH with a key; `gh`
   is authed as `osintph` and is **not** on the VPS). History is **linear, no
   merge commits**, so land feature work with a fast-forward:
   `git checkout main && git merge --ff-only <branch>`. Tags are **annotated**
   (`git tag -a vX.Y.Z -m "…"`, tagger `osintph <sb@osintph.info>`). Then
   `git push origin main && git push origin vX.Y.Z`. Confirm it landed:
   `git ls-remote --tags origin vX.Y.Z`.
5. **Deploy, one command, on the box:**

   ```bash
   sudo /opt/falconeye/app_src/scripts/upgrade.sh v3.34.4
   ```

   With no argument it takes the newest `v*` tag. `--dry-run` prints every change
   it would make and touches nothing. This is the **only supported upgrade
   path**: it backs up `.env`, the database and the installed unit, checks out
   the tag, then **re-execs the checked-out `scripts/upgrade.sh`** (guarded by
   `FE_UPGRADE_REEXECED` so it happens at most once, skipped in `--dry-run`) so the
   rest of the run uses the target version's own `upgrade.sh` and `common.sh`
   rather than the pre-checkout copy the process started with. It then reinstalls
   dependencies only if `requirements.txt` moved, copies the
   systemd unit and reloads systemd **if the unit changed**, installs and enables
   the `falconeye-asm-monitor` timer **only when `ASM_MONITORING_ENABLED=true`**,
   installs and enables the `falconeye-nrd` feed timer **unless
   `HUNT_NRD_ENABLED=false`**, installs and enables the `falconeye-dbip` timer
   and runs one DB-IP download and check **unless `ROUTEMAP_DBIP_ENABLED=false`**
   (v3.42.0; a failure is a warning), updates nginx
   snippets (and any `conf.d` file already installed), warns if the shipped vhost
   has drifted without ever overwriting yours, generates `ASM_SIGNING_KEY` and
   `FE_HASH_KEY` into `.env` if either is missing, applies the release actions the
   release declares, then (v3.39.0) installs and enables the 15-minute
   `falconeye-sweep` timer, the gunicorn logrotate file (printing `logrotate -d`
   for it) and the journald retention drop-in, restarts the service and checks
   `/health` reports the new
   version. A version mismatch fails loudly with the rollback command. It then
   checks the served page carries the same version in its JSON-LD and both asset
   `?v=` strings; a miss there is a warning naming the string, not a rollback,
   because the service is already up and serving.

   Stage first on `:8001` for anything that adds a router, a table or a
   dependency (see "Staging" below); `FE_APP_SRC`, `FE_SERVICE` and the other
   `FE_*` variables point the same script at the staging checkout.

   Rolling back is the same command with the old tag:
   `sudo /opt/falconeye/app_src/scripts/upgrade.sh v3.34.2`.

6. **GitHub release from the Mac:**
   `gh release create vX.Y.Z --repo osintph/falconeye --verify-tag --title "vX.Y.Z: <summary>" --notes-file <file>`.

7. **Keep both checkouts in sync** so they never drift:
   `ssh … 'cd /opt/falconeye/staging_src && git fetch --tags origin && git reset --hard <tag-or-origin/main>'`.
   Leave **no feature branch** checked out on the box:
   `git rev-parse --abbrev-ref HEAD` should be `main`.

## Log directory

gunicorn writes `/var/log/falconeye/access.log` and `/var/log/falconeye/error.log`.
Nothing in the unit created that directory until v3.34.2, and gunicorn opens both
files before dropping into the worker loop, so a missing or root-owned directory
is not a degraded log: it is `PermissionError` at startup, `Restart=always`, and
a crash loop that serves nothing. `scripts/provision.sh` created the directory,
which is why the reference deployment never hit it and a manual install did.

`falconeye.service` now declares:

```
LogsDirectory=falconeye
```

Per `systemd.exec(5)`, systemd creates `/var/log/falconeye` before `ExecStart`,
owns it to `User=`/`Group=`, and "if the specified directories already exist and
their owning user or group do not match the configured ones, all files and
directories below ... will have their file ownership recursively changed to match
what is configured". The mode comes from `LogsDirectoryMode=` (default 0755). The
directory survives `systemctl stop`.

Two consequences worth knowing:

- **It repairs as well as creates.** A `/var/log/falconeye` left owned by `root`
  is handed to the service user on the next start, along with everything under it.
- **It is a unit-file change, so `daemon-reload` is mandatory.** The running
  system reads `/etc/systemd/system/falconeye.service`, not the checkout. An
  upgrade that skips the copy and the reload keeps the old behaviour and the bug.

Check it landed:

```bash
systemctl show falconeye -p LogsDirectory      # LogsDirectory=falconeye
ls -ld /var/log/falconeye                      # drwxr-xr-x ubuntu ubuntu
```

To prove the repair on a box that is already healthy, move the directory aside
and restart: systemd recreates it with the right owner and gunicorn starts
clean. The old logs stay in the directory you moved.

### Rotation (v3.39.0)

Until v3.39.0 nothing rotated these two files; the live access log had grown
since its directory was created, and it records request paths, which carry the
looked-up value for tabs that put it in the URL. `deploy/logrotate/falconeye` is
installed to `/etc/logrotate.d/falconeye` by `fe_install_logrotate` from both
scripts: `/var/log/falconeye/*.log`, daily, 14 kept, `compress` with
`delaycompress`, `missingok`, `notifempty`, `sharedscripts`. Its `postrotate`
runs `systemctl kill --signal=USR1 --kill-whom=main falconeye.service`: USR1 to
the gunicorn master is "Reopen the log files"
(<https://docs.gunicorn.org/en/stable/signals.html>, "Master process"), so there
is no restart and no dropped request. The installer prints `logrotate -d` for the
file, which only reports what it would do. Check by hand with:

```bash
sudo logrotate -d /etc/logrotate.d/falconeye
ls -l /var/log/falconeye/
```

## State to persist

> **v3.35.0 adds nothing to this list.** The Route Map tab's only persistent
> state is four tables inside `data/falconeye.db`, which is already the first
> essential entry below. See "Route Map" for what they hold.
>
> **v3.37.0 (Attack Surface Management) adds nothing either.** Its state is the
> `asm_*` tables inside `data/falconeye.db` (already the first essential entry),
> plus the ASM signing key and, where configured, the operator key hash and TOTP
> secret, which live in `.env` (also already listed). See "Attack Surface
> Management" for what they hold and how an owner deletes their own records.
>
> **v3.38.0 (one-time results + Phishing Hunt) adds nothing, and stores less.**
> Scan and hunt results are no longer stored; `ASM_PDF_DIR`
> (`data/asm_pdfs/` by default) holds report PDFs only until download or the TTL
> sweep, so it is deliberately ephemeral and is NOT backed up. The Hunt keeps no
> persistent state beyond the metadata-only audit row in `data/falconeye.db`.
>
> **v3.38.18 (NRD feed) adds nothing to back up.** The newly-registered-domain
> store `HUNT_NRD_DIR` (`data/nrd/` by default) is a rolling cache the daily
> `falconeye-nrd.timer` repopulates, so it is deliberately NOT backed up. The one
> operator file the feature class added, the free-mail override, IS now listed
> below (it is kept outside git, like the ransomware watchlist).
>
> **v3.42.0 (DB-IP Lite) adds nothing to back up.** `ROUTEMAP_DBIP_DIR`
> (`data/dbip/` by default) holds two downloaded files that `falconeye-dbip.timer`
> and every upgrade fetch again, so it is deliberately NOT backed up.


Everything in this table is state `git reset --hard` cannot put back. The list
lives in `fe_state_paths()` in `scripts/lib/common.sh`; this table is generated
from it and a test fails if the two disagree.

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

### Back up and restore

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

### Ephemeral root disks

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

## Rollback

```bash
sudo /opt/falconeye/app_src/scripts/upgrade.sh <previous-tag>
```

The same command that upgrades rolls back: it is a checkout of a tag plus the
same unit, nginx, dependency and health steps. A failed health check prints this
line with the right tag already filled in, taken from where the checkout was
before the upgrade started.

What it does **not** roll back: the database and `.env`, because a downgrade that
silently reverts data is worse than one that does not. Both are backed up before
anything changes, under `/opt/falconeye/backups/<timestamp>/`, along with the
unit that was installed at the time. Restore by hand if a release actually
changed them:

```bash
sudo systemctl stop falconeye
sudo cp /opt/falconeye/backups/<timestamp>/falconeye.db /opt/falconeye/data/falconeye.db
sudo chown ubuntu:ubuntu /opt/falconeye/data/falconeye.db
sudo systemctl start falconeye
```

By hand, if the script is unavailable (the equivalent of what it does):

```
ssh … 'cd /opt/falconeye/app_src && git reset --hard <previous-tag-or-sha>'
ssh … 'sudo /opt/falconeye/venv/bin/pip install -r requirements.txt'   # only if deps changed
ssh … 'sudo cp /opt/falconeye/app_src/falconeye.service /etc/systemd/system/ && sudo systemctl daemon-reload'
ssh … 'sudo systemctl restart falconeye'
curl -s http://127.0.0.1:8000/health   # expect the OLD version back
```

## Staging on `:8001`

There is **no staging service**. `falconeye.service` is the only FalconEye unit,
so there is nothing to `systemctl restart` and no staging journal. Staging is the
second checkout plus a throwaway uvicorn:

```
ssh … 'cd /opt/falconeye/staging_src && git fetch --tags origin && git reset --hard vX.Y.Z'
ssh … 'cd /opt/falconeye/staging_src && nohup env FALCONEYE_DB=/tmp/falconeye_staging.db \
   /opt/falconeye/venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8001 \
   > /tmp/staging_8001.log 2>&1 &'
```

Read `/tmp/staging_8001.log`, not `journalctl`. Smoke-test against
`http://127.0.0.1:8001` directly, which bypasses Cloudflare.

Two traps, both hit on 2026-08-23:

- **Never `pkill -f "port 8001"` over SSH.** The pattern matches your own remote
  command line and kills the SSH session, silently, with empty output. Kill the
  listener by PID instead:
  ```
  PID=$(sudo ss -ltnp | grep ":8001" | grep -o "pid=[0-9]*" | head -1 | cut -d= -f2); kill "$PID"
  ```
- **A fresh `FALCONEYE_DB` has no `phishing_scans` table**, so `/api/scanner/scan`
  returns 500 `no such table: phishing_scans` on a clean staging DB. That table
  comes from `scripts/db_init.py`; the scanner router does not self-create it the
  way newer routers do. It is a staging artifact, not a regression. Copy the
  schema in **as `ubuntu`, not root** (root writes fail with "attempt to write a
  readonly database"):
  ```
  sudo sqlite3 /opt/falconeye/data/falconeye.db ".schema phishing_scans" > /tmp/ps.sql
  sqlite3 /tmp/falconeye_staging.db < /tmp/ps.sql
  ```

## nginx files, and what the repo ships

The vhost `nginx/falconeye.conf` does not stand alone. It has one required
dependency and one optional one, both of which live in the repo:

| File | Installs to | Required |
|---|---|---|
| `nginx/falconeye.conf` | `/etc/nginx/sites-available/falconeye` | yes |
| `nginx/snippets/cloudflare-origin-allow.conf` | `/etc/nginx/snippets/` | yes, the vhost includes it |
| `nginx/conf.d/goaccess-logformat.conf` | `/etc/nginx/conf.d/` | no, opt in |

`scripts/provision.sh` installs the first two. The third is a deliberate manual
step, described below.

History worth keeping: until v3.32.2 the vhost named `log_format goaccess_cf`,
whose only definition sat in an uncommitted file on the production box. Every
deploy from a clean clone died at `nginx -t` with
`unknown log format "goaccess_cf" in /etc/nginx/sites-enabled/falconeye:68`.
`tests/unit/test_nginx_config.py` now assembles a throwaway nginx prefix out of
the repo's `nginx/` tree alone and runs a real `nginx -t` over it, so any
reference to something the repo does not ship fails in CI rather than on a
stranger's server. That test needs the `nginx` and `openssl` binaries and skips
without them, so it does not run on the Mac. Run it on the VPS before a release
that touches nginx.

### Cloudflare ranges: one list, refreshed daily (v3.40.2)

nginx's origin allow list and the application's trusted-proxy check use one list.

| What | Where |
|---|---|
| The refresh | `scripts/refresh_cloudflare_ips.py`, run as root by `falconeye-cf-ips.timer` daily at 04:20 UTC (randomized up to 30 minutes) and once by `provision.sh` and `upgrade.sh` |
| Source | `https://api.cloudflare.com/client/v4/ips` (public, no key; the same ranges as `https://www.cloudflare.com/ips-v4/` and `/ips-v6/`) |
| The list the app trusts | `/opt/falconeye/data/cloudflare-ips.txt` (next to the database), read by `app/utils/cloudflare_ips.py`, re-checked at most once a minute |
| The nginx snippet | `/etc/nginx/snippets/cloudflare-origin-allow.conf`, rendered from the same list |
| Seed | `CLOUDFLARE_IPV4` and `CLOUDFLARE_IPV6` in `app/utils/cloudflare_ips.py`; the shipped snippet is rendered from them |

Safe failure: a download that fails, is not a successful API answer, holds a
malformed, private or overly broad (wider than /8 or /12) range, lacks a family, or
has fewer than 75% as many ranges as the last good list is rejected. The last good
list stays, the run logs `download rejected (...): kept the last good list` and
exits 2, so `systemctl --failed` shows it. When the snippet changes, the old one
is backed up, the new one written, and `nginx -t` run; on failure the old snippet is
restored and the run exits 3. nginx is reloaded only after a passing test. The
refresh never touches ufw, SSH or Cloudflare settings, and nginx has no
`set_real_ip_from`: the application decides which peer may set
`CF-Connecting-IP`.

```bash
systemctl list-timers falconeye-cf-ips.timer
sudo journalctl -u falconeye-cf-ips.service -n 20
head -3 /opt/falconeye/data/cloudflare-ips.txt
```

Once the list exists, `upgrade.sh` no longer copies the shipped snippet over the
rendered one, because that would roll back a Cloudflare change. Not behind
Cloudflare and keeping your own ranges in the snippet? Set
`CLOUDFLARE_IPS_REFRESH=false` in `.env`: the timer is disabled and an existing
snippet is left alone.

Before v3.40.2 the production box had a hand-installed cron
(`/etc/cron.d/refresh-cf-cidr`) writing `set_real_ip_from` lines to
`/etc/nginx/cloudflare-cidrs.conf`, a file no nginx configuration included.
`fe_install_cf_ips` retires it into the backup directory when nothing includes
that file.

### Upgrading an install whose nginx files were hand-edited

The v3.32.1 vhost did not deploy from a clean clone, so anyone who hit the
`goaccess_cf` error most likely fixed it by editing
`/etc/nginx/sites-available/falconeye` by hand, usually by deleting the format
name from the `access_log` line. That edit and v3.32.2 do not conflict.

Re-running the provision step overwrites the live file with the repo's copy,
which now carries the same plain `access_log` line as the hand edit, plus the
snippet includes:

```
cd /opt/falconeye/app_src && git fetch --tags origin && git reset --hard v3.32.2
sudo cp nginx/snippets/*.conf /etc/nginx/snippets/
sudo cp /etc/nginx/sites-available/falconeye /etc/nginx/sites-available/falconeye.bak-$(date +%Y%m%d-%H%M%S)
sudo cp nginx/falconeye.conf /etc/nginx/sites-available/falconeye
sudo nginx -t && sudo systemctl reload nginx
```

Copy the snippets **before** the vhost. The vhost includes them, so in the other
order `nginx -t` fails and the reload is refused, leaving the old config running.

Anything else that was hand-edited in that file is overwritten too, so diff
first if the install has local changes beyond the `access_log` line:

```
diff -u /etc/nginx/sites-available/falconeye /opt/falconeye/app_src/nginx/falconeye.conf
```

To keep real visitor IPs in the log after upgrading, follow the GoAccess step
below. It is now an explicit opt-in rather than a hidden dependency.

### GoAccess log format (optional, Cloudflare only)

The default `access_log` line uses nginx's built-in `combined` format, which
logs `$remote_addr`. Behind Cloudflare that is the edge IP, so every line looks
like it came from Cloudflare and GoAccess reports are useless. To log the real
visitor IP instead:

```
sudo cp /opt/falconeye/app_src/nginx/conf.d/goaccess-logformat.conf /etc/nginx/conf.d/
sudo vi /etc/nginx/sites-available/falconeye     # append goaccess_cf to the access_log line
sudo nginx -t && sudo systemctl reload nginx
```

The line becomes:

```
access_log /var/log/nginx/falconeye_access.log goaccess_cf;
```

Order matters and is already correct: `nginx.conf` includes `conf.d/*.conf`
before `sites-enabled/*`, so the format is defined by the time the vhost refers
to it. Install the conf.d file first, or `nginx -t` fails.

**This format only works behind Cloudflare.** It logs
`$http_cf_connecting_ip`, which is empty when nothing sets that header, and
every log line then starts with a bare `-`. Without Cloudflare, stay on the
default format.

### Route Map uploads need a challenge skip rule

The Route Map "run it on my machine" command is run from a terminal, often on a
server. Cloudflare's Managed Challenge and Bot Fight Mode treat a bare `curl`
from a datacenter IP as a bot and answer with an HTML interstitial
("Just a moment..."), so the upload never reaches the application and the trace
never appears in the tab. Observed from an OVH host against the public instance.

Add a WAF skip rule for the ingest path only:

```
(http.request.uri.path contains "/api/routemap/ingest/")
```

Action: **Skip**, with *Managed Challenge*, *Bot Fight Mode*, *Browser Integrity
Check* and *Security Level* ticked. Leave the rest of the site alone: this is
the one endpoint whose legitimate clients are not browsers.

It stays safe to exempt because the path carries its own credential. The token
is 32 bytes of `urandom`, single use, expires in ten minutes, is bound to the
page that minted it by a separate poll key, and the endpoint caps the body at
256 KB and is rate limited per IP like every other write path. There is nothing
for an unauthenticated caller to reach: a wrong token is a 404.

Two things make a missing rule obvious rather than silent:

- the endpoint answers JSON on every outcome, so an HTML body is visibly not us
- the generated `curl` uses `-f` and prints the HTTP status, and says in plain
  words that an HTML reply means the operator's Cloudflare settings are
  blocking uploads

## Deploying behind Cloudflare on other infrastructure

The stock config assumes Cloudflare in front, which is the supported path, but
it also assumes a single VPS with a public IP. Running it behind Cloudflare on
AWS or similar needs four things settled. Nothing in `nginx/falconeye.conf`
changes for this topology: keep the origin allow include exactly as shipped.

**1. Origin certificate.** Generate one in the Cloudflare dashboard under
SSL/TLS > Origin Server, and save the pair at the paths the vhost already
expects:

```
/etc/ssl/falconeye/origin.crt
/etc/ssl/falconeye/origin.key
```

`sudo chmod 600 /etc/ssl/falconeye/origin.key`. An Origin CA certificate is
trusted by Cloudflare and by nothing else, which is the point: it is only ever
presented to the edge.

**2. SSL/TLS mode: Full (strict).** Anything less undermines the rest of this
section. *Flexible* sends plaintext from the edge to the origin. *Full* accepts
any certificate the origin presents, including a self-signed one, so it does not
authenticate the origin at all. Only *Full (strict)* validates it.

**3. Inbound firewall: Cloudflare ranges only.** On AWS this is the security
group on the instance or load balancer, and it replaces nothing in nginx: the
`allow`/`deny` snippet stays as a second, independent layer. Allow **443 from
the published IPv4 and IPv6 ranges only**, from
https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6.
`nginx/snippets/cloudflare-origin-allow.conf` carries the same two lists and is
the convenient copy source. Do not leave 443 open to `0.0.0.0/0` on the theory
that nginx will deny it: that is one config mistake away from an exposed origin,
and it lets anyone confirm the origin address.

Both lists matter. An IPv6-only inbound rule is easy to forget on AWS, and
Cloudflare will reach an instance over IPv6 if the subnet has it.

**4. Cloudflare Access is enforced at the edge only.** If you put Zero Trust
Access with SSO in front, understand where the boundary is: **FalconEye does not
validate `Cf-Access-Jwt-Assertion`.** There is no JWT verification anywhere in
the application. Access is a door in front of the origin, not a check inside it,
so anything that reaches the origin directly is unauthenticated and gets the
full tool, including the endpoints that spend money on LLM calls.

That makes step 3 load-bearing rather than defence in depth. The origin must be
unreachable except through Cloudflare, or Access is decorative.

### Cloudflare Tunnel

Tunnel is the usual pairing with Access on AWS, and it changes the client IP
handling, because `cloudflared` connects to nginx over the loopback interface.

**Origin allow list.** The peer is `127.0.0.1`, which is not a Cloudflare edge
range, so the shipped snippet denies everything. Replace its contents with:

```
allow 127.0.0.1;
deny all;
```

With a Tunnel there is no inbound port to firewall, so this replaces step 3
above: `cloudflared` makes an outbound connection and the instance need not
accept any inbound traffic at all.

**Client IP: use the header, not the chain.** Verified behaviour of
`cloudflared`, which is not what the naive reading suggests:

- It sets `CF-Connecting-IP` to the real visitor, correctly. Cloudflare
  overwrites any client-supplied value at the edge, so it is not spoofable.
- It does **not** sanitise `X-Forwarded-For`. It *appends* the visitor to
  whatever `X-Forwarded-For` the caller sent
  (https://github.com/cloudflare/cloudflared/issues/1426, still open), so that
  header arrives partly caller-controlled.

With the shipped nginx config the right-most untrusted entry happens to be the
real visitor today, so rate limiting is correct **by accident**: it depends on
`cloudflared` appending rather than prepending. If that open issue is ever fixed
in the obvious way, the right-most untrusted entry becomes the caller's own
first value and `get_client_ip()` starts returning an attacker-chosen address.
Do not rely on it. Pin the behaviour to the header instead.

In the `location /` block, stop forwarding the chain:

```
proxy_set_header X-Forwarded-For "";
```

An empty value means nginx omits the header entirely, so uvicorn has nothing to
rewrite the peer from and the app's peer stays `127.0.0.1`. `CF-Connecting-IP`
passes through untouched. Then, in `/opt/falconeye/.env`:

```
TRUSTED_PROXY_CIDRS=127.0.0.1/32
```

Now the peer is a trusted proxy, the authoritative header is believed, and the
result is correct regardless of what `cloudflared` does to `X-Forwarded-For`.

**Both halves are required.** Clearing `X-Forwarded-For` without setting
`TRUSTED_PROXY_CIDRS` makes every request key on `127.0.0.1`: one shared
rate-limit bucket for the entire internet. This is the one topology where that
variable is the right answer, and it is why it exists.

Verify after deploying, from two different networks, that the rate-limit
counters move independently.

## Deploying without Cloudflare

The stock config assumes Cloudflare is in front. Three separate things encode
that assumption, and they have to be dealt with together, because fixing one
and not the others is worse than fixing none.

**1. The origin allow list.** `nginx/falconeye.conf` includes
`snippets/cloudflare-origin-allow.conf`, which allows Cloudflare's published
edge ranges and denies everything else. On a deployment that is not behind
Cloudflare this denies every request, because no client ever matches. Either
delete the `include` line, or replace the snippet's contents with the CIDRs of
whatever actually fronts the origin and set `CLOUDFLARE_IPS_REFRESH=false` in
`.env`, or the daily Cloudflare range refresh (v3.40.2) renders Cloudflare's
ranges over yours.

**2. TLS.** `ssl_certificate` points at `/etc/ssl/falconeye/origin.crt`, a
Cloudflare Origin CA certificate. It is only trusted by Cloudflare, so a browser
reaching the origin directly will reject it. Issue a publicly trusted
certificate (certbot) and repoint both `ssl_certificate` and
`ssl_certificate_key`.

**3. The real client IP, which is what every rate limit keys on.** This is the
one that fails silently, so read the next section rather than skipping it.

### Rate limiting off Cloudflare: the failure to avoid

Every per-IP limit, including the daily caps on the paid LLM endpoints, keys on
`get_client_ip()` in `app/utils/client_ip.py`. It returns the app's TCP peer
address unless that peer is a trusted proxy that also sent `CF-Connecting-IP`.

Put a load balancer in front without adjusting nginx and the peer the app sees
becomes **the load balancer**, identically for every visitor on the internet.
Limits do not break loudly. They collapse into a single shared bucket: the
first ten callers that day consume the global allowance and everyone else gets
429s. Nothing in the UI says so.

**Setting `TRUSTED_PROXY_CIDRS` to the load balancer's CIDR does not fix this
on its own, and makes it harder to spot.** That variable only decides whose
`CF-Connecting-IP` header to believe. If nothing is setting that header, the
code still falls through to the peer address, so you keep the single bucket and
additionally suppress the one warning that would have told you
(`CF-Connecting-IP arrived from untrusted peer ...`). Leave it unset unless the
recipe below says otherwise.

The fix belongs in nginx: make `$remote_addr` the real client before it is
forwarded, using the realip module.

### Worked example: AWS Application Load Balancer

Placeholder CIDRs. Substitute the subnets your ALB's network interfaces live in
(the VPC subnets you attached it to), not the ALB's DNS name.

In the `server` block of `/etc/nginx/sites-available/falconeye`, replace the
Cloudflare include with:

```
# Trust X-Forwarded-For only from the ALB's own subnets, and resolve the chain
# back to the originating client. After this, $remote_addr IS the real visitor.
set_real_ip_from 10.0.0.0/24;      # ALB subnet A
set_real_ip_from 10.0.1.0/24;      # ALB subnet B
real_ip_header    X-Forwarded-For;
real_ip_recursive on;
```

Leave the rest of the `location /` block exactly as shipped. With `realip`
active, `$proxy_add_x_forwarded_for` already carries the real client, uvicorn
takes the right-most untrusted entry from it, and the app's peer becomes the
visitor. Rate limits then key correctly with no application change and
**`TRUSTED_PROXY_CIDRS` stays unset**. The default `combined` log format also
starts logging real visitor IPs, which is why the GoAccess format is not needed
here.

**In one sentence: behind an ALB, setting only `TRUSTED_PROXY_CIDRS` collapses
rate limiting because that variable only decides whose `CF-Connecting-IP` to
believe, and an ALB does not send that header, so every request still falls
through to the peer address, which is the load balancer, which is the same for
everyone.** Verified against the pinned uvicorn 0.29.0: with
`TRUSTED_PROXY_CIDRS` set to the ALB subnet and no `realip`, `get_client_ip()`
returns the ALB's address for every caller. The `set_real_ip_from` block above
is the fix; the variable is not.

Two traps specific to this layout:

- **Do not pair `realip` with `allow`/`deny` on the ALB CIDRs.** The realip
  module runs in the post-read phase, before the access phase, so by the time
  `allow`/`deny` is evaluated `$remote_addr` is already the visitor's address
  and an ALB-CIDR allow list denies everyone. Restrict the origin with the EC2
  security group instead: accept 443 only from the ALB's security group. That is
  the equivalent of the Cloudflare origin lock, and it is enforced before the
  packet reaches nginx.
- **The ALB must be the only thing that can reach the instance.** `realip`
  trusts `X-Forwarded-For` from those subnets. If a caller can hit the instance
  directly from inside them, it can name any client IP it likes.

### `--forwarded-allow-ips` off Cloudflare

`falconeye.service` pins `--forwarded-allow-ips 127.0.0.1` on the gunicorn
ExecStart line. **In the layout above it does not change.** That flag is about
gunicorn's immediate TCP peer, which is still the local nginx on the loopback
address no matter what sits upstream of nginx.

It only changes if you drop the local nginx and point the load balancer straight
at gunicorn. Then list the proxy's own addresses:

```
--forwarded-allow-ips 10.0.0.17,10.0.1.23
```

Two constraints on that value, both verified against the pinned uvicorn 0.29.0:

- **It matches literal addresses, not CIDRs.** `trusted_hosts` is a set of
  strings compared with `in`, so `10.0.0.0/24` matches nothing and silently
  leaves the peer as the proxy. An ALB's node addresses are not stable, which is
  a good reason to keep nginx on the instance.
- **Never `*`.** With `*` uvicorn stops scanning from the right and takes the
  **left-most** `X-Forwarded-For` entry, which is entirely caller-supplied. The
  peer address becomes attacker-chosen, and with it every rate-limit key.
  `tests/unit/test_client_ip.py` fails if the flag is removed or set to `*`.

### When `TRUSTED_PROXY_CIDRS` is the right tool

Exactly one condition: the fronting proxy sets `CF-Connecting-IP` itself, **and**
the app sees that proxy's own address as its peer. Both halves, or it does
nothing useful.

The Cloudflare Tunnel recipe above is the worked example, and is the case the
variable was added for: `cloudflared` supplies the header, nginx is configured
so the peer stays `127.0.0.1`, and `TRUSTED_PROXY_CIDRS=127.0.0.1/32` is what
connects the two.

It is the wrong tool everywhere else. Behind a plain load balancer that does not
send `CF-Connecting-IP`, setting it changes no behaviour and suppresses the one
warning that would have flagged the problem:

```
CF-Connecting-IP arrived from untrusted peer ... and was ignored;
rate limits are keying on the peer address.
```

Seeing that in the journal means the client IP is not being resolved correctly.
Fix the proxy configuration; do not silence it.

Every CIDR listed in the variable is a network permitted to name any IP as the
rate-limited client, so keep it as narrow as possible and never put `0.0.0.0/0`
in it.

## holehe: registered-service enumeration (optional, off, read this first)

Adds a "Registered Services" card to the Email Header tab's risk assessment. For
one sender address it reports which of a curated list of mainstream services say
that address already has an account. **Off by default, and unlike every other
optional source this one changes what your server does on the network.**

```
HOLEHE_ENABLED=true
# HOLEHE_PER_DAY=5
# HOLEHE_TIMEOUT_SECONDS=20
# HOLEHE_CONCURRENCY=4
```

### What enabling it actually does

This is not a vendor lookup. There is no API. For each service on the allowlist,
**your server** starts a signup or a login flow at that service and reads whether
it says the address is taken. One lookup is therefore about twenty outbound
requests from your IP to twenty third-party sites, on behalf of whoever typed an
address into the box.

Consequences you are opting into:

- **Your address makes the probes.** They are attributable to you, under your
  `OPERATOR_CONTACT_UA`.
- **Those sites may rate limit, CAPTCHA or block you.** Several of the modules are
  marked "frequent rate limit" upstream, and holehe's own answer to being rate
  limited is "change your IP". A blocked service produces no row here, but the
  block may also affect other things you do from that address.
- **It is a people-adjacent question.** "Where is this address registered" is
  useful for triaging a BEC sender and is also exactly what a people-search tool
  does. The allowlist deliberately contains no dating, adult or health services,
  because those turn the question into a different one. Keep it that way.

That is the whole reason it is off: a public instance should not make its
visitors' curiosity into outbound traffic from the operator's address without the
operator having decided so.

### Installing the library

Not in `requirements.txt`, on purpose:

| Fact | Value | Verified |
|---|---|---|
| Package | `holehe` | PyPI, 2026-09-27 |
| Version | 1.61, uploaded 2022-07-21 | PyPI JSON API |
| Repository | <https://github.com/megadose/holehe>, GPL-3.0, last pushed 2024-09-10, not archived, 118 open issues | GitHub API |
| Invocation | as a library: `async def module(email, client, out)` appends one dict to `out` | project README, "Python Example" |

GPL-3.0 is compatible with this project's AGPL-3.0, but it is still a licence an
operator should take on deliberately, and the package brings trio, tqdm, termcolor
and colorama for a feature that ships off.

```bash
sudo /opt/falconeye/venv/bin/pip install 'holehe==1.61'
sudo systemctl restart falconeye
```

**If the library is not installed, the source behaves exactly as if disabled**:
no card, no error, no log noise beyond one warning per module at import attempt.

### What is capped, and where

| Cap | Value | Where |
|---|---|---|
| Services probed | the 20-entry allowlist | `app/holehe/client.py`, `ALLOWLIST` |
| Hosts each module may reach | its own declared domains, enforced per request | `ALLOWED_HOSTS` and `_GuardedTransport` |
| Concurrency | 4, hard-capped at 8 | `config.HOLEHE_CONCURRENCY` |
| Wall clock per lookup | 20 s, partial results kept | `config.HOLEHE_TIMEOUT_SECONDS` |
| Per request | 8 s | `client.REQUEST_TIMEOUT` |
| Per IP per day | 5 | `config.HOLEHE_PER_DAY` |
| Cache | 12 h, own table `holehe_cache` | `config.HOLEHE_CACHE_TTL_HOURS` |

Only the service label and a boolean leave `app/holehe/client.py`. The modules also
return partially masked recovery emails and phone numbers; the sanitiser is an
allowlist of two fields, so those are dropped at the boundary rather than in the
template.

## Route Map (v3.35.0)

Maps the real network path to a target. Three ways to get a trace, one
pipeline. Nothing from a trace is stored.

Since v3.36.0 the engine (parsers, Hoiho client, site-code table, city list,
the physics bound) is the [routemap-engine](https://github.com/osintph/routemap-engine)
package, pinned by version in `requirements.txt` (routemap-engine 0.10.0 with
its `[offline]` extra since v3.42.0) and installed from PyPI by
`scripts/upgrade.sh` like any other dependency. The engine needs Python 3.11 or
later and dnspython 2.9.2 or later, both already what the scripts install; the
`[offline]` extra brings `maxminddb` (pinned at 3.3.0), which reads the DB-IP
files. What stays in
`app/routemap/` is web-specific: the Atlas client, the upload tokens and Redis,
the routes, and the wiring of this instance's config into the engine. Engine
log lines appear under the `routemap_engine.*` logger names, at the same level
and through the same handler as FalconEye's own.

### What it needs

| Thing | Needed for | Default |
|---|---|---|
| nothing | pasting a trace | always on |
| `redis-server` | the "run it yourself" upload handshake | installed by `provision.sh` |
| `ATLAS_API_KEY` + `ATLAS_ENABLED=true` | tracing from a RIPE Atlas probe | off |
| `HOIHO_ENABLED` | hostname geolocation via CAIDA | on |
| `ROUTEMAP_DBIP_ENABLED` and the files in `ROUTEMAP_DBIP_DIR` | city-level IP placement and ASNs on this server | on; downloaded by the scripts and the monthly timer |

`GET /api/routemap/capabilities` reports what this instance can actually do,
and the tab hides what it cannot. `upload_enabled` is a live Redis check, not a
config read: if Redis is down the tab offers pasting only, rather than printing
a command whose result can never arrive.

### Offline IP databases (DB-IP Lite, v3.42.0)

Hops that no hostname places are placed by IP address. Since v3.42.0 that first
reads **DB-IP Lite City** on this server; RIPEstat (`maxmind-geo-lite`, the call
FalconEye has always made) is asked only for the addresses the file does not
cover. **DB-IP Lite ASN** gives every public hop its AS number and organisation,
from which the tab builds the AS path. Neither file sends anything anywhere.

| | |
|---|---|
| Files | `dbip-city-lite-YYYY-MM.mmdb` (about 120 MB) and `dbip-asn-lite-YYYY-MM.mmdb` (about 9 MB) in `ROUTEMAP_DBIP_DIR`, default `/opt/falconeye/data/dbip`, owned by `ubuntu`. The newest month and the one before are kept. |
| Source | `https://download.db-ip.com/free/dbip-{city,asn}-lite-YYYY-MM.mmdb.gz` (December 2026: 59.5 MB and 5.3 MB packed). |
| Licence | CC BY 4.0 (<https://db-ip.com/db/lite.php>). The required credit is the link "IP Geolocation by DB-IP" to <https://db-ip.com>, on every page that shows the results; DB-IP's terms (<https://db-ip.com/tos.php>) say part of the data is from GeoNames under CC BY 3.0, which is credited next to it. Both appear under the map, in the PNG, in the PDF, in the JSON and MCP result (`attribution`), in the data-source footer and in the privacy policy. |
| Who downloads | `app/routemap/dbip_fetch.py`, run by `falconeye-dbip.service`: by `provision.sh` and `upgrade.sh` (`fe_install_dbip`, once per run) and by `falconeye-dbip.timer` on the 3rd of each month at 05:00 UTC plus up to an hour. A month already installed is not fetched again. |
| Checks before a file is installed | HTTPS to db-ip.com only (a redirect elsewhere is refused); at most 250 MB packed and 500 MB unpacked; the gzip stream complete with a good CRC; opens as a MaxMind DB of type `DBIP-City-Lite` or `DBIP-ASN-Lite`; built within `ROUTEMAP_DBIP_MAX_AGE_DAYS` (75) and not in the future; 8.8.8.8 and 1.1.1.1 give US and AU (City) and AS15169 and AS13335 (ASN). DB-IP's MD5 and SHA1 are not used: they are shown only on its HTML download page and do not say which file they cover. |
| When a download fails | The installed month stays in use; the unit exits 1 and shows failed; `upgrade.sh` prints a warning and carries on. With no file at all the tab places through RIPEstat, as before v3.42.0, and says so above the map. |
| Picking up a new month | Automatic: the app opens the newest file at the next trace, no restart. |
| Turning it off | `ROUTEMAP_DBIP_ENABLED=false` in `.env`, then an upgrade (or `sudo systemctl disable --now falconeye-dbip.timer` and a restart). |
| Memory | `maxminddb`'s C extension maps the file, so the 120 MB sit in the page cache once, shared by the three gunicorn workers and the MCP server, rather than in each process's heap. |

Check it:

```bash
systemctl list-timers falconeye-dbip.timer
journalctl -u falconeye-dbip.service -n 20 --no-pager
ls -l /opt/falconeye/data/dbip/
curl -s http://127.0.0.1:8000/api/routemap/capabilities | python3 -m json.tool | grep -A3 databases
```

Refresh by hand: `sudo systemctl start falconeye-dbip.service` (it prints what it
did to the journal).

### Before you enable RIPE Atlas

Three things you are agreeing to, and the first is not reversible:

1. **Measurements are public.** RIPE Atlas publishes one-off measurements,
   including the target a visitor typed, in its public measurement database.
   The tab says so under the Trace button and the privacy policy says so.
2. **They cost credits.** One traceroute is **60 credits**: RIPE's formula
   `10 * packets * (int(size/1500) + 1)` gives `10 * 3 * 1 = 30`, and a one-off
   result costs twice a periodic one
   (<https://atlas.ripe.net/docs/getting-started/credits>). Hosting a probe
   earns 15 credits a minute while it is connected, about 21,600 a day; a new
   account can claim a one-time 50,000 (same page). At
   `ATLAS_DAILY_CREDIT_CAP=15000`, the value `.env.example` suggests, that is
   about 250 traces a day; unset, the cap is 5000 (about 83 traces).
3. **The target goes to RIPE. The visitor's coordinates do not.** Probe
   selection is by AS number, then by distance computed on this server from the
   probe's own published coordinates. There is deliberately no `radius=` filter
   anywhere in `app/routemap/atlas.py`, and a test asserts that.

Create the key at <https://atlas.ripe.net/keys/> with **only** these
permissions: *get credit income info* and *schedule a new measurement*. Results
of public measurements are fetched without the key, and the code uses a
separate keyless client for them.

An expired, wrong or under-permissioned key is treated like "Atlas disabled":
a loud log line naming the cause and no key material, "Tracing temporarily
unavailable" in the tab, and the Advanced section opened with the target
pre-filled. Watch for:

```
journalctl -u falconeye | grep "RIPE Atlas refused the request as unauthorised"
```

### Probe selection and country "Unknown"

Selection is ASN-led on purpose. A software probe whose host did not publish a
location reports its country as `Unknown`, and a country-led search would miss
the one probe that is actually on the visitor's own network. Probes with no
published coordinates are kept as candidates and sorted last rather than
excluded.

### The carrier site-code table

Ships inside the routemap-engine package (`routemap_engine/data/site_codes.tsv`),
generated from each carrier's own published router list: Arelion (AS1299, its
looking glass) and, since v3.41.0, OVHcloud (AS16276, its network weathermap).
`GET /api/routemap/capabilities` reports the row count as `site_code_count`
(153 with engine 0.9.1 and 0.10.0). A new carrier or site
is a routemap release and a pin bump here, not an edit on the box. See
`routemap_engine/data/README.md` in that repository for how to add a carrier,
and why the table is deliberately narrow.

### State

Route Map stores **nothing** from a trace: not the text, not the coordinates,
not the city, not the visitor's IP. The only persistent state is inside
`data/falconeye.db`, which the existing backup already covers, and (v3.42.0) the
DB-IP files in `data/dbip/`, which are downloaded again rather than backed up:

| Table | Holds | Lifetime |
|---|---|---|
| `route_map_hostname_cache` | router hostnames and their Hoiho locations, plus one `__hoiho_ruleset__` row with the Hoiho ruleset date (v3.41.0) | 30 days |
| `routemap_atlas_spend` | credits spent per UTC day | 48 hours |
| `routemap_atlas_probes` | probe lists per ASN or country | 6 hours |
| `routemap_*_rl` | per-IP daily counters | 48 hours |

The upload handshake lives in Redis for at most
`ROUTEMAP_TOKEN_TTL_SECONDS` (default 600) and is deleted the moment the
browser collects it. **No change to `backup.sh`, `restore.sh` or the "State to
persist" list is needed for this release.**

## MCP server (optional, local mode only)

`app/mcp_server.py` serves eleven tabs as MCP tools over stdio, for an operator
driving their own instance from Claude Code or Claude Desktop. It is **not** part
of the web service, is never started by systemd, and must never be exposed on a
socket or a tunnel: stdio means the only caller is the user who launched it.

The SDK is deliberately **not** in `requirements.txt` (`mcp` requires
`uvicorn>=0.31.1`, and this deployment pins 0.29.0 for
`uvicorn.workers.UvicornWorker`), so it gets its own venv:

```bash
sudo python3 -m venv /opt/falconeye/mcp-venv
sudo /opt/falconeye/mcp-venv/bin/pip install -r /opt/falconeye/app_src/requirements.txt
sudo /opt/falconeye/mcp-venv/bin/pip install 'mcp==2.2.0'
```

Full setup, the exact `claude mcp add` command, the Claude Desktop config and the
troubleshooting table are in `docs/mcp.md`. On the public instance SSH is reachable
over the tailnet only, so a client registration names the tailnet address and
port (see "Driving a remote instance over SSH" there).

`asm_discover` (v3.40.3) runs only under the Attack Surface tab's own gate: a
domain verified in the tab with a live grant, or `operator_key` and
`operator_code` plus an engagement reference, checked by the unlock route's code.
`ASM_MCP_OPERATOR=true` in the MCP server's environment only turns the route on.
MCP calls arrive from 127.0.0.1, so if `ASM_OPERATOR_ALLOWED_CIDRS` is set, add
`127.0.0.1/32` to it to use operator scans over MCP.

## Hudson Rock (optional, best effort)

Adds infostealer exposure to Domain Intel and to the Email Header tab's risk
assessment. Offered by Hudson Rock in GitHub issue #1. **Off by default**, and
it should stay off unless an operator has read this section.

```
HUDSONROCK_ENABLED=true
# HUDSONROCK_PER_DAY=25
```

### Why it is off by default

Verified against the live endpoints and the vendor's own documentation on
2026-09-21:

| Question | Answer | How it was established |
|---|---|---|
| API key required? | **No** for the `osint-tools` endpoints | `curl` with no auth returned HTTP 200 for both search-by-domain and search-by-email |
| Published rate limit? | **None found** | Absent from the docs index (`docs.hudsonrock.com/llms.txt`), absent from the issue Hudson Rock filed, and no rate-limit headers on responses. 12 rapid requests all returned 200 |
| Published terms of use? | **None found** | The published docs cover the paid Cavalier product. Nothing states terms for the free endpoints |
| Caching allowed? | **Not stated**, but responses carry `Cache-Control: max-age=14400` | The vendor caches them at its own edge for 4 hours, so FalconEye caches for 4 hours and no longer |
| Public display allowed? | **Not stated** | The vendor solicited integrations publicly, which is an invitation, not a licence |

No published rate limit and no published terms is why this is opt-in. Hudson
Rock invited the integration, but an invitation is not a commitment, and an
operator switching this on is accepting a dependency that can change or vanish
without notice. It is built so that it can: every failure path renders exactly
what the source renders when disabled.

### What it sends and what it shows

Sent upstream: the domain being looked up, or the sender address parsed from a
pasted email header. Nothing else. **An operator running a public instance is
forwarding their visitors' lookups to a third party**, which is worth saying in
a privacy policy if you enable it.

Shown to the user: **stealer family names, compromise dates, and counts.**
Nothing else, ever.

That restriction is not cosmetic. Hudson Rock's published stealer schema carries
plaintext `credentials` (URL, username, password), `employee_session_cookies`,
`malware_path`, `ip`, `computer_name`, `installed_software` and `search_data`,
the victim's own search history. `app/hudsonrock/client.py` reduces every
response to an **allowlist** of safe fields before it leaves the server, so a
field Hudson Rock adds later cannot leak by default. Do not "improve" this into
a denylist, and do not move the filtering into the template.

### Operating it

- Cached 4 hours per query in `hudsonrock_cache`, its own table.
- Capped per client IP per day in `hudsonrock_rate_limit`, its own table,
  default 25. Cache hits do not consume the cap. The upstream quota is not ours
  to spend, so this is metered the same way the paid LLM endpoints are.
- Both tables self-create on import.
- Every failure (timeout, 429, 5xx, HTML error page, changed schema, over quota)
  produces one log line under `falconeye.hudsonrock` and renders nothing.
  Grep for it if the card is unexpectedly absent:
  `sudo journalctl -u falconeye --since today | grep hudsonrock`

Only domain and email are implemented. The issue also offers search-by-username
and search-by-phone. Neither is built, and neither should be: on a public,
unauthenticated tool they turn a compromise check into people-search.

## Operator identity

Everything that names who runs the instance is configurable, and every default
reproduces the public instance exactly, so an existing deployment that sets none
of these is unchanged. `OPERATOR_NAME` defaults to `OSINTPH`; before v3.38.28
the default was the hyphenated spelling, so an instance that leaves it unset
shows the new spelling after upgrading. One that sets it is unaffected.

```
# OPERATOR_NAME=Your Name or Org
# OPERATOR_URL=https://example.com
# OPERATOR_PROFILE_URL=https://github.com/you
# OPERATOR_TAGLINE=a short description rendered after the name
# OPERATOR_CONTACT_EMAIL=contact@example.com
# OPERATOR_PRIVACY_EMAIL=privacy@example.com
# CONTACT_ENABLED=false
# CONTACT_FORM_ACTION=https://formspree.io/f/yourform
```

These feed the `<meta>` and JSON-LD tags, the About box, the footer, the Contact
tab and the privacy policy. They are substituted **server-side** in
`render_index()` (`app/main.py`), not patched in by JavaScript, because half of
it is markup a crawler reads without running scripts.

**`SITE_ORIGIN` does double duty.** It already existed for signed image-upload
URLs; it is now also the canonical, OG and privacy-policy origin. Set it.

### Hiding the Contact page

`CONTACT_ENABLED=false` does three things, and the third is the one that
matters: the nav entry disappears, `GET /contact` returns **404**, and the panel
is **removed from the served HTML entirely**. Hiding it with CSS or dropping
only the nav entry would still ship the operator's address in the page source,
which is the thing a self-hoster is trying not to publish.

**No `CONTACT_FORM_ACTION`, no form (v3.39.0).** Before v3.33.0 the form posted
to the upstream operator's Formspree form unconditionally, and until v3.39.0 that
was still the unset default, so a self-hoster who set nothing forwarded their
visitors' messages to `osintph.info`. The default is now empty, and empty means
`render_index()` strips the form (between the `CONTACT_FORM_START`/`END`
markers) and shows a one-line note instead; the rest of the Contact tab and its
addresses stay. Set `CONTACT_FORM_ACTION` to your own endpoint to have a form.
`scripts/upgrade.sh` warns on every box where it is unset and never edits `.env`.
The public instance sets it in its own `.env`.

### Privacy policy accuracy (v3.38.29)

The policy and the in-tab privacy notes in `app/static/index.html` describe
what the code and the live box do today. v3.38.29 wrote down the gaps; v3.39.0
closed them, and the policy now states: Company dossiers are deleted after
`PROSPECT_RETENTION_DAYS` (rendered into the policy from config) and store
nothing about the caller; Attack Surface and Hunt run records hold only the
HMAC of the domain or keyword; revoking an Attack Surface grant deletes every
record for the domain; gunicorn's logs are rotated daily and kept 14 days
(`deploy/logrotate/falconeye`); nginx logs are kept 14 days by the distro's
logrotate; Route Map coordinates never travel in a URL; results are gone at most
about 75 minutes after a run. A change to any of those behaviours must change the
policy in the same release. The "updated" badge and its timed promise were
removed in v3.38.29 and `privacyUpdatedBadge()` in v3.39.0.

### What is not configurable, on purpose

The AGPL-3.0 notice and the link to the upstream repository render regardless of
every setting above. That is the licence, not branding, and
`tests/unit/test_operator_identity.py` fails if either disappears.

The sample inputs (`osintph.info` in the Domain and Breach tabs, and the home
page example card) are deliberately left alone. They are demo values sitting
beside a WannaCry wallet address and a `stripe.com` example, not a claim about
who runs the site, and swapping in a domain with no data makes the demo worse.

## Attack Surface Management (v3.37.0, one-time since v3.38.0)

The Attack Surface tab maps the internet-facing surface of a domain the requester
has proven they control, or any domain in operator mode for an authorised
engagement. The rule that governs the whole feature: no output of any kind is
returned for an unverified or blocked domain outside operator mode.

> **v3.38.0 made this one-time and removed monitoring.** A scan is shown once and
> delivered as a server-side PDF, then purged: the PDF and the on-screen result
> are deleted after the download completes, or otherwise by the sweep once older
> than `ASM_RESULT_TTL_SECONDS` (default one hour). From v3.39.0 the sweep runs
> every 15 minutes from `falconeye-sweep.timer` (`app/sweep.py`), as well as
> lazily on a hunt start or result poll, so a result is gone at most about 75
> minutes after its run. No scan results, host or finding rows, history or "my
> domains" view are kept. What is kept: the `asm_scans` row and the
> `asm_scan_audit` row, in which the domain, or a Hunt's keyword and legitimate
> domain (in `engagement`), is stored as `h1:` + HMAC-SHA256(`FE_HASH_KEY`,
> value). `finish_scan()` and `fail_scan()` convert the run row; the sweep
> converts any row a dead run left in plain text past the TTL (v3.39.0; before
> that both rows held plain text or an unsalted truncated SHA-256). The
> management link does one thing: revoke, which from v3.39.0 calls
> `store.delete_domain()` and deletes the grants, the domain and verification
> records, every run row and audit row for the domain, any unexpired result and
> PDF, and the `vstart_dom`/`vemail_dom` rate-limit rows. Monitoring is removed from the UI, API and MCP; its code is dormant
> behind `ASM_MONITORING_ENABLED` (off) for a future paid tier, and the timer is
> not installed. The v3.38.0 upgrade purges any host, finding and snapshot rows
> left by earlier versions.

### What it needs

Nothing extra for the free path. Discovery uses crt.sh, Cert Spotter, Mnemonic
passive DNS, the Wayback Machine and RIPEstat, all free and keyless (a free
`CERTSPOTTER_API_KEY` lifts the CT rate limit but is optional). The active probe
goes through `safe_fetch`; the port scan is a pure-Python TCP connect scan, so
there is no new system package and no raw-socket capability. Set `ASM_SIGNING_KEY`
to a high-entropy value (see `.env.example`) so grants survive a restart.

Optional enrichment is off by default and operator-gated where a vendor's terms
require it: `SHODAN_ENABLED` (host ports and CVEs; InternetDB keyless, the keyed
host lookup spends no query credits), `CENSYS_ENABLED` (unchanged from the IP
tab), and `BRIGHTDATA_ENABLED` (Web Unlocker, operator-only because its
acceptable-use policy forbids reselling proxy access; used only to fetch a page
the direct probe could not reach, never to scan).

### The verification gate

A normal user proves control two ways, their choice:

- **DNS TXT**: publish `falconeye-verify=<token>` on the apex, or the bare
  `<token>` at `_falconeye.<apex>`. Re-checked before every scan.
- **Email**: a one-time link to a fixed role address at the domain (admin,
  administrator, hostmaster, postmaster, webmaster, security). The grant binds to
  the browser that opens the link and presses the button.

Tokens are single use, expire in 24 hours, and are stored only as a hash.
Verification needs a working outbound mail path (the same `MAILGUN_*` settings the
abuse tab uses) for the email method; the DNS method needs nothing.

### Operator mode setup

Operator mode is **disabled unless configured**, and it leaves no trace in the UI
when off. Do NOT configure it on the public instance from an automated run. To
set it up on a box, as a human:

```bash
cd /opt/falconeye/app_src
sudo -u ubuntu /opt/falconeye/venv/bin/python scripts/asm_operator_setup.py
```

It prints the operator key and the TOTP secret exactly once (store the key in a
password manager, the secret in an authenticator app). The key is a long
single-line token: in a narrow terminal it can wrap across two or more display
lines, so copy the whole value (not just the first visible line) or the unlock
will fail with no hint as to why. It then shows the two `.env`
lines to add: `ASM_OPERATOR_KEY_HASH` (a bcrypt hash) and
`ASM_OPERATOR_TOTP_SECRET`. Add them (or pass `--write /opt/falconeye/.env`),
optionally set `ASM_OPERATOR_ALLOWED_CIDRS` to a tailnet or office range, and
restart the service. Unlock at the unlinked route `#asm-operator` in the Attack
Surface tab with the key and a current TOTP code. Each operator scan needs an
engagement reference; failed and successful unlocks are emailed to
`OPERATOR_CONTACT_EMAIL`.

### Monitoring (removed from the public product in v3.38.0)

Monitoring was moved to a future paid tier in v3.38.0 and is **removed from the
public product**: it is not exposed in the UI, the API or MCP, and the timer is
not installed. `ASM_MONITORING_ENABLED` stays **off** on the public instance.

The code is dormant behind that flag for a future paid tier. Only if a self-host
sets `ASM_MONITORING_ENABLED=true` does the upgrade (or provision) install and
enable `falconeye-asm-monitor.timer` (daily; each domain on its own weekly or
daily schedule), re-verify ownership before each run, pause and notify the owner
on failure, email a diff only when something changed, prune snapshots older than
`ASM_SNAPSHOT_RETENTION_DAYS` (180 by default), and apply the monitored-domain and
per-notification caps. Leave it off unless you are deliberately running that tier.

### State

ASM stores its state in the `asm_*` tables inside `data/falconeye.db` and its
secrets in `.env`, both already covered by the backup list, so this release adds
nothing to "State to persist". An owner can delete every record for their domain,
and revoke all access, from the management link emailed to them or from the tab.

## Phishing Domain Hunt (v3.38.0)

The Phishing Hunt tab finds newly registered and active domains impersonating a
brand. It hunts attacker infrastructure, so it is public and ungated; the Attack
Surface ownership gate is unchanged for scanning a domain the operator or a
visitor owns.

### What it needs

Nothing extra for the default path. Discovery uses crt.sh keyword search (Cert
Spotter has no keyword search and is used only per candidate for cert freshness),
dnstwist permutations (offline, no network), and urlscan.io keyword search.
URLhaus enrichment reuses the existing `ABUSECH_AUTH_KEY`. Each candidate gets one
homepage GET through the SSRF-safe fetcher plus a favicon fetch; there are no port
scans. Caps: `HUNT_MAX_CANDIDATES` (120), `HUNT_MAX_FETCHES` (40), `HUNT_PER_DAY`
(20 per IP). Set `HUNT_ENABLED=false` to hide the tab and 503 the API. An unlocked
operator session (the same one Attack Surface uses, `ASM_OPERATOR_KEY_HASH`) runs
the Hunt under its own higher caps and bypasses the public daily cap:
`HUNT_OPERATOR_PER_DAY` (200), `HUNT_OPERATOR_MAX_CANDIDATES` (300),
`HUNT_OPERATOR_MAX_FETCHES` (120).

### urlscan.io key (recommended)

urlscan is the PRIMARY keyword source for the Hunt. Its search API returns 403 to
unauthenticated clients, so without a key the urlscan source fails on every hunt
and the run is marked INCOMPLETE. Get a free key from urlscan.io (Settings, API
keys) and set `URLSCAN_API_KEY=<key>` in `/opt/falconeye/.env`, then restart. The
same key already benefits the URL and Domain tabs; the Hunt sends it as the
`API-Key` header per urlscan's docs. The free plan allows 1,000 searches a day
(public scans); a hunt uses one search.

### crt.sh keyword search is best effort (v3.38.5)

crt.sh has no cheap substring search, so a brand-keyword query is expensive and
frequently answers HTTP 502. Measured from the VPS on 2026-10-11, every crt.sh
query form (plain domain, `%keyword%` substring and bare keyword) returned a fast
502, so crt.sh was degraded crt.sh-side that period. This is NOT a per-IP block:
crt.sh has served the Domain Intel tab from this box for months, and the Domain
Intel and ASM crt.sh paths are unchanged and unaffected.

In the Hunt, crt.sh keyword search is therefore BEST EFFORT and never gates a run:

- The Hunt uses the plain keyword query (`?q=<keyword>`), not the expensive
  `%keyword%` substring.
- A crt.sh failure is Hunt-scoped (its own backoff gate, `hunt_crtsh`) and never
  affects Domain Intel or ASM, which do not consult that gate.
- Results are cached per keyword for 24h; a 502 backs the Hunt crt.sh call off for
  a window (`HUNT_CRTSH_BACKOFF`, default 600s) so a later hunt retries.
- The run is COMPLETE as long as urlscan (the primary keyword source) answered;
  crt.sh being down only drops one best-effort source, it does not force a false
  INCOMPLETE. Source status shows crt.sh as failed with a crt.sh-side reason, and
  never claims the IP is blocked, because it is not.

Keyword discovery therefore rests on urlscan, dnstwist permutations and the NRD
feed (on by default, below), with crt.sh contributing when it is healthy.

### Theme lexicons and campaign detection (v3.38.6)

Each watchlist brand has a theme lexicon in `app/hunt/themes.py` (MMDA: ncap, lto,
ncr, violation, fine, ...; PhilHealth: member, konsulta, benefit, ...; and the
other PH brands). A keyword hit whose brand is buried in an unrelated word with no
theme term and no urlscan flag is dropped as an irrelevant keyword match and
counted. Candidates that share a theme term are clustered into campaigns; a
cluster of three or more is reported as a named section and marks its members
Likely Phishing. To extend coverage, add a brand and its theme terms to the
`THEMES` dict, or a cheap TLD to `CHEAP_TLDS`, in that file; no env change needed.

### Newly registered domain feed (WHOISDS), on by default

Brand-new registrations are covered by a local feed that is **on by default**
(`HUNT_NRD_ENABLED=true`). A daily systemd timer, `falconeye-nrd.timer`, runs
`app.hunt.nrd_fetch`, which downloads the free WHOISDS daily lists (domain names
only, no login, permissively reusable, verified 2026-10-11) into a rolling local
store at `HUNT_NRD_DIR` (`/opt/falconeye/data/nrd`), pruned to `HUNT_NRD_DAYS`
(30). The Hunt keyword-filters that store with no network at hunt time. Coverage
is overwhelmingly gTLD; `.ph` is negligible, so NRD mostly helps on the gTLDs the
lookalikes actually use.

- The timer is installed and enabled by `scripts/upgrade.sh` and
  `scripts/provision.sh` (through `fe_install_nrd`) unless `HUNT_NRD_ENABLED=false`,
  which disables it. The fetcher creates `HUNT_NRD_DIR` itself and is idempotent
  (a day already stored is skipped), so nothing extra to provision.
- Check it with `systemctl list-timers falconeye-nrd.timer` and
  `journalctl -u falconeye-nrd.service`. A freshly installed box has an empty store
  until the first 06:30 UTC run (or run it once by hand:
  `sudo -u ubuntu /opt/falconeye/venv/bin/python -m app.hunt.nrd_fetch`).
- The store is a cache, deliberately NOT in the backup list: the timer rebuilds it.
- `HUNT_NRD_URL` is an OPTIONAL override: set it to a custom daily feed URL (plain
  text or zipped text, one domain per line) to use that instead of the WHOISDS
  store. Leaving it unset is the normal case.

The hunt still works from CT, permutations and urlscan if the feed is off.

### State

Hunt results are one-time, exactly like Attack Surface scans: shown once,
delivered as a PDF, then purged. Nothing is stored except the same metadata-only
audit row. There is no new persistent state to back up.

## Counterparty Check (v3.40.0)

A public tab and the `counterparty_check` MCP tool. Full description in
`docs/counterparty-check.md`.

### What it needs

Nothing to configure: no API key. It is on by default. The flags, all optional:

```
COUNTERPARTY_ENABLED=true
COUNTERPARTY_PER_DAY=25
COUNTERPARTY_CACHE_HOURS=24
```

Outbound traffic, from `COUNTERPARTY_SOURCES` in `app/ip_sources/catalog.py`:
registry RDAP servers (IANA bootstrap), public DNS, the Wayback Machine, Microsoft's
sign-in discovery endpoint (only when MX is Microsoft 365), the submitted domain's
own website, RIPEstat, and up to 50 similarly named domains (DNS, then one page
each). All HTTP goes through `safe_fetch` with its size caps and the operator
contact user agent.

### Wayback Machine pacing

The Internet Archive documents no rate limit, but refused this box's connections
for a while after a burst during testing on 2026-11-29. Wayback requests are
therefore spaced 3 seconds apart across every gunicorn worker (a SQLite gate,
`app/utils/host_gate.py`, row `wayback`), and after a refused connection Wayback is
not called for 10 minutes: checks in that window report the archive as not
queried, and the verdict says so. To see the gate:

```bash
sudo sqlite3 /opt/falconeye/data/falconeye.db "SELECT name, next_slot, blocked_until FROM host_gate"
```

### State

Tables in the existing database (no new file, so the backup list is unchanged):
`counterparty_cache` (results, keyed by HMAC-SHA256 under `FE_HASH_KEY` of the
logic version and the domain, 24 hours; since v3.40.2 the 15-minute sweep deletes
rows past `COUNTERPARTY_CACHE_HOURS`), `counterparty_rate_limit` (client IP, pruned
after 48 hours) and `host_gate`. No email local part is ever stored.

After an upgrade that changes the verdict logic nothing needs flushing: the
release bumps `COUNTERPARTY_LOGIC_VERSION`, which is part of the key (see
"Standard release sequence"). v3.40.1 predates this and was flushed by hand once.

RIPEstat (v3.40.2): a Counterparty and Domain Intel data call is retried once
after 1.5 s on a timeout, connection error, 429 or 5xx. RIPEstat's documented
limits are 8 concurrent requests per IP and registration above 1000 requests a
day (this instance is registered through the RIPE NCC ticket of 11 Dec 2026, see
"RIPEstat identifier" below); to see how often it is retried or fails:

```bash
sudo journalctl -u falconeye --since "1 day ago" | grep -c "RIPEstat .* retrying once"
sudo journalctl -u falconeye --since "1 day ago" | grep "RIPEstat .* failed twice"
```

### PDF tables (v3.42.3)

Every table in every PDF FalconEye makes sizes its columns from the content, so
an IP address (IPv4 or the full 39-character IPv6 form), a prefix, an AS number,
a port, a short server name such as `cloudflare`, an RTT, a score, a count, a
date or a status word never breaks inside itself. Free text wraps only at
spaces; hostnames and URLs may wrap anywhere; a cell with several addresses has
one per line. When the minimum widths do not fit, the type gets smaller (to 6 pt
in the browser, 6 pt on the server) before anything breaks.

| PDF | Made by | Tables |
|---|---|---|
| Attack Surface, Phishing Hunt | the server, ReportLab, `app/pdf/report.py` (`fit_table`) | source status, counts, hunt pipeline, campaign members, registrar groups, related outliers, brand abuse, findings, hosts, lookalike candidates |
| IP Reputation, Route Map, Counterparty Check, Case File | the browser, jsPDF, `app/static/app.js` (`feTable` with `feFitColumns`) | open ports; hops; identity strings; entities and the evidence appendix |
| Sock Puppet, Report Abuse, Ransomware Watch | the browser, jsPDF | none |

If a report ever shows a value split across lines, the checks are:

```bash
pytest tests/unit/test_pdf_tables_server.py tests/unit/test_pdf_tables_browser.py tests/unit/test_routemap_pdf_table.py
```

### RIPEstat identifier (v3.42.1)

Every request FalconEye sends to the RIPEstat Data API carries
`sourceapp=falconeye`: IP Reputation, Domain Intelligence, Counterparty Check,
Email Header, Attack Surface, Phishing Hunt and the Route Map (the fallback hop
geolocation through routemap-engine, the origin picker's suggestion and the
probe-selection AS lookup). RIPE NCC (Support ticket answered 11 Dec 2026)
allows non-commercial use of RIPEstat data in FalconEye, asked for one
`sourceapp` value per project, and asks to be contacted before any commercial
use. The value is fixed in `app/ripestat.py`, the only module that builds a
RIPEstat URL, and is not a setting. `tests/unit/test_ripestat_sourceapp.py`
fails if any other module spells out a RIPEstat data URL, and records every
request each tool sends to check the identifier.

Attack Surface ASN context (v3.42.2): up to v3.42.1 discovery passed no cache
connection to the ASN lookup, the cache read raised, and every run reported
RIPEstat as skipped ("RIPEstat did not return routing context"), without asking
for the AS overview or the announced prefixes. Discovery now opens the shared
`asn_intel_cache` table (`asn_intel.open_cache()`, the same 24-hour cache IP
Reputation uses), the lookup treats a missing connection as no cache, and the
RIPEstat row of a run names the AS, its holder, the covering prefix and the
announced prefix count. Phishing Hunt asks RIPEstat only for each candidate's
hosting AS number (`network-info`), which it clusters by; it never asked for
the AS overview. To see the ASN cache fill after a scan:

```bash
sudo sqlite3 /opt/falconeye/data/falconeye.db \
  "SELECT cache_key, fetched_at FROM asn_intel_cache ORDER BY fetched_at DESC LIMIT 5"
```

To print the URL and query the server builds (nothing is sent):

```bash
cd /opt/falconeye/app_src && /opt/falconeye/venv/bin/python -c \
  "from app import ripestat; print(ripestat.url('network-info'), ripestat.params('192.0.2.1'))"
```

## Case File (v3.40.0)

A public tab, plus a "Pin to case" control on every result card in every tab.
Full description, the canonical JSON form and the export layout are in
`docs/case-file.md`.

### What it needs

Cases live only in the visitor's browser. The server only:

- builds an RFC 3161 request for a manifest SHA-256, sends it to `TSA_URL`
  (default FreeTSA), and verifies the token against the vendored certificates
  in `app/case/data` before returning it (`POST /api/case/timestamp`);
- verifies an imported case's token (`POST /api/case/verify-token`);
- serves those certificates for exports (`GET /api/case/tsa-certs`);
- optionally summarises pins with Claude Haiku 4.5 (`POST /api/case/summary`),
  off unless `LLM_CASE_SUMMARY_ENABLED=true`.

```
CASE_TIMESTAMP_ENABLED=true
TSA_URL=https://freetsa.org/tsr
TSA_CA_CERT_PATH=
TSA_CERT_PATH=
CASE_TIMESTAMP_PER_DAY=20
TSA_MIN_INTERVAL_SECONDS=1.0
LLM_CASE_SUMMARY_ENABLED=false
LLM_CASE_SUMMARY_PER_DAY=10
```

FreeTSA's usage policy allows one request per second per IP. The gate in
`app/utils/host_gate.py` (row `tsa`) enforces that across all workers. If you point
`TSA_URL` at another authority, set `TSA_CA_CERT_PATH` and `TSA_CERT_PATH` to its
PEM certificates, or every token is rejected (by design: an unverified token is
never returned). Both scripts end with `fe_check_case_file`, which proves each venv
can import `pyasn1-modules` and read the certificates. It sends nothing to the
authority.

The CSP is unchanged: the browser never calls the authority, and JSZip is vendored
under `/static/lib/` (not `/static/vendor/`, which the Cloudflare WAF rule challenges).

### Verifying a .fecase offline

A `.fecase` is a zip. Unzip it and follow `VERIFY.txt` inside; in short:

```bash
unzip case.fecase -d case && cd case
sha256sum pins/*.json             # each must equal its "sha256" in manifest.json
sha256sum manifest.json           # must equal manifest.sha256
openssl ts -reply -in timestamp/manifest.tsr -text
openssl ts -verify -data timestamp/manifest.json -in timestamp/manifest.tsr \
  -CAfile cacert.pem -untrusted tsa.crt
openssl ts -verify -queryfile timestamp/manifest.tsq -in timestamp/manifest.tsr \
  -CAfile cacert.pem -untrusted tsa.crt
```

On macOS use `shasum -a 256` for `sha256sum`. Both openssl commands must print
`Verification: OK`. If `timestamp/manifest.json` differs from `manifest.json`, pins
changed after the time-stamp and those pins are not covered by it.

### State

None on disk beyond rate-limit rows (`case_timestamp_rate_limit`,
`case_summary_rate_limit`, client IP, 48 hours) and the `host_gate` row. The
manifest hash and the token are not stored.

## Live-only operations (not shipped in git)

Some operational pieces live only on the box, by design, and are NOT installed by
`provision.sh` or `upgrade.sh`. A rebuild has to recreate them by hand; they are
listed here so a reinstall knows they exist.

- **Cloudflare origin firewall refresh.** `/opt/falconeye/ops/cf-ufw-refresh.sh`
  plus a weekly `cf-ufw-refresh.timer` fetch Cloudflare's published edge ranges and
  keep the UFW rules that allow 80/443 only from those ranges (tagged cf-origin),
  validating the fetched lists and keeping the existing rules on a fetch failure.
  The script and unit bodies are kept under `/opt/falconeye/ops` on the box, not in
  this repository. Changing firewall or SSH exposure is a deliberate, separate
  operation, never part of a release.
- **Ransomware collector timer.** `ransomware-collect.service` and
  `ransomware-collect.timer` run the local ransomware collector on a schedule. Their
  unit bodies and setup are in `docs/ransomware-watch-runbook.md` and are installed
  by hand, not by these scripts.
- **journald retention drop-in (installed by the scripts from v3.39.0).**
  `deploy/journald/falconeye-retention.conf` is installed to
  `/etc/systemd/journald.conf.d/` by `fe_install_journald` from both scripts, and
  `systemd-journald` is restarted only when the installed copy changed. Before
  v3.39.0 it was copied by hand. It caps the whole host's journal (see the caveat
  under "Retention" below).

## Logging, and what it retains

The app writes one structured line per reputation source call:

```
event=ip_source source=abuseipdb target=h:e483976eac9a status=ok latency_ms=596 cached=false
```

`target` is a **salted hash, not the IP**. The salt is 16 random bytes generated
at process start, never persisted and never logged, so tags cannot be correlated
across restarts and a captured journal cannot be walked back to the addresses.
That matters: an unsalted sha256 of an IPv4 is a 32-bit search, which is minutes
of work. The five lines belonging to one lookup share a tag, which is the point,
since the reason to log at all is to see which source was slow or failing.

The same treatment is applied to every other user-supplied value the logs touch:
domains, hosts, Telegram handles, uploaded filenames, prospect company and
article names, and the LLM output in the email, dork and decoder paths, which
routinely quotes the user's own input back. `app/utils/logsafe.py` owns it, and
`tests/unit/test_log_privacy.py` scans every `log.*` call in `app/` and fails if
a new one passes a user value in the clear.

### Retention

`scripts/upgrade.sh` and `scripts/provision.sh` install the journal retention
config (`fe_install_journald`, v3.39.0) and restart `systemd-journald` only when
the installed copy changed. Check it with:

```
cat /etc/systemd/journald.conf.d/falconeye-retention.conf
journalctl --disk-usage
```

**Read the caveat in that file.** `MaxRetentionSec` is a journald setting, not a
per-unit one: systemd has no per-unit retention, and the only way to scope it to
one service is `LogNamespace=`, which moves the unit's logs out of
`journalctl -u falconeye` entirely. On a single-purpose box that trade is not
worth it, so **this applies to the whole journal on the host**. Since v3.39.0 the
scripts install it on every box and there is no switch to skip it, so on a box
running other services whose logs must be kept longer, every service's journal
is capped at 14 days too.

The privacy policy states 14 days. If you change the value here, change it there
too: the sentence is in `app/static/index.html`, above the Cloudflare paragraph.

### Turning it down

`FALCONEYE_LOG_LEVEL=WARNING` in `.env` quiets the per-source lines without
touching anything else. It is scoped to the app's own loggers, so it never
switches httpx or uvicorn INFO chatter on or off.

## Refresh

IP Reputation, Domain Intel and the Email Header risk assessment each carry a
Refresh control on the result card. It re-queries every source, bypassing the
cache, and replaces the cached row.

It exists because caches outlive configuration changes: a self-hoster added API
keys and kept being served the answer computed before those keys existed, twice
in one day. The 6 hour TTL is right for ordinary use; what was missing was a way
to say "ask again now".

**A refresh costs a lookup.** It goes through the same endpoint, so it carries
the same per-IP limiter, and for the email path the same LLM daily cap. That is
deliberate: an unmetered refresh button is a free way for a visitor to spend the
upstream source quotas, which are the operator's to pay for.

Query form, if you need it outside the UI:

```
curl -s "http://127.0.0.1:8000/api/ip/lookup/1.1.1.1?refresh=1"
curl -s "http://127.0.0.1:8000/api/domain/lookup/example.com?refresh=1"
```

## Where the IP tab's source list comes from

`app/ip_sources/catalog.py` is the only place the upstreams are listed. The tab
intro, the in-tab privacy note, the home feature card and the privacy policy
table are all rendered from it by `render_index()`.

They used to be four hand-written lists and had drifted: the tab said five
sources, the privacy note said nine, and the feature card said "Shodan and
GreyNoise". A visitor could not tell where their IP was actually sent. Adding a
source now means adding it to the catalog and nowhere else, and a test fails if
a literal list reappears in the HTML.

## Retention, the sweep and the v3.39.0 release action

From v3.39.0 one entry point, `app/sweep.py`, runs every 15 minutes from
`deploy/falconeye-sweep.timer` (`OnBootSec=5min`, `OnUnitActiveSec=15min`) as the
service user with the same `.env`. Each part runs on its own and a failing part
makes the unit fail (`systemctl status falconeye-sweep`):

| Part | Deletes | Setting |
|---|---|---|
| results | Attack Surface and Hunt results (payload and PDF) older than the TTL | `ASM_RESULT_TTL_SECONDS` (3600) |
| redacted_runs | nothing; replaces a plain domain or keyword left by a run that died with its HMAC | same TTL |
| dossiers | Company dossiers (row and JSON file), and orphan JSON files, older than the retention | `PROSPECT_RETENTION_DAYS` (30) |
| image_temp | Image Search temp files older than their 15-minute lifetime | fixed |
| counterparty_cache (v3.40.2) | Counterparty Check results older than the cache lifetime, including rows from an older logic version | `COUNTERPARTY_CACHE_HOURS` (24) |
| ip_intel_cache (v3.40.3) | IP Reputation results older than 6 hours, and every row of another logic version (on the first sweep after upgrading to 3.40.3, every row from 3.40.2 or earlier) | fixed, 6 hours |
| domain_intel_cache (v3.40.3) | Domain Intel results older than 6 hours, and every row of another logic version | fixed, 6 hours |

The service also cleans `image_temp` at startup (each gunicorn worker on import),
so a restart no longer orphans a file whose cleanup task it killed.

Check it: `systemctl list-timers falconeye-sweep.timer` and
`journalctl -u falconeye-sweep -n 5` (one `sweep done` line per run with counts).

**`FE_HASH_KEY`** keys the HMAC-SHA256 that run and audit rows hold instead of a
domain or keyword (`app/utils/fehash.py`, values prefixed `h1:`). Both scripts
generate it into `.env` when missing (`fe_ensure_hash_key`), before the release
actions. It is in the `.env` row of "State to persist": a box restored with a
different key keeps working, but its old run rows can no longer be matched to a
domain, so a later revoke would miss them.

**The 3.39.0 release action** (`scripts/release-actions/3.39.0.sh`, which runs
`scripts/migrate_3_39_0.py` as the service user with `.env` on stdin) runs once,
after step 1's database backup and after `FE_HASH_KEY` exists. It first archives
`data/prospect/` into the run's backup directory (`prospect-dossiers.tar.gz`,
mode 0600), because dossier files are not in the backup set. Then it:

1. deletes Company dossiers older than `PROSPECT_RETENTION_DAYS` and drops the
   unused `ip_hash` column (an unsalted SHA-256 of the caller's IP);
2. for every domain with a revoked grant and no live one, deletes what revoke now
   deletes (`store.delete_domain`);
3. converts every finished or failed run row (and any older than the TTL) to the
   HMAC, re-keys each audit row from its run row, and drops an audit hash it
   cannot convert (its run row is gone). Queued and running rows are left for
   `finish_scan()` and the sweep, because the old process may still read them
   before the restart.

It prints one line per step with the row counts. A second run changes nothing.

## Appendix: what upgrade.sh does

**Before upgrading from 3.39.0 or 3.40.0 as root from an account that does not
own `/opt/falconeye/app_src`** (logged in as root, or `sudo` from another admin
account), run this once. Those versions' upgrade script does the checkout before
handing over to the new one, and git refuses a checkout it does not own:

```bash
sudo git config --global --add safe.directory /opt/falconeye/app_src
```

`sudo` from the owning account (`ubuntu` by default) needs nothing, and from
3.40.1 on the scripts handle it themselves.

`scripts/upgrade.sh` is this sequence, executed the same way every time. It is
here because an operator sometimes has to do one of these steps by hand (a
half-finished upgrade, a box without the script yet, a rollback under pressure),
and because a step nobody can describe is a step nobody can review.

Everything below is what the script does in order. Do **not** run it as a
checklist during a normal release: that is what produced v3.34.2, where the unit
file changed and the copy to `/etc/systemd/system` was skipped.

1. **Record the rollback target before touching the box:**
   `ssh … 'cd /opt/falconeye/app_src && git rev-parse HEAD'`. Write it down.
2. **Stage on `:8001` first** (see "Staging" below). Do not skip this for anything
   that adds a router, a table, or a dependency.
3. **Deploy the tag to the box.** Deploy a **tag, never a branch**:
   ```
   ssh … 'cd /opt/falconeye/app_src && git fetch --tags origin && git reset --hard vX.Y.Z'
   ```
   No `sudo` (see the ownership section). The VPS *can* fetch from GitHub over
   HTTPS because the repo is public; only push needs credentials. The older
   `rsync -a --relative … --rsync-path="sudo rsync"` recipe plus a mandatory
   `sudo chown -R ubuntu:ubuntu` remains the fallback if ownership ever drifts.
4. **Dependencies.** First the system packages (`FE_SYSTEM_PACKAGES`, which since
   v3.40.1 includes nginx, sqlite3, curl, openssl, ca-certificates and nodejs).
   Then, on a box with no `/opt/falconeye/mcp-venv`, create it with
   `requirements.txt` plus `requirements-mcp.txt` (v3.40.1, `fe_ensure_mcp_venv`).
   Then prove whether a requirements file changed rather than guessing:
   `git diff <prev-tag> <new-tag> -- requirements.txt requirements-mcp.txt requirements-test.txt`
   (empty means no change). If it changed:
   `sudo /opt/falconeye/venv/bin/pip install -r requirements.txt -r requirements-test.txt`,
   and the MCP venv as in `docs/mcp.md`.
   Beware naive `pip list` diffs: extras (`qrcode[pil]`, `uvicorn[standard]`,
   `redis[asyncio]`) look "missing" because pip lists the base name.
5. **Unit file.** `git diff <prev-tag> <new-tag> -- falconeye.service` (empty
   means no change). If it changed, the copy at `/etc/systemd/system/` is a
   **second copy**: `sudo cp falconeye.service /etc/systemd/system/` then
   `sudo systemctl daemon-reload`, or systemd keeps running the old ExecStart and
   the old directives. **v3.34.2 added `LogsDirectory=falconeye`**, so an upgrade
   from v3.34.1 or earlier must do this: it is what creates
   `/var/log/falconeye` (owned by `User=`/`Group=`) before gunicorn starts.
   Without it, a host that never ran `scripts/provision.sh`, or lost the
   directory, crash-loops with `PermissionError` on
   `/var/log/falconeye/error.log` and serves nothing. See "Log directory" below.
6. **System files and keys (v3.39.0; the ransomware collector since v3.40.1).**
   `deploy/ransomware-collect.service` and `.timer` the same way as the sweep
   below, only when they changed, then
   `systemctl enable --now ransomware-collect.timer`. `deploy/falconeye-sweep.service` and
   `.timer` to `/etc/systemd/system/` (then `daemon-reload` and
   `systemctl enable --now falconeye-sweep.timer`), `deploy/logrotate/falconeye`
   to `/etc/logrotate.d/falconeye`, and `deploy/journald/falconeye-retention.conf`
   to `/etc/systemd/journald.conf.d/` (restart `systemd-journald` only if it
   changed). Generate `FE_HASH_KEY` into `.env` before any release action that
   needs it, and only then start the sweep timer. Since v3.40.2, after the nginx
   snippets: `deploy/falconeye-cf-ips.service` and `.timer` the same way, retire
   the old `refresh-cf-cidr` cron if present, `systemctl enable --now
   falconeye-cf-ips.timer`, and run `systemctl start falconeye-cf-ips.service`
   once (a failure is a warning: the last good list stays). Since v3.42.0,
   unless `ROUTEMAP_DBIP_ENABLED=false`: `deploy/falconeye-dbip.service` and
   `.timer` the same way, `systemctl enable --now falconeye-dbip.timer`, then
   `systemctl start falconeye-dbip.service` once (a failure is a warning: the
   installed month stays, or the tab uses RIPEstat).
7. **Restart** if any `.py` changed: `sudo systemctl restart falconeye`
   (passwordless sudo). Static-only needs no restart.
8. **Verify:**
    - `sudo systemctl status falconeye --no-pager | head -10` → `active (running)`.
    - `systemctl show falconeye -p LogsDirectory` → `LogsDirectory=falconeye`,
      and `ls -ld /var/log/falconeye` → owned by `ubuntu:ubuntu`.
    - `sudo journalctl -u falconeye --since "5 min ago" --no-pager | grep -ci traceback`
      → `0`. Older tracebacks in the buffer are pre-existing; scope by time.
    - Origin: `curl -s http://127.0.0.1:8000/health` → expect the new version.
    - v3.39.0: `systemctl is-active falconeye-sweep.timer` → `active`;
      `sudo logrotate -d /etc/logrotate.d/falconeye`;
      `cat /etc/systemd/journald.conf.d/falconeye-retention.conf`.
    - Origin page: `curl -s http://127.0.0.1:8000/ | grep -E 'app.js\?v=|style.css\?v=|casefile.js\?v=|counterparty.js\?v=|softwareVersion'`
      → all carry the new version (`fe_check_page_version` does this).
    - v3.40.0: both venvs can build and verify Case File time-stamps
      (`fe_check_case_file`), and the MCP server lists all 11 tools (`fe_check_mcp`).
    - v3.40.1: the `.env.example` variables this `.env` does not set are listed
      (`fe_report_missing_env`, names only, nothing written), and
      `systemctl is-active ransomware-collect.timer` → `active`.
    - v3.40.2: `systemctl is-active falconeye-cf-ips.timer` → `active`, and
      `grep -vc '^#' /opt/falconeye/data/cloudflare-ips.txt` → the range count.
    - Public edge: `curl -s https://falconeye.osintph.info/ | grep 'app.js?v='`.
    - New self-creating tables landed:
      `sudo sqlite3 /opt/falconeye/data/falconeye.db "SELECT name FROM sqlite_master WHERE name LIKE '<prefix>_%';"`.
    - If an IP-response field changed, flush stale rows:
      `sudo sqlite3 /opt/falconeye/data/falconeye.db "DELETE FROM ip_intel_cache
      WHERE response_json NOT LIKE '%<newfield>%';"`.
9. **GitHub release from the Mac:**
    `gh release create vX.Y.Z --repo osintph/falconeye --verify-tag --title "vX.Y.Z: <summary>" --notes-file <file>`.
10. **Keep both checkouts in sync** so they never drift:
    `ssh … 'cd /opt/falconeye/app_src && git fetch --tags origin && git reset --hard <tag-or-origin/main>'`,
    and the same for `staging_src`. Leave **no feature branch** checked out on the
    box: `git rev-parse --abbrev-ref HEAD` should be `main`.


## Notes

- **Do NOT `git push` from the VPS**: its `origin` is HTTPS with no credentials.
  Push from the Mac. `git fetch` from the VPS is fine (public repo).
- **Cloudflare purge is not a release step.** The `?v=<version>` cache-bust from
  step 2 changes the cache key, so the edge refetches on its own. Verified on the
  v3.28.0 deploy: minutes after the restart the edge served
  `/static/app.js?v=3.28.0` with `cf-cache-status: HIT` and the new build's
  content, while `index.html` stayed `cf-cache-status: DYNAMIC`. There is no CF
  API token on either machine and none should be added; if a purge is ever wanted,
  it is a manual dashboard action, never a gate on the release.
- nginx config exists in **two** places, and as of v3.32.2 it is more than one
  file in each. Repo: `nginx/falconeye.conf` plus `nginx/snippets/*.conf`.
  Live: `/etc/nginx/sites-available/falconeye` plus `/etc/nginx/snippets/*.conf`
  (and optionally `/etc/nginx/conf.d/goaccess-logformat.conf`). Patch both
  sides, copy snippets **before** the vhost that includes them, then
  `sudo nginx -t && sudo systemctl reload nginx`. Security headers and the
  Cloudflare allow list now live in the snippets, not the vhost.
- Verify origin CSP (bypassing the Cloudflare challenge):
  `curl -skI --resolve falconeye.osintph.info:443:127.0.0.1
  https://falconeye.osintph.info/`.
- No `node` on Mac or VPS; syntax-check `app.js` with macOS JavaScriptCore:
  `osascript -l JavaScript` + `new Function(<source>)` (parses, doesn't execute).
