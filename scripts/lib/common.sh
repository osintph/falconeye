#!/bin/bash
# Shared steps for scripts/provision.sh (install) and scripts/upgrade.sh (upgrade).
#
# WHY THIS FILE EXISTS
# --------------------
# Installing and upgrading touched the same six things (log directory, systemd
# unit, nginx snippets, venv, database, health check) through two different sets
# of commands: one in provision.sh, one in a numbered list in the runbook that a
# human retyped each release. They drifted, and the drift is not theoretical:
#
#   - v3.34.2 shipped a unit-file change. Nothing in the documented upgrade
#     sequence copied the unit, so systemd kept running the old directives.
#   - provision.sh installed exactly one nginx snippet. The vhost includes two,
#     so "nginx -t" on a genuinely fresh box failed on the missing one.
#
# Both are the same bug: a step that exists in one path and not the other. There
# is now one implementation of each step and two callers.
#
# CONVENTIONS
# -----------
# Every function is `fe_`-prefixed and every command that changes the box goes
# through `fe_run`, so `--dry-run` is a real preview rather than a promise. A
# test asserts that: see tests/unit/test_upgrade_script.py.
#
# Paths come from FE_* environment variables with production defaults, so the
# same scripts drive a staging install, a self-hoster's different layout, or a
# test, without a second code path.

# ---------------------------------------------------------------- settings ----

FE_INSTALL_DIR="${FE_INSTALL_DIR:-/opt/falconeye}"
FE_APP_SRC="${FE_APP_SRC:-$FE_INSTALL_DIR/app_src}"
FE_VENV="${FE_VENV:-$FE_INSTALL_DIR/venv}"
# Only used if it exists: the MCP server's SDK cannot live in the app venv
# (mcp requires uvicorn>=0.31.1, the app pins 0.29.0). See docs/mcp.md.
FE_MCP_VENV="${FE_MCP_VENV:-$FE_INSTALL_DIR/mcp-venv}"
FE_ENV_FILE="${FE_ENV_FILE:-$FE_INSTALL_DIR/.env}"
FE_DB="${FE_DB:-$FE_INSTALL_DIR/data/falconeye.db}"
FE_BACKUP_DIR="${FE_BACKUP_DIR:-$FE_INSTALL_DIR/backups}"
FE_SERVICE="${FE_SERVICE:-falconeye}"
FE_UNIT_SRC="${FE_UNIT_SRC:-$FE_APP_SRC/falconeye.service}"
FE_UNIT_DEST="${FE_UNIT_DEST:-/etc/systemd/system/${FE_SERVICE}.service}"
FE_NGINX_DIR="${FE_NGINX_DIR:-/etc/nginx}"
FE_HEALTH_URL="${FE_HEALTH_URL:-http://127.0.0.1:8000/health}"
FE_PAGE_URL="${FE_PAGE_URL:-http://127.0.0.1:8000/}"
# Below this MemTotal (kB) the box cannot hold the measured idle footprint with
# headroom. 1.8 GiB is what a 2 GB plan reports; see "Sizing" in the runbook.
FE_MIN_MEM_KB="${FE_MIN_MEM_KB:-1887436}"
FE_MEMINFO="${FE_MEMINFO:-/proc/meminfo}"
FE_SERVICE_USER="${FE_SERVICE_USER:-ubuntu}"
FE_LOG_DIR="${FE_LOG_DIR:-/var/log/falconeye}"
# Which release actions have already run on this box, one version per line.
FE_STATE_FILE="${FE_STATE_FILE:-$FE_INSTALL_DIR/data/.release_actions_applied}"
FE_REPO_URL="${FE_REPO_URL:-https://github.com/osintph/falconeye.git}"

# git refuses a repository owned by another user unless it is listed as a safe
# directory, and it only waives that for the user who ran sudo. On the live box
# the operator runs sudo as the checkout's owner, so it never showed; an operator
# working as root directly, or through another admin account, got "detected
# dubious ownership" at step 2 of the upgrade (found by the v3.40.1 VM tests).
# This marks the checkout safe for the git commands these scripts run, through
# git's environment configuration, without writing any git config file.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$FE_APP_SRC"

# State locations, overridable the same way everything else is. The defaults are
# what app/config.py, falconeye.service and nginx/falconeye.conf actually use.
FE_TELEGRAM_SESSION="${FE_TELEGRAM_SESSION:-$FE_INSTALL_DIR/private/telegram.session}"
FE_RANSOMWARE_DB="${FE_RANSOMWARE_DB:-$FE_INSTALL_DIR/data/ransomware.db}"
FE_WATCHLIST="${FE_WATCHLIST:-$FE_INSTALL_DIR/private/ransomware_watchlist.txt}"
FE_FREEMAIL_OVERRIDE="${FE_FREEMAIL_OVERRIDE:-$FE_INSTALL_DIR/private/asm_freemail_override.txt}"
FE_SSL_DIR="${FE_SSL_DIR:-/etc/ssl/falconeye}"
FE_VHOST="${FE_VHOST:-$FE_NGINX_DIR/sites-available/falconeye}"
FE_NGINX_CONFD="${FE_NGINX_CONFD:-$FE_NGINX_DIR/conf.d}"
# Anything else this operator keeps outside git: a space-separated path list.
# Deliberately empty by default and never written to by these scripts.
FE_BACKUP_EXTRA="${FE_BACKUP_EXTRA:-}"

DRY_RUN="${DRY_RUN:-false}"

# Set by fe_install_unit / fe_install_nginx_snippets / fe_sync_nginx_confd so the
# caller can skip a reload nothing needs.
FE_UNIT_CHANGED=false
FE_NGINX_CHANGED=false

# ----------------------------------------------------------------- output -----

if [[ -t 1 ]]; then
    _FE_BOLD=$'\033[1m'; _FE_RED=$'\033[31m'; _FE_YEL=$'\033[33m'
    _FE_GRN=$'\033[32m'; _FE_OFF=$'\033[0m'
else
    _FE_BOLD=""; _FE_RED=""; _FE_YEL=""; _FE_GRN=""; _FE_OFF=""
fi

fe_step() { printf '\n%s==> %s%s\n' "$_FE_BOLD" "$*" "$_FE_OFF"; }
fe_say()  { printf '    %s\n' "$*"; }
fe_ok()   { printf '    %s%s%s\n' "$_FE_GRN" "$*" "$_FE_OFF"; }
fe_warn() { printf '    %s[WARNING] %s%s\n' "$_FE_YEL" "$*" "$_FE_OFF" >&2; }

fe_die() {
    printf '\n%s[FAILED] %s%s\n' "$_FE_RED$_FE_BOLD" "$*" "$_FE_OFF" >&2
    exit 1
}

# Run a command, or print it when DRY_RUN=true. Everything that changes the box
# goes through here; nothing else may.
fe_run() {
    if [[ "$DRY_RUN" == "true" ]]; then
        printf '    %s[dry-run]%s %s\n' "$_FE_YEL" "$_FE_OFF" "$*"
        return 0
    fi
    "$@"
}

fe_need_root() {
    if [[ "$DRY_RUN" == "true" ]]; then
        return 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
        fe_die "run this with sudo (it writes to /etc/systemd/system and $FE_INSTALL_DIR)"
    fi
}

fe_timestamp() { date +%Y%m%d-%H%M%S; }

# ---------------------------------------------------------------- backups -----

# Everything that cannot be recovered from git: the operator's .env, the SQLite
# database, and the installed unit (which may carry local edits). One timestamped
# directory per run, printed so the rollback advice can name it.
fe_backup() {
    local stamp dest
    stamp="$(fe_timestamp)"
    dest="$FE_BACKUP_DIR/$stamp"
    FE_BACKUP_PATH="$dest"

    local verb="backed up"
    [[ "$DRY_RUN" == "true" ]] && verb="would back up"

    fe_run install -d -m 0700 "$dest"
    local item
    for item in "$FE_ENV_FILE" "$FE_DB" "$FE_UNIT_DEST"; do
        if [[ -f "$item" ]]; then
            fe_run cp -a "$item" "$dest/"
            fe_say "$verb $item"
        else
            fe_say "skipped $item (not present)"
        fi
    done
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "backups would go to $dest"
    else
        fe_ok "backups in $dest"
    fi
}

# ------------------------------------------------------------ the checkout ----

fe_current_ref() {
    git -C "$FE_APP_SRC" describe --tags --exact-match 2>/dev/null \
        || git -C "$FE_APP_SRC" rev-parse --short HEAD 2>/dev/null \
        || echo "unknown"
}

fe_latest_tag() {
    git -C "$FE_APP_SRC" tag -l 'v*' --sort=-v:refname | head -1
}

# Move the checkout to a tag. Deliberately reset --hard to a *tag*, never a
# branch: a deploy has to be a named thing you can roll back to.
# Fetching is the one thing a dry run does for real: it writes only to the local
# clone's refs, changes nothing that is deployed, and without it the preview
# cannot see the tag it is being asked about.
fe_git_fetch() {
    git -C "$FE_APP_SRC" fetch --tags --prune origin
}

fe_git_checkout() {
    local ref="$1"
    fe_git_fetch
    if ! git -C "$FE_APP_SRC" rev-parse -q --verify "${ref}^{commit}" >/dev/null 2>&1; then
        fe_die "$ref does not exist. Available: $(git -C "$FE_APP_SRC" tag -l 'v*' --sort=-v:refname | head -5 | tr '\n' ' ')"
    fi
    fe_run git -C "$FE_APP_SRC" reset --hard "$ref"
    fe_run chown -R "$FE_SERVICE_USER:$FE_SERVICE_USER" "$FE_APP_SRC"
}

# The version the code reports, which is what /health must echo back. With a ref
# it reads that ref instead of the working tree, so a dry run can say what the
# target *would* report without checking anything out.
fe_source_version() {
    local ref="${1:-}"
    if [[ -n "$ref" ]]; then
        git -C "$FE_APP_SRC" show "$ref:app/main.py" 2>/dev/null \
            | sed -n 's/^    version="\([0-9.]*\)",$/\1/p' | head -1
        return 0
    fi
    sed -n 's/^    version="\([0-9.]*\)",$/\1/p' "$FE_APP_SRC/app/main.py" | head -1
}

# --------------------------------------------------------------- the venvs ----

# Only reinstall when requirements.txt actually changed between the two revisions,
# which is what the runbook told an operator to check by hand. FE_FORCE_DEPS=true
# overrides (a rebuilt venv, a changed pin outside the file).
fe_pip_sync() {
    local from="$1" to="$2"
    local changed=true

    if [[ "${FE_FORCE_DEPS:-false}" != "true" && -n "$from" && "$from" != "unknown" ]]; then
        if git -C "$FE_APP_SRC" diff --quiet "$from" "$to" -- requirements.txt requirements-mcp.txt requirements-test.txt 2>/dev/null; then
            changed=false
        fi
    fi

    if [[ "$changed" != "true" ]]; then
        fe_say "requirements unchanged between $from and $to, skipping pip"
        return 0
    fi

    if [[ -x "$FE_VENV/bin/pip" ]]; then
        fe_say "installing into $FE_VENV"
        fe_run "$FE_VENV/bin/pip" install -r "$FE_APP_SRC/requirements.txt" --quiet
        # The test runner (v3.40.1), so the suite can be run on the box itself,
        # including the Case File XSS test. Not imported by the running app.
        if [[ -f "$FE_APP_SRC/requirements-test.txt" ]]; then
            fe_run "$FE_VENV/bin/pip" install -r "$FE_APP_SRC/requirements-test.txt" --quiet
        fi
    else
        fe_warn "$FE_VENV/bin/pip not found, skipping the app venv"
    fi

    # The MCP venv is optional and exists only where an operator set it up. It
    # holds the app requirements plus the SDK, and the SDK needs a newer uvicorn
    # than the app pins. Until v3.36.1 this installed requirements.txt alone,
    # which downgraded uvicorn under the SDK on the first upgrade that changed
    # requirements.txt (v3.36.0). Now it is one pip run over requirements.txt
    # minus every package requirements-mcp.txt overrides, plus that file.
    if [[ -x "$FE_MCP_VENV/bin/pip" ]]; then
        fe_say "installing into $FE_MCP_VENV (MCP server, requirements.txt + requirements-mcp.txt)"
        fe_run "$FE_MCP_VENV/bin/pip" install --quiet -r <(fe_mcp_requirements \
            "$FE_APP_SRC/requirements.txt" "$FE_APP_SRC/requirements-mcp.txt")
    fi
}

# The MCP venv's requirement set, on stdout: every line of the app file whose
# package is NOT named in the override file, then the override file. Package
# names are compared the way pip does (case-insensitive, - _ . equivalent).
fe_mcp_requirements() {
    local app="$1" overrides="$2"
    if [[ ! -f "$overrides" ]]; then
        cat "$app"
        return 0
    fi
    awk '
        function pkg(line,   n) {
            sub(/[#].*/, "", line); gsub(/^[ \t]+|[ \t]+$/, "", line)
            if (line == "" || line ~ /^-/) return ""
            n = line; sub(/[ \t]*[\[<>=!~@;].*$/, "", n)
            n = tolower(n); gsub(/[-_.]+/, "-", n)
            return n
        }
        FNR == NR { p = pkg($0); if (p != "") over[p] = 1; next }
        { p = pkg($0); if (p == "" || !(p in over)) print }
    ' "$overrides" "$app"
    printf '\n# --- requirements-mcp.txt (overrides) ---\n'
    cat "$overrides"
}

# Proves the MCP server works after an upgrade, so a broken MCP venv cannot ship
# silently again (v3.36.0 did). Two checks, both must pass:
#   1. pip finds no unmet requirement of the mcp package in that venv
#   2. scripts/mcp_check.py starts the server over stdio, exactly as a client
#      does, and it answers initialize and tools/list with every tool
# Skipped, with a note, when there is no MCP venv: it is optional.
fe_check_mcp() {
    if [[ ! -x "$FE_MCP_VENV/bin/python" ]]; then
        fe_say "no MCP venv at $FE_MCP_VENV, nothing to check"
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "[dry-run] would check $FE_MCP_VENV and start the MCP server over stdio"
        return 0
    fi

    local conflicts
    conflicts="$("$FE_MCP_VENV/bin/pip" check 2>/dev/null | grep -i '^mcp ' || true)"
    if [[ -n "$conflicts" ]]; then
        printf '\n%s[FAILED] the MCP venv does not satisfy the MCP SDK%s\n' "$_FE_RED$_FE_BOLD" "$_FE_OFF" >&2
        printf '  %s\n' "$conflicts" >&2
        printf '  Repair: sudo %s/bin/pip install -r %s/requirements-mcp.txt\n' "$FE_MCP_VENV" "$FE_APP_SRC" >&2
        exit 1
    fi

    if ! fe_as_service_user env -C "$FE_APP_SRC" bash -c \
            'set -a; [[ -f "$1" ]] && . "$1"; set +a; exec "$2" scripts/mcp_check.py "$2"' \
            _ "$FE_ENV_FILE" "$FE_MCP_VENV/bin/python"; then
        printf '\n%s[FAILED] the MCP server did not start and list its tools%s\n' "$_FE_RED$_FE_BOLD" "$_FE_OFF" >&2
        printf '  The web app is live; only the MCP server is affected.\n' >&2
        printf '  Re-run by hand: cd %s && %s/bin/python scripts/mcp_check.py\n' "$FE_APP_SRC" "$FE_MCP_VENV" >&2
        exit 1
    fi
    fe_ok "MCP server starts over stdio and lists its tools"
}

# ------------------------------------------------- system packages -----------

# Native dependencies, and why each is here. pip installs none of them.
#
# WHY THIS LIVES IN THE SHARED LIBRARY
# Until v3.35.0 the apt list existed only in provision.sh, so a package added
# for a new feature reached a fresh install and never reached an existing box:
# the upgrade path simply had no step for it. That is the same drift class as
# the unit file in v3.34.2 and the nginx snippet in v3.34.3, and it gets the
# same fix. One list, two callers.
#
# The wheels for lxml, Pillow and rapidfuzz statically link what they need, so
# compiled extension modules are self-contained. The real gaps are the two
# mechanisms ldd cannot see: libraries dlopened at runtime through ctypes, and
# binaries invoked as subprocesses. Both fail late, and neither shows up as a
# pip error.
#
#   libzbar0  pyzbar dlopens it via ctypes.util.find_library("zbar") for the QR
#             Code tab. Without it, importing the app dies with "ImportError:
#             Unable to find zbar shared library". On Ubuntu 24.04 the real
#             package is libzbar0t64 after the time_t transition, but it
#             Provides: libzbar0, so this one name works on 22.04 and 24.04.
#   whois     app/routers/domain_intel.py runs "whois <domain>" as the fallback
#             when RDAP returns nothing useful. Its absence is caught and
#             logged, so the tab silently loses that fallback rather than
#             erroring, which makes it easy to miss. Priority "standard", so it
#             is present on a full Ubuntu install but NOT on the minimal cloud
#             images most VPS and AWS instances use.
#   redis-server  the Route Map upload handshake and the Prospect/Image caches.
#
#   nginx     the reverse proxy the vhost and snippets are written for. Until
#             v3.40.1 nothing installed it: every existing box had it from a
#             manual step, and a clean box failed at "nginx -t".
#   sqlite3   the database CLI the release actions and the runbook use.
#   curl, openssl, ca-certificates
#             the health checks, the provisioning placeholder certificate, and
#             the offline .fecase verification commands (openssl ts).
#   nodejs    runs tests/unit/test_casefile_dom_safety.py, the Case File and
#             Counterparty XSS test, on the server (v3.40.1). Not used by the
#             running app. On Ubuntu 24.04 this is Node 18 from the archive.
#
# The Route Map tab (v3.35.0) adds NO package: it never runs a traceroute, so
# there is no traceroute or mtr binary to install and no raw-socket capability
# to grant. Its traces come from a RIPE Atlas probe or from the user's own
# machine.
FE_SYSTEM_PACKAGES="${FE_SYSTEM_PACKAGES:-python3 python3-pip python3-venv git redis-server libzbar0 whois nginx sqlite3 curl openssl ca-certificates nodejs}"

fe_install_system_packages() {
    fe_say "packages: $FE_SYSTEM_PACKAGES"
    fe_run apt-get update -qq
    # shellcheck disable=SC2086 - the list is intentionally word-split
    fe_run apt-get install -y --no-install-recommends $FE_SYSTEM_PACKAGES
}

# Every binary the app shells out to must exist before the service is enabled.
# Not fatal on an upgrade, because the app handles each absence; loud, because
# a silently missing binary is a tab that quietly returns less than it should.
fe_check_binaries() {
    local missing=""
    local binary
    for binary in whois; do
        command -v "$binary" >/dev/null 2>&1 || missing="$missing $binary"
    done
    if [[ -n "$missing" ]]; then
        fe_warn "missing binaries:$missing"
        fe_warn "install them with: apt-get install -y$missing"
        return 1
    fi
    # v3.40.1: the Case File XSS test needs a JavaScript engine. Without one it is
    # skipped, so say so here rather than let a skip pass unnoticed.
    if ! command -v node >/dev/null 2>&1 && ! command -v nodejs >/dev/null 2>&1; then
        fe_warn "no JavaScript engine (node): tests/unit/test_casefile_dom_safety.py, the Case File XSS test, will be SKIPPED. Install it with: apt-get install -y nodejs"
    fi
    fe_say "required binaries present"
}

# The service user (v3.40.1). FE_SERVICE_USER defaults to "ubuntu", which exists
# on Ubuntu cloud images but not on every Ubuntu install. Create it as a system
# user with no login shell when it is missing; never modify an existing user.
fe_ensure_service_user() {
    if id "$FE_SERVICE_USER" >/dev/null 2>&1; then
        fe_say "service user $FE_SERVICE_USER exists"
        return 0
    fi
    fe_run useradd --system --home-dir "$FE_INSTALL_DIR" --no-create-home \
        --shell /usr/sbin/nologin "$FE_SERVICE_USER"
    fe_ok "created system user $FE_SERVICE_USER"
}

# The directories the app and the scripts write to (v3.40.1). data holds the
# databases and caches, private the Telegram session and operator files, both
# readable by the service user only. backups is created by backup.sh (root only).
fe_ensure_dirs() {
    fe_run install -d -o "$FE_SERVICE_USER" -g "$FE_SERVICE_USER" -m 0755 "$FE_INSTALL_DIR"
    fe_run install -d -o "$FE_SERVICE_USER" -g "$FE_SERVICE_USER" -m 0700 "$FE_INSTALL_DIR/data"
    fe_run install -d -o "$FE_SERVICE_USER" -g "$FE_SERVICE_USER" -m 0700 "$FE_INSTALL_DIR/private"
}

# The MCP server venv (v3.40.1). It used to be a manual step in docs/mcp.md, so a
# provisioned box had no MCP server and fe_check_mcp skipped. Created when
# missing, with the app requirements plus requirements-mcp.txt in one pip run
# (the same set fe_pip_sync installs). An existing venv is left to fe_pip_sync.
fe_ensure_mcp_venv() {
    if [[ -x "$FE_MCP_VENV/bin/python" ]]; then
        fe_say "MCP venv present at $FE_MCP_VENV"
        return 0
    fi
    fe_say "creating the MCP venv at $FE_MCP_VENV"
    fe_run python3 -m venv "$FE_MCP_VENV"
    fe_run "$FE_MCP_VENV/bin/pip" install --upgrade pip --quiet
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "[dry-run] would install requirements.txt + requirements-mcp.txt into $FE_MCP_VENV"
        return 0
    fi
    "$FE_MCP_VENV/bin/pip" install --quiet -r <(fe_mcp_requirements \
        "$FE_APP_SRC/requirements.txt" "$FE_APP_SRC/requirements-mcp.txt")
    fe_ok "MCP venv created"
}

# The Ransomware Watch collector (v3.40.1). Until now its service and timer were
# installed by hand from docs/ransomware-watch-runbook.md, so a provisioned box
# had a Ransomware Watch tab with no data. Copied only when changed, then the
# timer is enabled. Same pattern as fe_install_sweep.
fe_install_ransomware_collect() {
    local changed=false src dest name pair
    for pair in "ransomware-collect.service" "ransomware-collect.timer"; do
        src="$FE_APP_SRC/deploy/$pair"; dest="/etc/systemd/system/$pair"; name="$pair"
        if [[ ! -f "$src" ]]; then
            fe_warn "deploy/$pair missing, skipping the ransomware collector"
            return 0
        fi
        if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
            continue
        fi
        fe_run cp "$src" "$dest"
        changed=true
        fe_say "ransomware collector file updated: $name"
    done
    [[ "$changed" == "true" ]] && fe_run systemctl daemon-reload
    fe_run systemctl enable --now ransomware-collect.timer
    if [[ "$DRY_RUN" != "true" ]]; then
        fe_ok "ransomware collector timer: $(systemctl is-enabled ransomware-collect.timer 2>/dev/null || echo unknown), $(systemctl is-active ransomware-collect.timer 2>/dev/null || echo unknown)"
    fi
}

# A placeholder TLS certificate for a fresh install (provision.sh only, v3.40.1).
# The vhost needs a certificate at $FE_SSL_DIR and "nginx -t" refuses to start
# without one, so a clean box used to stop here. A self-signed certificate valid
# for 30 days lets nginx start; replace it with a Cloudflare Origin CA or a
# publicly trusted certificate before going live. Never overwrites a real one.
fe_ensure_tls_placeholder() {
    if [[ -f "$FE_SSL_DIR/origin.crt" && -f "$FE_SSL_DIR/origin.key" ]]; then
        return 0
    fi
    fe_run install -d -m 0755 "$FE_SSL_DIR"
    fe_run openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=falconeye-placeholder" \
        -keyout "$FE_SSL_DIR/origin.key" -out "$FE_SSL_DIR/origin.crt" 2>/dev/null
    fe_run chmod 600 "$FE_SSL_DIR/origin.key"
    fe_warn "created a 30-day SELF-SIGNED placeholder certificate in $FE_SSL_DIR so nginx can start. Replace it before going live (see \"Deploying behind Cloudflare\" in docs/deploy-runbook.md)."
}

# A fresh install's .env (provision.sh only, v3.40.1). Every unit reads
# /opt/falconeye/.env (EnvironmentFile=), so without one the service cannot
# start. Copied from .env.example when, and only when, no .env exists: its
# values are the documented defaults and its secret lines are empty. An existing
# .env is never touched.
fe_ensure_env_file() {
    if [[ -f "$FE_ENV_FILE" ]]; then
        fe_say "$FE_ENV_FILE exists, left as it is"
        return 0
    fi
    fe_run install -m 0600 -o "$FE_SERVICE_USER" -g "$FE_SERVICE_USER" "$FE_APP_SRC/.env.example" "$FE_ENV_FILE"
    fe_warn "created $FE_ENV_FILE from .env.example. Fill in the API keys and the operator identity, then: systemctl restart $FE_SERVICE"
}

# Variables documented in .env.example that this box's .env does not set
# (v3.40.1). Reported, never written: each has a default in app/config.py, and
# the operator decides. Only variable NAMES are compared; no value is read out.
fe_report_missing_env() {
    if [[ ! -f "$FE_ENV_FILE" ]]; then
        return 0
    fi
    local missing=() var
    while IFS= read -r var; do
        grep -q "^${var}=" "$FE_ENV_FILE" 2>/dev/null || missing+=("$var")
    done < <(sed -n 's/^#\{0,1\} \{0,1\}\([A-Z][A-Z0-9_]*\)=.*/\1/p' "$FE_APP_SRC/.env.example" | sort -u)
    if (( ${#missing[@]} )); then
        fe_say "${#missing[@]} variables in .env.example are not set in $FE_ENV_FILE; their defaults apply:"
        printf '      %s\n' "${missing[@]}" | fmt -w 100
    else
        fe_ok "every variable in .env.example is set in $FE_ENV_FILE"
    fi
}

# ------------------------------------------------------------ the log dir -----

# systemd creates this too (LogsDirectory= in the unit), but only from the moment
# the new unit is installed and only for processes it starts. Anyone running
# gunicorn by hand still needs it, and on a fresh box it has to exist before the
# first start.
fe_ensure_log_dir() {
    fe_run install -d -o "$FE_SERVICE_USER" -g "$FE_SERVICE_USER" -m 0755 "$FE_LOG_DIR"
}

# ----------------------------------------------------------- systemd unit -----

# The copy at /etc/systemd/system is a second copy: systemd reads it, not the
# checkout. Comparing and reloading is the step that was missing from the manual
# upgrade, so it is not optional here.
fe_install_unit() {
    local src="$FE_UNIT_SRC"

    # In a dry run the checkout has not moved, so comparing the unit on disk
    # would report "unchanged" for exactly the change being previewed. Compare
    # the target tag's copy instead.
    if [[ "$DRY_RUN" == "true" && -n "${FE_TARGET_REF:-}" ]]; then
        local staged
        staged="$(mktemp)"
        if git -C "$FE_APP_SRC" show "$FE_TARGET_REF:falconeye.service" > "$staged" 2>/dev/null; then
            src="$staged"
            fe_say "comparing against the unit in $FE_TARGET_REF"
        fi
    fi

    if [[ ! -f "$src" ]]; then
        fe_warn "no unit at $src, skipping"
        return 0
    fi
    if [[ -f "$FE_UNIT_DEST" ]] && cmp -s "$src" "$FE_UNIT_DEST"; then
        fe_say "unit unchanged ($FE_UNIT_DEST)"
        return 0
    fi

    if [[ -f "$FE_UNIT_DEST" ]]; then
        fe_say "unit differs, changes:"
        diff -u "$FE_UNIT_DEST" "$src" | sed -n '3,$p' | sed 's/^/      /' || true
    else
        fe_say "unit not installed yet"
    fi
    fe_run cp "$FE_UNIT_SRC" "$FE_UNIT_DEST"
    fe_run systemctl daemon-reload
    FE_UNIT_CHANGED=true
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "unit would be installed and systemd reloaded"
    else
        fe_ok "unit installed and systemd reloaded"
    fi
}

# The ASM monitoring timer is opt-in. It is installed and enabled only when
# ASM_MONITORING_ENABLED is true in the .env, so a box that does not use
# monitoring never gains a timer. The service and timer ship in deploy/.
fe_install_asm_timer() {
    local svc_src="$FE_APP_SRC/deploy/falconeye-asm-monitor.service"
    local tmr_src="$FE_APP_SRC/deploy/falconeye-asm-monitor.timer"
    local svc_dest="/etc/systemd/system/falconeye-asm-monitor.service"
    local tmr_dest="/etc/systemd/system/falconeye-asm-monitor.timer"

    if ! grep -qE '^[[:space:]]*ASM_MONITORING_ENABLED=true' "$FE_ENV_FILE" 2>/dev/null; then
        fe_say "ASM monitoring not enabled (ASM_MONITORING_ENABLED), skipping its timer"
        return 0
    fi
    if [[ ! -f "$svc_src" || ! -f "$tmr_src" ]]; then
        fe_warn "ASM timer files missing in deploy/, skipping"
        return 0
    fi

    local changed=false
    local src dest name
    for pair in "$svc_src|$svc_dest|falconeye-asm-monitor.service" "$tmr_src|$tmr_dest|falconeye-asm-monitor.timer"; do
        IFS='|' read -r src dest name <<< "$pair"
        if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
            continue
        fi
        fe_run cp "$src" "$dest"
        changed=true
        fe_say "ASM timer file updated: $name"
    done
    if [[ "$changed" == "true" ]]; then
        fe_run systemctl daemon-reload
    fi
    fe_run systemctl enable --now falconeye-asm-monitor.timer
    [[ "$DRY_RUN" == "true" ]] || fe_ok "ASM monitoring timer installed and enabled"
}

# The Phishing Hunt's newly-registered-domain feed is on by default: a daily timer
# runs app.hunt.nrd_fetch to populate the local store (HUNT_NRD_DIR) that the Hunt
# keyword-filters offline. It is installed and enabled unless HUNT_NRD_ENABLED=false
# in the .env, in which case the timer is disabled so the switch really turns it off.
# The service and timer ship in deploy/; the fetcher creates HUNT_NRD_DIR itself.
fe_install_nrd() {
    local svc_src="$FE_APP_SRC/deploy/falconeye-nrd.service"
    local tmr_src="$FE_APP_SRC/deploy/falconeye-nrd.timer"
    local svc_dest="/etc/systemd/system/falconeye-nrd.service"
    local tmr_dest="/etc/systemd/system/falconeye-nrd.timer"

    if grep -qE '^[[:space:]]*HUNT_NRD_ENABLED=false' "$FE_ENV_FILE" 2>/dev/null; then
        fe_say "NRD feed disabled (HUNT_NRD_ENABLED=false), disabling its timer"
        fe_run systemctl disable --now falconeye-nrd.timer 2>/dev/null || true
        return 0
    fi
    if [[ ! -f "$svc_src" || ! -f "$tmr_src" ]]; then
        fe_warn "NRD feed files missing in deploy/, skipping"
        return 0
    fi

    local changed=false
    local src dest name
    for pair in "$svc_src|$svc_dest|falconeye-nrd.service" "$tmr_src|$tmr_dest|falconeye-nrd.timer"; do
        IFS='|' read -r src dest name <<< "$pair"
        if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
            continue
        fi
        fe_run cp "$src" "$dest"
        changed=true
        fe_say "NRD feed file updated: $name"
    done
    if [[ "$changed" == "true" ]]; then
        fe_run systemctl daemon-reload
    fi
    fe_run systemctl enable --now falconeye-nrd.timer
    [[ "$DRY_RUN" == "true" ]] || fe_ok "NRD feed timer installed and enabled"
}

# The Route Map's offline IP databases (v3.42.0): DB-IP Lite City and ASN, CC BY 4.0.
# On by default. The service and its monthly timer ship in deploy/; the service is
# also run once here, so a fresh install or an upgrade has the files at once. The
# fetcher creates ROUTEMAP_DBIP_DIR, checks every file before installing it and
# keeps the old one when a download fails. A failure here is a warning, never a
# failed upgrade: the tab places hops through RIPEstat until a file is installed.
# With ROUTEMAP_DBIP_ENABLED=false the timer is disabled and nothing is fetched.
fe_install_dbip() {
    local svc_src="$FE_APP_SRC/deploy/falconeye-dbip.service"
    local tmr_src="$FE_APP_SRC/deploy/falconeye-dbip.timer"
    local svc_dest="/etc/systemd/system/falconeye-dbip.service"
    local tmr_dest="/etc/systemd/system/falconeye-dbip.timer"

    if grep -qE '^[[:space:]]*ROUTEMAP_DBIP_ENABLED=["'"'"']?false' "$FE_ENV_FILE" 2>/dev/null; then
        fe_say "DB-IP databases disabled (ROUTEMAP_DBIP_ENABLED=false), disabling their timer"
        fe_run systemctl disable --now falconeye-dbip.timer 2>/dev/null || true
        return 0
    fi
    if [[ ! -f "$svc_src" || ! -f "$tmr_src" ]]; then
        fe_warn "DB-IP unit files missing in deploy/, skipping"
        return 0
    fi

    local changed=false
    local src dest name
    for pair in "$svc_src|$svc_dest|falconeye-dbip.service" "$tmr_src|$tmr_dest|falconeye-dbip.timer"; do
        IFS='|' read -r src dest name <<< "$pair"
        if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
            continue
        fi
        fe_run cp "$src" "$dest"
        changed=true
        fe_say "DB-IP file updated: $name"
    done
    if [[ "$changed" == "true" ]]; then
        fe_run systemctl daemon-reload
    fi
    fe_run systemctl enable --now falconeye-dbip.timer
    [[ "$DRY_RUN" == "true" ]] && return 0
    fe_say "downloading and checking the DB-IP Lite databases (about 65 MB, skipped when current)"
    if systemctl start falconeye-dbip.service; then
        fe_ok "DB-IP databases current; monthly timer enabled"
    else
        fe_warn "DB-IP download or check failed; the installed files (if any) stay in use and the"
        fe_warn "Route Map places hops through RIPEstat until a file is installed. Retry with:"
        fe_warn "  sudo systemctl start falconeye-dbip.service"
    fi
    journalctl -u falconeye-dbip.service -n 6 -o cat --no-pager 2>/dev/null | sed 's/^/    /' || true
}

fe_cf_refresh_disabled() {
    grep -qE '^[[:space:]]*CLOUDFLARE_IPS_REFRESH=["'"'"']?false' "$FE_ENV_FILE" 2>/dev/null
}

# Cloudflare edge ranges (v3.40.2): one list for nginx and the app, refreshed
# daily by falconeye-cf-ips.timer. Installs the units, retires the pre-v3.40.2
# hand-installed cron (it wrote set_real_ip_from lines to a file no nginx config
# included; moved into the backup directory, not deleted), and runs the refresh
# once. A failed download is a warning: the last good list (or the seed in
# app/utils/cloudflare_ips.py) stays in force, and nginx keeps its snippet.
fe_install_cf_ips() {
    local svc_src="$FE_APP_SRC/deploy/falconeye-cf-ips.service"
    local tmr_src="$FE_APP_SRC/deploy/falconeye-cf-ips.timer"
    local svc_dest="/etc/systemd/system/falconeye-cf-ips.service"
    local tmr_dest="/etc/systemd/system/falconeye-cf-ips.timer"
    if [[ ! -f "$svc_src" || ! -f "$tmr_src" ]]; then
        fe_warn "Cloudflare range refresh files missing in deploy/, skipping"
        return 0
    fi
    if fe_cf_refresh_disabled; then
        fe_say "Cloudflare range refresh disabled (CLOUDFLARE_IPS_REFRESH=false), disabling its timer"
        fe_run systemctl disable --now falconeye-cf-ips.timer 2>/dev/null || true
        return 0
    fi

    local changed=false src dest name
    for pair in "$svc_src|$svc_dest|falconeye-cf-ips.service" "$tmr_src|$tmr_dest|falconeye-cf-ips.timer"; do
        IFS='|' read -r src dest name <<< "$pair"
        if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
            continue
        fi
        fe_run cp "$src" "$dest"
        changed=true
        fe_say "Cloudflare range refresh file updated: $name"
    done
    if [[ "$changed" == "true" ]]; then
        fe_run systemctl daemon-reload
    fi

    # The old hand-installed cron. Retired only when nothing in nginx includes
    # its output, which is what made it dead weight.
    local old_cron=/etc/cron.d/refresh-cf-cidr old_script=/usr/local/bin/refresh-cf-cidr.sh
    local old_out="$FE_NGINX_DIR/cloudflare-cidrs.conf"
    if [[ -f "$old_cron" ]] && grep -q "refresh-cf-cidr" "$old_cron" \
       && ! grep -rqs "cloudflare-cidrs.conf" "$FE_NGINX_DIR"/nginx.conf "$FE_NGINX_DIR"/conf.d \
            "$FE_NGINX_DIR"/sites-enabled "$FE_NGINX_DIR"/snippets; then
        local keep="${FE_BACKUP_DIR:-/opt/falconeye/backups}/retired-cf-cidr-$(date -u +%Y%m%d-%H%M%S)"
        fe_run install -d -m 0700 "$keep"
        local f
        for f in "$old_cron" "$old_script" "$old_out"; do
            [[ -e "$f" ]] && fe_run mv "$f" "$keep/"
        done
        fe_say "retired the old refresh-cf-cidr cron (its output was not included by nginx); kept in $keep"
    fi

    fe_run systemctl enable falconeye-cf-ips.timer
    fe_run systemctl start falconeye-cf-ips.timer
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_run systemctl start falconeye-cf-ips.service
        return 0
    fi
    if systemctl start falconeye-cf-ips.service; then
        fe_ok "Cloudflare ranges refreshed: $(grep -vc '^#' "$(dirname "$FE_DB")/cloudflare-ips.txt" 2>/dev/null || echo '?') ranges in $(dirname "$FE_DB")/cloudflare-ips.txt"
    else
        fe_warn "the Cloudflare range refresh did not complete; the last good list stays in force."
        fe_warn "  journalctl -u falconeye-cf-ips.service -n 20"
    fi
}

# The sweep timer (v3.39.0): every 15 minutes, app.sweep deletes one-time
# results past their TTL, redacts stale run rows, and deletes expired Company
# dossiers, Image Search temp files and (v3.40.2) expired Counterparty Check
# results. Always installed: it is what makes the
# retention the privacy policy states true.
fe_install_sweep() {
    local svc_src="$FE_APP_SRC/deploy/falconeye-sweep.service"
    local tmr_src="$FE_APP_SRC/deploy/falconeye-sweep.timer"
    local svc_dest="/etc/systemd/system/falconeye-sweep.service"
    local tmr_dest="/etc/systemd/system/falconeye-sweep.timer"
    if [[ ! -f "$svc_src" || ! -f "$tmr_src" ]]; then
        fe_warn "sweep unit files missing in deploy/, skipping"
        return 0
    fi
    local changed=false src dest name
    for pair in "$svc_src|$svc_dest|falconeye-sweep.service" "$tmr_src|$tmr_dest|falconeye-sweep.timer"; do
        IFS='|' read -r src dest name <<< "$pair"
        if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
            continue
        fi
        fe_run cp "$src" "$dest"
        changed=true
        fe_say "sweep file updated: $name"
    done
    [[ "$changed" == "true" ]] && fe_run systemctl daemon-reload
    fe_run systemctl enable --now falconeye-sweep.timer
    if [[ "$DRY_RUN" != "true" ]]; then
        fe_ok "sweep timer: $(systemctl is-enabled falconeye-sweep.timer 2>/dev/null || echo unknown), $(systemctl is-active falconeye-sweep.timer 2>/dev/null || echo unknown)"
    fi
}

# gunicorn's log files (v3.39.0). Nothing rotated /var/log/falconeye before.
# Installs deploy/logrotate/falconeye and prints logrotate's own dry run of it
# (logrotate -d changes nothing), so the deploy output shows the rotation plan.
fe_install_logrotate() {
    local src="$FE_APP_SRC/deploy/logrotate/falconeye"
    local dest="${FE_LOGROTATE_DIR:-/etc/logrotate.d}/falconeye"
    if [[ ! -f "$src" ]]; then
        fe_warn "deploy/logrotate/falconeye missing, skipping"
        return 0
    fi
    if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
        fe_say "logrotate file unchanged ($dest)"
    else
        fe_run install -m 0644 -o root -g root "$src" "$dest"
        fe_say "logrotate file installed: $dest"
    fi
    if [[ "$DRY_RUN" != "true" ]] && command -v logrotate >/dev/null 2>&1; then
        fe_say "logrotate -d $dest (read-only):"
        logrotate -d "$dest" 2>&1 | sed 's/^/      /' || true
    fi
}

# The journal retention drop-in (deploy/journald), installed by hand before
# v3.39.0. journald is restarted only when the installed copy changed.
fe_install_journald() {
    local src="$FE_APP_SRC/deploy/journald/falconeye-retention.conf"
    local dir="${FE_JOURNALD_DIR:-/etc/systemd/journald.conf.d}"
    local dest="$dir/falconeye-retention.conf"
    if [[ ! -f "$src" ]]; then
        fe_warn "deploy/journald/falconeye-retention.conf missing, skipping"
        return 0
    fi
    if [[ -f "$dest" ]] && cmp -s "$src" "$dest"; then
        fe_say "journald drop-in unchanged ($dest), not restarting journald"
        return 0
    fi
    fe_run install -d -m 0755 "$dir"
    fe_run install -m 0644 -o root -g root "$src" "$dest"
    fe_run systemctl restart systemd-journald
    [[ "$DRY_RUN" == "true" ]] || fe_ok "journald drop-in installed ($dest), systemd-journald restarted: $(systemctl is-active systemd-journald 2>/dev/null || echo unknown)"
}

# FE_HASH_KEY keys the HMAC that replaces plain domains and keywords in run
# records (v3.39.0). Generated into .env when missing, the same way as
# ASM_SIGNING_KEY. It must exist before the release actions run: the 3.39.0
# action converts existing rows with it.
fe_ensure_hash_key() {
    [[ -f "$FE_ENV_FILE" ]] || return 0
    if grep -qE '^[[:space:]]*FE_HASH_KEY=.+' "$FE_ENV_FILE" 2>/dev/null; then
        fe_say "FE_HASH_KEY already set"
        return 0
    fi
    if [[ ! -x "$FE_VENV/bin/python" ]]; then
        fe_warn "no venv python, cannot generate FE_HASH_KEY; set it by hand (see .env.example)"
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "[dry-run] would generate FE_HASH_KEY into $FE_ENV_FILE"
        return 0
    fi
    local key
    key="$("$FE_VENV/bin/python" -c 'import secrets; print(secrets.token_urlsafe(48))')"
    printf '\n# Generated for run-record hashing (v3.39.0). Do not share; back it up with .env.\nFE_HASH_KEY=%s\n' \
        "$key" >> "$FE_ENV_FILE"
    fe_ok "generated FE_HASH_KEY into $FE_ENV_FILE"
}

# v3.39.0: an unset CONTACT_FORM_ACTION no longer falls back to the upstream
# operator's Formspree form; the form is simply not rendered. Say so on every
# box where it is unset. Never edits .env.
fe_check_contact_form() {
    [[ -f "$FE_ENV_FILE" ]] || return 0
    if grep -qE '^[[:space:]]*CONTACT_ENABLED=false' "$FE_ENV_FILE" 2>/dev/null; then
        return 0
    fi
    if grep -qE '^[[:space:]]*CONTACT_FORM_ACTION=' "$FE_ENV_FILE" 2>/dev/null; then
        return 0
    fi
    fe_warn "CONTACT_FORM_ACTION is not set in $FE_ENV_FILE: from v3.39.0 the Contact tab renders no form. Add CONTACT_FORM_ACTION=<your form endpoint> to keep one (see .env.example)."
}

# ASM needs a signing key for its grants and management links; without one the
# feature disables itself rather than fall back to a per-process key. Generate one
# into .env if the operator has not set it, so a self-hoster gets a working tab.
fe_ensure_asm_signing_key() {
    [[ -f "$FE_ENV_FILE" ]] || return 0
    if grep -qE '^[[:space:]]*ASM_SIGNING_KEY=.+' "$FE_ENV_FILE" 2>/dev/null; then
        fe_say "ASM signing key already set"
        return 0
    fi
    if [[ ! -x "$FE_VENV/bin/python" ]]; then
        fe_warn "no venv python, cannot generate ASM_SIGNING_KEY; set it by hand (see .env.example)"
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "would generate ASM_SIGNING_KEY and append it to $FE_ENV_FILE"
        return 0
    fi
    local key
    key="$("$FE_VENV/bin/python" -c 'import secrets; print(secrets.token_urlsafe(48))')"
    printf '\n# Generated for Attack Surface Management (v3.37.1). Do not share.\nASM_SIGNING_KEY=%s\n' \
        "$key" >> "$FE_ENV_FILE"
    fe_ok "generated ASM_SIGNING_KEY into $FE_ENV_FILE"
}

# ----------------------------------------------------------------- nginx ------

# Every snippet the vhost includes. provision.sh used to copy one of the two by
# name, so a fresh box failed "nginx -t" on the other.
fe_install_nginx_snippets() {
    local src="$FE_APP_SRC/nginx/snippets"
    local dest="$FE_NGINX_DIR/snippets"
    [[ -d "$src" ]] || { fe_warn "no snippets in $src"; return 0; }

    fe_run install -d -m 0755 "$dest"
    local file name compare staged
    for file in "$src"/*.conf; do
        [[ -e "$file" ]] || continue
        name="$(basename "$file")"
        compare="$file"
        # v3.40.2: once falconeye-cf-ips has written a list, it owns this
        # snippet (rendered from the live list). Copying the repository seed
        # over it would roll back a Cloudflare range change.
        # With CLOUDFLARE_IPS_REFRESH=false the operator keeps their own ranges
        # in it (not behind Cloudflare), so an existing file is left alone too.
        if [[ "$name" == "cloudflare-origin-allow.conf" && -f "$dest/$name" ]] \
           && { [[ -s "$(dirname "$FE_DB")/cloudflare-ips.txt" ]] || fe_cf_refresh_disabled; }; then
            continue
        fi

        # In a dry run the checkout has not moved yet, so comparing the working
        # tree reports "unchanged" for exactly the snippet the upgrade is about
        # to change. fe_install_unit has always compared against the target
        # ref for this reason; v3.35.0 shipped a changed security-headers.conf
        # and the preview said "snippets unchanged", which is not a preview.
        if [[ "$DRY_RUN" == "true" && -n "${FE_TARGET_REF:-}" ]]; then
            staged="$(mktemp)"
            if git -C "$FE_APP_SRC" show "$FE_TARGET_REF:nginx/snippets/$name" > "$staged" 2>/dev/null; then
                compare="$staged"
            fi
        fi

        if [[ -f "$dest/$name" ]] && cmp -s "$compare" "$dest/$name"; then
            continue
        fi
        fe_run cp "$file" "$dest/$name"
        FE_NGINX_CHANGED=true
        fe_say "snippet updated: $name"
    done
    [[ "$FE_NGINX_CHANGED" == "true" ]] || fe_say "snippets unchanged"
}

# conf.d is opt-in. goaccess-logformat.conf only makes sense behind Cloudflare,
# so an upgrade updates a file the operator already installed and never adds one
# they did not ask for.
fe_sync_nginx_confd() {
    local src="$FE_APP_SRC/nginx/conf.d"
    local dest="$FE_NGINX_DIR/conf.d"
    [[ -d "$src" ]] || return 0

    local file name
    for file in "$src"/*.conf; do
        [[ -e "$file" ]] || continue
        name="$(basename "$file")"
        if [[ ! -f "$dest/$name" ]]; then
            fe_say "conf.d/$name is not installed (optional), leaving it alone"
            continue
        fi
        if cmp -s "$file" "$dest/$name"; then
            continue
        fi
        fe_run cp "$file" "$dest/$name"
        FE_NGINX_CHANGED=true
        fe_say "conf.d updated: $name"
    done
}

# The vhost is the operator's file: their server_name, their certificate paths,
# their rate-limit zones. It is never written by an upgrade. When the shipped one
# has changed, say so with the diff command, because silence is how an operator
# misses a change they needed to merge.
fe_check_vhost_drift() {
    local src="$FE_APP_SRC/nginx/falconeye.conf"
    local dest="$FE_NGINX_DIR/sites-available/falconeye"
    [[ -f "$src" && -f "$dest" ]] || return 0
    if cmp -s "$src" "$dest"; then
        fe_say "vhost matches the shipped one"
        return 0
    fi
    fe_warn "the shipped vhost differs from $dest and was NOT copied."
    fe_warn "Your server_name and certificate paths live in that file. Review with:"
    fe_warn "  diff -u $dest $src"
}

fe_nginx_test_reload() {
    if [[ "$FE_NGINX_CHANGED" != "true" ]]; then
        fe_say "no nginx changes, not reloading"
        return 0
    fi
    # A custom nginx root means this is a staging run or a non-standard layout.
    # "nginx -t" would test the system configuration, which is not the one that
    # just changed, and reloading would act on a service this run does not own.
    if [[ "$FE_NGINX_DIR" != "/etc/nginx" ]]; then
        fe_say "FE_NGINX_DIR is $FE_NGINX_DIR, not testing or reloading the system nginx"
        return 0
    fi
    if ! command -v nginx >/dev/null 2>&1; then
        fe_warn "nginx not installed, skipping the config test"
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_run nginx -t
        fe_run systemctl reload nginx
        return 0
    fi
    if ! nginx -t; then
        fe_die "nginx -t failed after updating snippets. The old config is still live; fix it before reloading."
    fi
    fe_run systemctl reload nginx
    [[ "$DRY_RUN" == "true" ]] || fe_ok "nginx reloaded"
}

# -------------------------------------------------------------- database ------

# Idempotent: every CREATE is IF NOT EXISTS. Safe on an existing database and
# required on a fresh one.
# Anything that writes the database runs as the service user, never as root.
# SQLite writes sidecars (-journal, -wal, -shm) next to the file, and a
# root-owned sidecar in the data directory is the ownership problem
# docs/deploy-runbook.md has a whole section about: the service then cannot
# finish what root started.
fe_as_service_user() {
    if [[ "$(id -u)" -eq 0 ]] && command -v runuser >/dev/null 2>&1; then
        fe_run runuser -u "$FE_SERVICE_USER" -- "$@"
    else
        fe_run "$@"
    fi
}

fe_db_init() {
    [[ -x "$FE_VENV/bin/python" ]] || { fe_warn "no venv python, skipping db init"; return 0; }
    fe_as_service_user env FALCONEYE_DB="$FE_DB" "$FE_VENV/bin/python" "$FE_APP_SRC/scripts/db_init.py"
}

fe_sqlite() {
    if ! command -v sqlite3 >/dev/null 2>&1; then
        fe_warn "sqlite3 is not installed, skipping: $*"
        return 0
    fi
    fe_as_service_user sqlite3 "$FE_DB" "$@"
}

# Per-release migrations and cache flushes, declared as scripts/release-actions/
# <version>.sh and applied in version order for every version newer than the one
# the box was on. Each is recorded in FE_STATE_FILE so it runs once.
#
# This is the mechanism for the flushes that used to be a line in a release note
# that somebody had to notice: v3.34.0 changed the reputation source count and
# v3.34.1 added the infrastructure block, and both needed stale rows dropped or
# the tab served the old shape for six hours.
fe_apply_release_actions() {
    local from="$1" to="$2"
    local dir="$FE_APP_SRC/scripts/release-actions"
    [[ -d "$dir" ]] || return 0

    local applied=""
    [[ -f "$FE_STATE_FILE" ]] && applied="$(cat "$FE_STATE_FILE")"

    local from_v to_v file version
    from_v="${from#v}"; to_v="${to#v}"

    local ran=false
    while IFS= read -r file; do
        [[ -n "$file" ]] || continue
        version="$(basename "$file" .sh)"

        if grep -qxF "$version" <<<"$applied"; then
            continue
        fi
        # Newer than where we were, and not newer than where we are going.
        if [[ -n "$from_v" && "$from_v" != "unknown" ]] \
           && [[ "$(printf '%s\n%s\n' "$version" "$from_v" | sort -V | head -1)" == "$version" ]] \
           && [[ "$version" != "$from_v" ]]; then
            continue
        fi
        if [[ "$(printf '%s\n%s\n' "$version" "$to_v" | sort -V | tail -1)" == "$version" ]] \
           && [[ "$version" != "$to_v" ]]; then
            continue
        fi

        fe_say "release action $version"
        if [[ "$DRY_RUN" == "true" ]]; then
            printf '    %s[dry-run]%s would run %s\n' "$_FE_YEL" "$_FE_OFF" "$file"
        else
            # shellcheck disable=SC1090
            source "$file"
            fe_mark_release_action "$version"
        fi
        ran=true
    done < <(find "$dir" -maxdepth 1 -name '*.sh' | sort -V)

    [[ "$ran" == "true" ]] || fe_say "no release actions pending"
}

fe_mark_release_action() {
    fe_run install -d -m 0755 "$(dirname "$FE_STATE_FILE")"
    if [[ "$DRY_RUN" != "true" ]]; then
        printf '%s\n' "$1" >> "$FE_STATE_FILE"
    fi
}

# A fresh install has nothing to migrate: the database is new. Record every
# action as applied so the first upgrade does not replay flushes against it.
fe_baseline_release_actions() {
    local dir="$FE_APP_SRC/scripts/release-actions"
    [[ -d "$dir" ]] || return 0
    local file
    for file in "$dir"/*.sh; do
        [[ -e "$file" ]] || continue
        fe_mark_release_action "$(basename "$file" .sh)"
    done
}

# ------------------------------------------------------- state to persist ----

# Every path holding something `git reset --hard` cannot put back. One record per
# line: class|path|why. The docs, scripts/backup.sh and scripts/restore.sh all
# read this, so the list cannot be right in one place and stale in another.
#
# Derived from the code, not from memory:
#   .env                  EnvironmentFile= in falconeye.service
#   data/falconeye.db     FALCONEYE_DB in app/config.py
#   telegram session      TELEGRAM_SESSION_PATH in app/config.py, used by
#                         app/telegram/tier3_mtproto.py
#   origin cert and key   ssl_certificate / ssl_certificate_key in
#                         nginx/falconeye.conf
#   the vhost             the operator's own server_name, certificate paths and
#                         (on instances that use it) the goaccess_cf log format
#   ransomware.db         RANSOMWARE_DB in app/config.py
#   the watchlist         RANSOMWARE_WATCHLIST_PATH, deliberately outside git
#   freemail override     ASM_FREEMAIL_OVERRIDE_PATH in app/config.py, outside git
#
# Deliberately NOT persisted, because each is a cache the box rebuilds on its own:
#   HUNT_NRD_DIR (/opt/falconeye/data/nrd)   repopulated by the daily NRD timer
#   ASM_PDF_DIR  (/opt/falconeye/data/asm_pdfs) one-time result PDFs, purged on a TTL
#   ROUTEMAP_DBIP_DIR (/opt/falconeye/data/dbip) the DB-IP Lite files, downloaded
#                monthly by falconeye-dbip.timer and again by any upgrade
#
# "essential" means losing it loses something that cannot be recreated from this
# repository plus a working afternoon. "convenience" means it can be rebuilt, at
# the cost of history or of an hour.
fe_state_paths() {
    cat <<RECORDS
essential|$FE_ENV_FILE|API keys, operator identity, the abuse-admin hash, ASM_SIGNING_KEY and FE_HASH_KEY. Keys can be reissued; the file cannot be recovered, and without the same FE_HASH_KEY old run hashes can no longer be matched (revoke would miss them).
essential|$FE_DB|The application database: the abuse report audit trail, rate-limit counters and every cache.
essential|$FE_TELEGRAM_SESSION|Telegram MTProto session. Recreating it needs an interactive login as the account holder.
essential|$FE_SSL_DIR|Cloudflare Origin CA certificate and private key. The key is shown once at issue and cannot be downloaded again.
essential|$FE_VHOST|Your nginx vhost: server_name, certificate paths, and the log_format the site is configured for.
convenience|$FE_RANSOMWARE_DB|Collected ransomware victims. The collector rebuilds it forward only, so postings that have rotated off the source are gone.
convenience|$FE_WATCHLIST|The PH-relevant ransomware search terms, kept outside git on purpose.
convenience|$FE_FREEMAIL_OVERRIDE|Attack Surface free-mail override list, kept outside git; merged over the vendored list at scan time.
convenience|$FE_NGINX_CONFD/goaccess-logformat.conf|Defines log_format goaccess_cf. If your vhost names that format, nginx will not start without this file.
convenience|$FE_STATE_FILE|Which release actions have run. Losing it replays idempotent flushes, which is noisy rather than harmful.
RECORDS
}

# The paths that exist right now, as tar-relative entries (no leading slash).
fe_existing_state_paths() {
    local record path
    while IFS='|' read -r _ path _; do
        [[ -n "$path" ]] || continue
        [[ -e "$path" ]] || continue
        printf '%s\n' "${path#/}"
    done < <(fe_state_paths)
}

# A hot backup copies the .db file while the service keeps running. The databases
# are in WAL mode (app/database.py sets journal_mode=WAL), so a transaction
# committed to the -wal sidecar but not yet checkpointed into the .db is missing
# from a copy of the .db alone, and the sidecars are not in the state list. A
# passive TRUNCATE checkpoint folds the WAL back into the main file first; it does
# not block writers and needs no service stop. Best effort: no sqlite3, or a busy
# database, simply leaves the WAL in place and the backup proceeds.
fe_wal_checkpoint() {
    command -v sqlite3 >/dev/null 2>&1 || return 0
    local db
    for db in "$FE_DB" "$FE_RANSOMWARE_DB"; do
        [[ -f "$db" ]] || continue
        fe_run sqlite3 "$db" 'PRAGMA wal_checkpoint(TRUNCATE);' \
            || fe_warn "WAL checkpoint of $db did not complete; backup uses the current .db"
    done
}

# --------------------------------------------------------------- service ------

fe_restart_service() {
    fe_run systemctl restart "$FE_SERVICE"
}

fe_enable_service() {
    fe_run systemctl enable "$FE_SERVICE"
}

# The last word on whether the upgrade worked: the running process has to report
# the version that was just checked out. Anything else is a failure with a
# rollback command attached, not a warning to scroll past.
fe_health_check() {
    local expected="$1" rollback_ref="$2" tries="${3:-10}"
    local body="" i

    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "[dry-run] would poll $FE_HEALTH_URL for version $expected"
        return 0
    fi

    for ((i = 1; i <= tries; i++)); do
        body="$(curl -sf -m 5 "$FE_HEALTH_URL" 2>/dev/null || true)"
        if [[ "$body" == *"\"version\":\"$expected\""* ]]; then
            fe_ok "$FE_HEALTH_URL reports $expected"
            return 0
        fi
        sleep 2
    done

    printf '\n%s[FAILED] the service is not reporting %s%s\n' "$_FE_RED$_FE_BOLD" "$expected" "$_FE_OFF" >&2
    printf '  %s said: %s\n' "$FE_HEALTH_URL" "${body:-<no response>}" >&2
    printf '  journal: sudo journalctl -u %s -n 50 --no-pager\n' "$FE_SERVICE" >&2
    printf '\n  Roll back with:\n' >&2
    printf '    sudo %s/scripts/upgrade.sh %s\n' "$FE_APP_SRC" "$rollback_ref" >&2
    if [[ -n "${FE_BACKUP_PATH:-}" ]]; then
        printf '  Backups from this run: %s\n' "$FE_BACKUP_PATH" >&2
    fi
    exit 1
}

# /health only proves the Python side moved. The page carries the version three
# more times (the JSON-LD softwareVersion and the ?v= cache-busters on app.js and
# style.css), all hand-edited, and a missed one is how a browser keeps a stale
# app.js after a release. The service is up and serving at this point, so a
# mismatch is a loud warning naming the missing string, not a rollback.
fe_check_page_version() {
    local expected="$1" body="" needle missing=0

    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "[dry-run] would check $FE_PAGE_URL carries version $expected"
        return 0
    fi

    body="$(curl -sf -m 5 "$FE_PAGE_URL" 2>/dev/null || true)"
    if [[ -z "$body" ]]; then
        fe_warn "$FE_PAGE_URL returned nothing; the page version was not checked"
        return 0
    fi
    for needle in "/static/app.js?v=$expected" "/static/style.css?v=$expected" \
                  "/static/casefile.js?v=$expected" "/static/counterparty.js?v=$expected" \
                  "\"softwareVersion\": \"$expected\""; do
        if [[ "$body" != *"$needle"* ]]; then
            fe_warn "$FE_PAGE_URL does not contain $needle (a version bump spot in app/static/index.html was missed)"
            missing=1
        fi
    done
    [[ "$missing" == 0 ]] && fe_ok "$FE_PAGE_URL carries $expected (JSON-LD and every asset query string)"
    return 0
}

# v3.40.0: Case File time-stamps are built and verified on the server with
# pyasn1-modules and cryptography, against the TSA certificates vendored in
# app/case/data. Prove both venvs can import them and read the certificates, so
# a missing dependency fails the upgrade here instead of the first time-stamp.
# Nothing is sent to the time-stamp authority by this check.
fe_check_case_file() {
    if [[ "$DRY_RUN" == "true" ]]; then
        fe_say "[dry-run] would check the Case File time-stamp dependencies in each venv"
        return 0
    fi
    local py
    for py in "$FE_VENV/bin/python" "$FE_MCP_VENV/bin/python"; do
        [[ -x "$py" ]] || continue
        if ! fe_as_service_user env -C "$FE_APP_SRC" "$py" -c \
                'from app.case import tsa; import pyasn1_modules.rfc3161; c = tsa.certificates(); assert c["cacert_pem"] and c["tsa_crt_pem"]' \
                >/dev/null 2>&1; then
            fe_warn "Case File time-stamp dependencies are missing in ${py%/bin/python}"
            printf '  Repair: sudo %s -m pip install -r %s/requirements.txt\n' "$py" "$FE_APP_SRC" >&2
            exit 1
        fi
    done
    fe_ok "Case File time-stamp dependencies present (pyasn1-modules, cryptography, TSA certificates)"
}

# set -e aborts on the first failure, which is right, but an operator staring at
# a half-applied upgrade needs the way back in the same screenful as the error.
fe_on_error() {
    local line="$1"
    printf '\n%s[FAILED] upgrade aborted at line %s%s\n' "$_FE_RED$_FE_BOLD" "$line" "$_FE_OFF" >&2
    if [[ -n "${FE_ROLLBACK_REF:-}" ]]; then
        printf '  The box may be part-way through. Roll back with:\n' >&2
        printf '    sudo %s/scripts/upgrade.sh %s\n' "$FE_APP_SRC" "$FE_ROLLBACK_REF" >&2
    fi
    if [[ -n "${FE_BACKUP_PATH:-}" ]]; then
        printf '  Backups from this run: %s\n' "$FE_BACKUP_PATH" >&2
    fi
}

# v3.38.29: measured idle on the live box is about 1 GB before any request
# (service 555 MB, Redis 13, nginx 27, Ubuntu userspace 200, kernel 217), so a
# 1 GB box runs out under load and, with no swap, loses a worker to the OOM
# killer. Warn, never stop: an operator may know their load better than we do.
fe_check_memory() {
    local total_kb
    total_kb="$(awk '$1 == "MemTotal:" { print $2; exit }' "$FE_MEMINFO" 2>/dev/null || true)"
    if [[ -z "$total_kb" ]]; then
        fe_warn "could not read MemTotal from $FE_MEMINFO; RAM not checked"
        return 0
    fi
    if (( total_kb < FE_MIN_MEM_KB )); then
        fe_warn "this box has $((total_kb / 1024)) MiB of RAM; FalconEye needs 2 GB minimum (idle is about 1 GB). See \"Sizing\" in docs/deploy-runbook.md"
    else
        fe_ok "RAM: $((total_kb / 1024)) MiB (2 GB minimum)"
    fi
    return 0
}

fe_preflight_env() {
    if [[ ! -f "$FE_ENV_FILE" ]]; then
        fe_warn "no .env at $FE_ENV_FILE, copy .env.example and fill it in"
        return 0
    fi
    local var
    for var in IMAGE_UPLOAD_SECRET FALCONEYE_DB; do
        grep -q "^${var}=.\+" "$FE_ENV_FILE" 2>/dev/null \
            || fe_warn "$FE_ENV_FILE: $var is missing or empty, some features will not work"
    done
    if grep -q "^DB_PATH=" "$FE_ENV_FILE" 2>/dev/null && ! grep -q "^FALCONEYE_DB=" "$FE_ENV_FILE" 2>/dev/null; then
        fe_warn "$FE_ENV_FILE uses DB_PATH= (pre-v3.5.0 name). Rename it to FALCONEYE_DB=."
    fi
}
