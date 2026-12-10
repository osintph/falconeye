#!/bin/bash
# FalconEye provisioning: a complete install on a clean Ubuntu 24.04, in one run.
# Run as root: sudo bash scripts/provision.sh [--test]
#
# Everything the live instance relies on is installed here, by the same shared
# functions scripts/upgrade.sh uses (scripts/lib/common.sh). The only thing left
# for the operator is .env: copy .env.example and fill in the secrets. The
# inventory of what is installed, and what is deliberately not (operator-only
# tooling), is in "Install, step by step" in docs/deploy-runbook.md, which follows
# this script step for step.
#
# Flags:
#   --test    Run the full test suite (pytest, including the Case File XSS test
#             under Node) after installing, before the service is enabled. Any
#             failure stops the install with the service left disabled.
#
# Environment overrides (all optional): FE_INSTALL_REF (a tag or commit to install;
# default the newest v* tag), FE_REPO_URL, FE_INSTALL_DIR, FE_SERVICE_USER, and the
# other FE_* names at the top of scripts/lib/common.sh.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Install and upgrade share one implementation of every step they both do. Two
# copies of those steps is how they drifted: the upgrade path missed a unit
# change in v3.34.2, and this script installed one of the two nginx snippets the
# vhost includes, so "nginx -t" failed on a genuinely fresh box.
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
fe_need_root

REPO_URL="$FE_REPO_URL"
INSTALL_DIR="$FE_INSTALL_DIR"
SERVICE_USER="$FE_SERVICE_USER"
RUN_TESTS=false

for arg in "$@"; do
    case "$arg" in
        --test) RUN_TESTS=true ;;
        *) echo "Unknown flag: $arg" >&2; exit 1 ;;
    esac
done

echo "=== FalconEye Provisioning ==="

fe_step "1/10 System packages"
# One list, two callers (FE_SYSTEM_PACKAGES in scripts/lib/common.sh, with the
# reason for each entry): nginx, Redis, SQLite, Node for the XSS test, and the
# rest. The same function runs on every upgrade.
fe_install_system_packages
fe_check_binaries || true

fe_step "2/10 Service user and directories"
fe_ensure_service_user
fe_ensure_dirs
# The log directory gunicorn writes to. The unit also declares LogsDirectory=, so
# systemd re-owns it on every start; this is for anyone running gunicorn first.
fe_ensure_log_dir

fe_step "3/10 Source code"
if [[ -d "$INSTALL_DIR/app_src/.git" ]]; then
    fe_say "repository already present, fetching tags"
    git -C "$INSTALL_DIR/app_src" fetch --tags --prune origin
else
    git clone "$REPO_URL" "$INSTALL_DIR/app_src"
fi
# Install a named release, never whatever the default branch happens to hold:
# FE_INSTALL_REF when given, otherwise the newest v* tag.
INSTALL_REF="${FE_INSTALL_REF:-$(fe_latest_tag)}"
if [[ -n "$INSTALL_REF" ]]; then
    git -C "$INSTALL_DIR/app_src" -c advice.detachedHead=false checkout -q "$INSTALL_REF"
    fe_say "checked out $INSTALL_REF"
fi
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR/app_src"

fe_step "4/10 App venv and Python packages"
[[ -x "$FE_VENV/bin/python" ]] || python3 -m venv "$FE_VENV"
"$FE_VENV/bin/pip" install --upgrade pip --quiet
# requirements.txt and requirements-test.txt into the app venv (and the MCP venv
# when it already exists), the same function as the upgrade, forced here.
FE_FORCE_DEPS=true fe_pip_sync "" "HEAD"

fe_step "5/10 MCP server venv"
# The MCP SDK needs a newer uvicorn than the app pins, so it has its own venv
# with requirements.txt plus requirements-mcp.txt (docs/mcp.md).
fe_ensure_mcp_venv

fe_step "6/10 Database and keys"
fe_db_init
# A new database has nothing to migrate, so every release action is recorded as
# already applied. Without this the first upgrade would replay flushes written
# for older schemas against a database that never had them.
fe_baseline_release_actions
chown "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR/data/falconeye.db"
chmod 600 "$INSTALL_DIR/data/falconeye.db"
chmod 700 "$INSTALL_DIR/data"
fe_ensure_env_file
fe_preflight_env
fe_report_missing_env
# 2 GB minimum, measured; see "Sizing" in docs/deploy-runbook.md.
fe_check_memory
# The run-record HMAC key and the Attack Surface signing key, generated into .env
# when .env exists and lacks them (never any other variable).
fe_ensure_hash_key
fe_ensure_asm_signing_key

if [[ "$RUN_TESTS" == "true" ]]; then
    fe_step "--test Full test suite"
    if ! fe_as_service_user env -C "$INSTALL_DIR/app_src" \
            FALCONEYE_DB=/tmp/falconeye_provision_test.db "$FE_VENV/bin/python" -m pytest tests/ -q -rs; then
        echo "[FAIL] Test suite did not pass. Service will NOT be enabled. Fix the failures and re-run." >&2
        exit 1
    fi
    echo "[--test] Tests passed."
fi

fe_step "7/10 Smoke test: importing the application"
# A missing native library does not fail "pip install". It fails at import, and
# without this check the first import happens inside a gunicorn worker, where
# systemd restarts it every 5 seconds and the real traceback scrolls past in the
# journal. Fail here instead, once, with the actual error in front of the
# operator and the service left disabled.
cd "$INSTALL_DIR/app_src"
if ! "$FE_VENV/bin/python" -c "import app.main"; then
    echo "" >&2
    echo "[FAIL] 'import app.main' failed. The service was NOT enabled." >&2
    echo "       An ImportError naming a shared library means a missing system" >&2
    echo "       package rather than a missing Python one. See FE_SYSTEM_PACKAGES" >&2
    echo "       in scripts/lib/common.sh and \"Install, step by step\" in" >&2
    echo "       docs/deploy-runbook.md." >&2
    exit 1
fi
echo "  import app.main OK"

fe_step "8/10 systemd service and timers"
fe_install_unit
fe_enable_service
fe_restart_service
# Timers: ASM monitoring (only when ASM_MONITORING_ENABLED=true), the Phishing
# Hunt NRD feed, the Ransomware Watch collector (v3.40.1), the 15-minute sweep,
# then the gunicorn logrotate file and the journald retention drop-in.
fe_install_asm_timer
fe_install_nrd
# The Route Map DB-IP Lite databases and their monthly timer (v3.42.0).
fe_install_dbip
fe_install_ransomware_collect
fe_install_sweep
fe_install_logrotate
fe_install_journald

fe_step "9/10 nginx"
# The vhost includes every file in nginx/snippets/ (the Cloudflare origin allow
# list and the security headers), so they go in FIRST or "nginx -t" fails on an
# unresolved include. conf.d/goaccess-logformat.conf is OPTIONAL and is NOT
# installed: it defines log_format goaccess_cf for operator log tooling behind
# Cloudflare (see "GoAccess log format" in docs/deploy-runbook.md).
fe_install_nginx_snippets
# The vhost terminates TLS at $FE_SSL_DIR. Without a certificate "nginx -t"
# refuses to start, so a placeholder is created when none exists (never over a
# real one). Not behind Cloudflare? See "Deploying without Cloudflare" in
# docs/deploy-runbook.md before going live: as shipped the origin snippet
# denies every client that is not a Cloudflare edge.
fe_ensure_tls_placeholder
# The vhost is installed HERE and nowhere else. scripts/upgrade.sh never writes
# it: once a box is live, server_name and the certificate paths are the operator's.
if [[ ! -f /etc/nginx/sites-available/falconeye ]]; then
    cp "$INSTALL_DIR/app_src/nginx/falconeye.conf" /etc/nginx/sites-available/falconeye
fi
ln -sf /etc/nginx/sites-available/falconeye /etc/nginx/sites-enabled/falconeye
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
# v3.40.2: the Cloudflare range refresh (timer plus one run now), after the vhost
# and certificate exist so its "nginx -t" tests the whole configuration.
fe_install_cf_ips

fe_step "10/10 Checks"
VERSION_NOW="$(fe_source_version)"
fe_health_check "$VERSION_NOW" "$INSTALL_REF"
# The page carries the version in hand-edited places /health does not cover.
fe_check_page_version "$VERSION_NOW"
# v3.39.0: no CONTACT_FORM_ACTION, no contact form. Say so if .env exists.
fe_check_contact_form
# v3.40.0: the Case File time-stamp dependencies, in each venv.
fe_check_case_file
# The MCP server starts over stdio and lists every tool (scripts/mcp_check.py).
fe_check_mcp

echo ""
echo "=== Provisioning complete: $VERSION_NOW is running ==="
echo "Next steps:"
echo "  1. Fill in the secrets in $INSTALL_DIR/.env (API keys; each feature without"
echo "     its key stays off or degrades and says so). ASM_SIGNING_KEY and FE_HASH_KEY"
echo "     were generated for you."
echo "  2. Self-hosting publicly? Set the operator identity in .env (OPERATOR_NAME,"
echo "     OPERATOR_URL, OPERATOR_CONTACT_EMAIL, OPERATOR_PRIVACY_EMAIL, SITE_ORIGIN),"
echo "     or the page names the upstream operator (OSINTPH). Set CONTACT_FORM_ACTION"
echo "     too if you want a contact form; unset, none is rendered. See"
echo "     \"Operator identity\" in docs/deploy-runbook.md."
echo "  3. Replace the placeholder TLS certificate in $FE_SSL_DIR if one was created."
echo "  4. Restart: systemctl restart $FE_SERVICE"
