"""The DB-IP Lite databases are installed, refreshed, not backed up, and
credited everywhere a result is shown (v3.42.0).

tests/unit/test_systemd_units_installed.py already requires every unit under
deploy/ to be installed by both scripts. This file pins what is specific to the
DB-IP pair: the timer's schedule, the service running the fetcher module that
exists, the directory staying out of the backup, the switch that turns it all
off, and the DB-IP and GeoNames credits in every place the licence asks for.
"""
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[2]
COMMON = (REPO / "scripts" / "lib" / "common.sh").read_text()
UPGRADE = (REPO / "scripts" / "upgrade.sh").read_text()
PROVISION = (REPO / "scripts" / "provision.sh").read_text()
SERVICE = (REPO / "deploy" / "falconeye-dbip.service").read_text()
TIMER = (REPO / "deploy" / "falconeye-dbip.timer").read_text()


def _function(name: str) -> str:
    m = re.search(rf"^{name}\(\)\s*\{{(.*?)^\}}", COMMON, re.S | re.M)
    assert m, f"{name} not found in common.sh"
    return m.group(1)


def test_the_timer_is_monthly_and_catches_up():
    assert re.search(r"^OnCalendar=\*-\*-03 05:00:00 UTC$", TIMER, re.M)
    assert re.search(r"^Persistent=true$", TIMER, re.M)


def test_the_service_runs_the_fetcher_as_the_app_user():
    assert re.search(r"^ExecStart=/opt/falconeye/venv/bin/python -m app\.routemap\.dbip_fetch$", SERVICE, re.M)
    assert re.search(r"^User=ubuntu$", SERVICE, re.M)
    assert re.search(r"^EnvironmentFile=/opt/falconeye/\.env$", SERVICE, re.M)
    assert (REPO / "app" / "routemap" / "dbip_fetch.py").is_file()


def test_both_scripts_install_it_and_upgrade_does_so_before_the_restart():
    for text in (UPGRADE, PROVISION):
        assert re.search(r"^fe_install_dbip$", text, re.M)
    assert UPGRADE.index("\nfe_install_dbip\n") < UPGRADE.index("\nfe_restart_service\n")


def test_the_installer_honours_the_switch_and_never_fails_the_upgrade():
    body = _function("fe_install_dbip")
    assert "ROUTEMAP_DBIP_ENABLED" in body and "disable --now falconeye-dbip.timer" in body
    assert "systemctl start falconeye-dbip.service" in body
    assert "fe_die" not in body and "exit 1" not in body


def test_the_files_are_not_backed_up():
    paths = re.search(r"fe_state_paths\(\) \{(.*?)^\}", COMMON, re.S | re.M).group(1)
    assert "dbip" not in paths.lower()
    assert "ROUTEMAP_DBIP_DIR (/opt/falconeye/data/dbip)" in COMMON


def test_the_credits_are_where_the_licence_wants_them():
    index = (REPO / "app" / "static" / "index.html").read_text()
    readme = (REPO / "README.md").read_text()
    mcp = (REPO / "docs" / "mcp.md").read_text()
    runbook = (REPO / "docs" / "deploy-runbook.md").read_text()
    # Under the map, in the footer of data sources and in the privacy policy.
    assert 'href="https://db-ip.com"' in index and "IP Geolocation by DB-IP" in index
    assert index.count("https://www.geonames.org") >= 2 and "CC BY 3.0" in index
    assert "[IP Geolocation by DB-IP](https://db-ip.com)" in readme and "CC BY 3.0" in readme
    for text in (mcp, runbook):
        assert "IP Geolocation by DB-IP" in text and "GeoNames" in text


def test_the_privacy_text_says_ripestat_is_asked_only_for_what_the_file_does_not_cover():
    index = (REPO / "app" / "static" / "index.html").read_text()
    changelog = (REPO / "CHANGELOG.md").read_text()
    assert "hop IP addresses the offline database does not cover" in index
    assert "RIPEstat is asked only for the addresses that database does not cover" in index
    entry = changelog[changelog.index("## [3.42.0]"):changelog.index("## [3.41.0]")]
    assert "RIPEstat is now asked only for addresses the offline database does not cover" in entry
