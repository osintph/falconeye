"""v3.40.2 item 4: one Cloudflare range list for nginx and the app, refreshed safely."""
import json
import logging
import pathlib
import shutil

import pytest

from app.utils import cloudflare_ips as C
from scripts import refresh_cloudflare_ips as R

ROOT = pathlib.Path(__file__).resolve().parents[2]
SEED4, SEED6 = list(C.CLOUDFLARE_IPV4), list(C.CLOUDFLARE_IPV6)
TRUE, FALSE = shutil.which("true"), shutil.which("false")


def api(v4, v6, success=True):
    return {"success": success, "errors": [], "messages": [],
            "result": {"ipv4_cidrs": v4, "ipv6_cidrs": v6, "etag": "abc"}}


@pytest.fixture
def box(tmp_path):
    snippets = tmp_path / "nginx" / "snippets"
    snippets.mkdir(parents=True)
    snippet = snippets / "cloudflare-origin-allow.conf"
    snippet.write_text((ROOT / "nginx/snippets/cloudflare-origin-allow.conf").read_text())
    return {"dir": tmp_path, "list": tmp_path / "data" / "cloudflare-ips.txt", "snippet": snippet}


def refresh(box, doc, nginx=TRUE):
    src = box["dir"] / "api.json"
    src.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
    return R.main(["--from-file", str(src), "--list-file", str(box["list"]),
                   "--snippet", str(box["snippet"]), "--nginx", nginx, "--no-reload"])


# ---------- one source of truth ----------

def test_repo_snippet_is_the_rendered_seed():
    v4, v6 = C.validate(SEED4, SEED6)
    assert (ROOT / "nginx/snippets/cloudflare-origin-allow.conf").read_text() == C.render_snippet(v4, v6)


def test_seed_matches_cloudflares_published_counts_at_release():
    # Verified against https://api.cloudflare.com/client/v4/ips on 2026-11-29.
    assert (len(SEED4), len(SEED6)) == (15, 7)


# ---------- validation ----------

@pytest.mark.parametrize("v4,v6,why", [
    ([], SEED6, "no IPv4"),
    (SEED4, [], "no IPv6"),
    (SEED4 + ["not-a-cidr"], SEED6, "malformed"),
    (SEED4 + ["10.0.0.0/8"], SEED6, "not a public"),
    (SEED4 + ["0.0.0.0/0"], SEED6, "broader"),
    (SEED4, SEED6 + ["104.16.0.0/13"], "is not IPv6"),
    (SEED4 + ["104.16.0.1/13"], SEED6, "malformed"),
])
def test_validate_rejects_bad_lists(v4, v6, why):
    with pytest.raises(ValueError, match=why):
        C.validate(v4, v6)


def test_validate_rejects_a_list_far_shorter_than_the_last_good_one():
    with pytest.raises(ValueError, match="only 3 ranges against 22"):
        C.validate(SEED4[:2], SEED6[:1], previous_total=22)
    assert C.validate(SEED4[:-1], SEED6, previous_total=22)


# ---------- the refresh ----------

def test_good_download_writes_the_list_and_keeps_the_snippet(box):
    before = box["snippet"].read_text()
    assert refresh(box, api(SEED4, SEED6)) == 0
    assert C.parse_list_text(box["list"].read_text()) == C.validate(SEED4, SEED6)
    assert box["snippet"].read_text() == before


def test_new_range_reaches_both_the_list_and_the_snippet(box):
    assert refresh(box, api(SEED4 + ["45.64.64.0/22"], SEED6)) == 0
    assert "45.64.64.0/22" in box["list"].read_text()
    assert "allow 45.64.64.0/22;" in box["snippet"].read_text()


@pytest.mark.parametrize("doc", ["", "{not json", api([], []), api(SEED4, SEED6, success=False),
                                 api(SEED4[:2], SEED6[:1]), api(["0.0.0.0/0"], SEED6)])
def test_bad_download_keeps_the_last_good_list(box, doc, caplog):
    assert refresh(box, api(SEED4 + ["45.64.64.0/22"], SEED6)) == 0
    good_list, good_snippet = box["list"].read_text(), box["snippet"].read_text()
    with caplog.at_level(logging.WARNING):
        assert refresh(box, doc) == 2
    assert box["list"].read_text() == good_list
    assert box["snippet"].read_text() == good_snippet
    assert "kept the last good list" in caplog.text


def test_failed_nginx_test_restores_the_old_snippet(box, caplog):
    before = box["snippet"].read_text()
    with caplog.at_level(logging.ERROR):
        assert refresh(box, api(SEED4 + ["45.64.64.0/22"], SEED6), nginx=FALSE) == 3
    assert box["snippet"].read_text() == before
    assert "old one restored" in caplog.text


def test_snippet_step_is_skipped_when_nginx_is_absent(tmp_path):
    lst = tmp_path / "cloudflare-ips.txt"
    src = tmp_path / "api.json"
    src.write_text(json.dumps(api(SEED4, SEED6)))
    assert R.main(["--from-file", str(src), "--list-file", str(lst),
                   "--snippet", str(tmp_path / "no-nginx" / "snippets" / "x.conf"), "--no-reload"]) == 0
    assert lst.exists()


# ---------- the app reads the same list ----------

def test_app_uses_the_live_list_and_falls_back_to_the_seed(tmp_path, monkeypatch):
    lst = tmp_path / "cloudflare-ips.txt"
    monkeypatch.setattr(C, "list_path", lambda: str(lst))
    monkeypatch.setitem(C._live, "nets", None)
    assert not C.is_cloudflare_ip("45.64.64.1")  # no file: seed
    lst.write_text(C.render_list(sorted(SEED4 + ["45.64.64.0/22"]), SEED6, "test"))
    monkeypatch.setitem(C._live, "nets", None)
    assert C.is_cloudflare_ip("45.64.64.1") and C.is_trusted_proxy("45.64.64.1")
    lst.write_text("# broken\n0.0.0.0/0\n")
    monkeypatch.setitem(C._live, "nets", None)
    monkeypatch.setitem(C._live, "mtime", None)
    assert not C.is_cloudflare_ip("45.64.64.1") and C.is_cloudflare_ip("104.16.0.1")


def test_refresh_never_touches_firewall_ssh_or_cloudflare_settings():
    text = (ROOT / "scripts/refresh_cloudflare_ips.py").read_text()
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    code = code.split('"""', 2)[2]  # skip the module docstring
    for word in ("ufw", "iptables", "nft ", "sshd", "zones/", "Authorization"):
        assert word not in code, word


def test_opt_out_does_nothing(box, monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_IPS_REFRESH", "false")
    box["snippet"].write_text("allow 10.0.0.0/8;\ndeny all;\n")  # an operator's own ranges
    assert refresh(box, api(SEED4, SEED6)) == 0
    assert not box["list"].exists()
    assert box["snippet"].read_text() == "allow 10.0.0.0/8;\ndeny all;\n"


def test_install_scripts_honour_the_opt_out():
    common = (ROOT / "scripts/lib/common.sh").read_text()
    assert "fe_cf_refresh_disabled" in common.split("fe_install_nginx_snippets() {", 1)[1].split("\n}\n", 1)[0]
    assert "fe_cf_refresh_disabled" in common.split("fe_install_cf_ips() {", 1)[1].split("\n}\n", 1)[0]
    for script in ("upgrade.sh", "provision.sh"):
        assert "fe_install_cf_ips" in (ROOT / "scripts" / script).read_text()
