"""Release blocker: imported .fecase content is untrusted and must stay inert.

FalconEye has had DOM-XSS before. Two layers:

1. Static, everywhere: casefile.js and counterparty.js never assign innerHTML or
   outerHTML, never call insertAdjacentHTML, document.write, eval or new
   Function. Every node is built by feEl(), which refuses on* attributes and
   non-http links.
2. Dynamic, under Node (Linux, the server) or macOS JavaScriptCore: the real casefile.js,
   counterparty.js and vendored JSZip run against a fake DOM that throws on any
   innerHTML write. A malicious .fecase with script tags and HTML in every string
   field is imported and rendered; a tampered pin must show the mismatch badge,
   and archives with an unexpected file or an unknown schema field are refused.
   The same harness checks correction G (popover placement), the licence and
   DKIM wording, and the pure helpers (SHA-256, canonical JSON, entities).
"""
import hashlib
import io
import json
import pathlib
import re
import shutil
import subprocess
import zipfile

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
FILES = [REPO / "app/static/casefile.js", REPO / "app/static/counterparty.js"]
JSC = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
X = '<script>alert(1)</script><img src=x onerror=alert(2)>'

FORBIDDEN = [
    (re.compile(r"\.innerHTML\s*[+]?="), "innerHTML assignment"),
    (re.compile(r"\.outerHTML\s*="), "outerHTML assignment"),
    (re.compile(r"insertAdjacentHTML"), "insertAdjacentHTML"),
    (re.compile(r"document\.write"), "document.write"),
    (re.compile(r"\beval\s*\("), "eval"),
    (re.compile(r"new\s+Function\s*\("), "new Function"),
    (re.compile(r"\.html\s*\("), "d3/jQuery .html()"),
]


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_html_sinks_in_the_new_frontend(path):
    src = path.read_text(encoding="utf-8")
    code = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("//"))
    hits = [label for rx, label in FORBIDDEN if rx.search(code)]
    assert not hits, f"{path.name} uses {hits}"


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _pin(pid: str) -> dict:
    return {"id": pid, "tab": "<img src=x onerror=1>", "tab_label": X[:60], "card": X, "query": X,
            "request": {"method": X, "path": X, "body": X, "body_kind": X},
            "response": {X: X, "nested": [X, {"href": "javascript:alert(1)", "html": X}]},
            "sources": [X, "javascript:alert(3)"], "received_at": "2026-11-29T00:00:00Z",
            "pinned_at": "2026-11-29T00:00:01Z", "app_version": X[:20], "version": 1,
            "version_of": None, "size_bytes": 1}


def _archive(path: pathlib.Path, *, tamper: str = "", missing: str = "", extra_file: str = "",
             case_extra: dict | None = None, pins=("P1", "P2", "P3")) -> pathlib.Path:
    pin_bytes = {p: _canon(_pin(p)).encode() for p in pins}
    manifest = {"format": "falconeye-case/1", "app_version": "3.40.0",
                "case": {"id": X[:60], "name": X, "created": "2026-11-29T00:00:00Z", "notes_sha256": "0" * 64},
                "pins": [{"id": p, "tab": "x", "pinned_at": "2026-11-29T00:00:01Z",
                          "sha256": hashlib.sha256(b).hexdigest()} for p, b in pin_bytes.items()]}
    mtext = _canon(manifest)
    case = {"format": "falconeye-case/1", "id": "case-1", "name": X, "created": "2026-11-29T00:00:00Z",
            "notes": X * 3, "app_version": "3.40.0", "exported_at": "2026-11-29T00:00:02Z",
            "manifest_sha256": hashlib.sha256(mtext.encode()).hexdigest(), "timestamp": None}
    case.update(case_extra or {})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("case.json", json.dumps(case))
        z.writestr("manifest.json", mtext)
        z.writestr("manifest.sha256", hashlib.sha256(mtext.encode()).hexdigest() + "  manifest.json\n")
        z.writestr("VERIFY.txt", X)
        for p, b in pin_bytes.items():
            if p == missing:
                continue
            if p == tamper:
                b = b.replace(b'"version":1', b'"version":2')
            z.writestr(f"pins/{p}.json", b)
        if extra_file:
            z.writestr(extra_file, X)
    path.write_bytes(buf.getvalue())
    return path


def js_engine():
    """Node first (apt "nodejs" on Ubuntu, installed by both scripts since
    v3.40.1, so this runs on Linux and on the server), then macOS jsc. Returns
    the command prefix that runs the harness, or None when neither exists."""
    harness = str(REPO / "tests/js/casefile_harness.js")
    node = shutil.which("node") or shutil.which("nodejs")
    if node:
        return [node, str(REPO / "tests/js/run_node.js"), harness]
    jsc = JSC if pathlib.Path(JSC).exists() else shutil.which("jsc")
    if jsc:
        return [jsc, harness, "--"]
    return None


@pytest.mark.skipif(js_engine() is None,
                    reason="no JavaScript engine (node or jsc); scripts/upgrade.sh warns about this")
def test_hostile_case_files_and_data_stay_inert(tmp_path):
    mal = _archive(tmp_path / "mal.fecase", tamper="P2", missing="P3")
    tam = _archive(tmp_path / "tam.fecase", tamper="P1", pins=("P1",))
    unk = _archive(tmp_path / "unk.fecase", extra_file="evil.html", pins=("P1",))
    bad = _archive(tmp_path / "bad.fecase", case_extra={"onload": X}, pins=("P1",))
    out = subprocess.run(js_engine() + [str(REPO), str(mal), str(tam), str(unk), str(bad)],
                         capture_output=True, text=True, timeout=120)
    line = next((ln for ln in out.stdout.splitlines() if ln.startswith("RESULTS ")), None)
    assert line, f"harness printed no results.\nstdout: {out.stdout[-2000:]}\nstderr: {out.stderr[-2000:]}"
    results = json.loads(line[len("RESULTS "):])
    failed = [r for r in results if not r["ok"]]
    assert len(results) >= 26, [r["name"] for r in results]
    print(next(r["name"] for r in results if r["name"].startswith("engine: ")))
    assert not failed, json.dumps(failed, indent=2)
