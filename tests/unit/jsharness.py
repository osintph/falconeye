"""Run named top-level functions from the browser scripts under Node.

Pulls the requested functions out of app/static/*.js together with every
top-level function and const they reach (by name, transitively), so a PDF
generator runs as shipped, with the vendored jsPDF, without a browser. Used by
tests/unit/test_pdf_tables_browser.py. Not a test module itself.
"""
import json
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
STATIC = ROOT / "app" / "static"
SOURCES = [STATIC / "app.js", STATIC / "counterparty.js", STATIC / "casefile.js"]
JSPDF = STATIC / "lib" / "jspdf.umd.min.js"

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _statement(lines, k):
    """The top-level declaration starting at line k. The code base closes every
    top-level function with a "}" at column 0, and every multi-line const with a
    line at column 0 that ends with ";". None when there is no such line."""
    first = lines[k]
    if first.startswith(("function", "async function")):
        if first.rstrip().endswith("}"):
            return "\n".join(lines[k:k + 1])
        for e in range(k + 1, len(lines)):
            if lines[e].startswith("}"):
                return "\n".join(lines[k:e + 1])
    else:
        if first.rstrip().endswith(";"):
            return first
        for e in range(k + 1, len(lines)):
            if lines[e][:1] not in (" ", "\t", "") and lines[e].rstrip().endswith(";"):
                return "\n".join(lines[k:e + 1])
    return None


def declarations():
    decls = {}
    for f in SOURCES:
        lines = f.read_text(encoding="utf-8").split("\n")
        for k, line in enumerate(lines):
            m = re.match(r"(?:async function|function|const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)", line)
            if m and m.group(1) not in decls:
                stmt = _statement(lines, k)
                if stmt is not None:
                    decls[m.group(1)] = stmt
    return decls


def closure(names, decls):
    want, seen, order = list(names), set(), []
    while want:
        n = want.pop()
        if n in seen or n not in decls:
            continue
        seen.add(n)
        order.append(n)
        for ident in set(_IDENT.findall(decls[n])):
            if ident in decls and ident not in seen:
                want.append(ident)
    # consts first (they may be read by functions at call time only, but a const
    # can use another const), in source order
    return [decls[n] for n in sorted(order, key=lambda x: list(decls).index(x))]


PRELUDE = """
const jspdfLib = require(%(jspdf)s);
const __saved = [];
(function () {
const window = { jspdf: jspdfLib, location: { origin: 'https://falconeye.example' },
                 FALCONEYE_CONFIG: { siteOrigin: 'https://falconeye.example' } };
const document = { getElementById: () => null, querySelector: () => null, createElement: () => ({ getContext: () => null }) };
const navigator = {}; const localStorage = { getItem: () => null, setItem: () => {} };
const alert = m => { throw new Error('alert: ' + m); };
const __split = [];
const __tables = [];
%(decls)s
const __origNew = fePdfNew;
fePdfNew = function () {
  const st = __origNew();
  const doc = st.doc;
  const split = doc.splitTextToSize.bind(doc);
  doc.splitTextToSize = (t, w) => { const out = split(t, w); if (__inTable) __split.push([String(t), out]); return out; };
  doc.save = name => { __saved.push({ name, pages: doc.getNumberOfPages() }); };
  return st;
};
let __inTable = false;
const __origTable = feTable;
feTable = function (st, cols, rows, opts) { __inTable = true; try { return __origTable(st, cols, rows, opts); } finally { __inTable = false; } };
%(call)s
console.log(JSON.stringify({ split: __split, saved: __saved }));
})();
"""


def run(entry_points, call_js, extra_decls=""):
    decls = declarations()
    body = "\n".join(closure(entry_points + ["fePdfNew", "feTable"], decls))
    # function declarations are re-bound below, so make them assignable
    body = re.sub(r"^(async )?function (fePdfNew|feTable)\(", r"var \2 = \1function (", body, flags=re.M)
    script = PRELUDE % {"jspdf": json.dumps(str(JSPDF)), "decls": body + "\n" + extra_decls, "call": call_js}
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=120)
    if out.returncode != 0:
        raise AssertionError(out.stderr[-3000:])
    return json.loads(out.stdout.strip().splitlines()[-1])
