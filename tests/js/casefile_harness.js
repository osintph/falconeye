// Harness for app/static/casefile.js and counterparty.js. Run by
// tests/unit/test_casefile_dom_safety.py under Node (tests/js/run_node.js, the
// engine on Linux and on the server) or macOS JavaScriptCore (jsc).
// A fake DOM records every element and attribute created and THROWS if any
// code sets innerHTML or outerHTML or calls insertAdjacentHTML.
// Args: <repo root> <malicious.fecase> <tampered.fecase> <unknown-file.fecase> <bad-schema.fecase>
// No em dashes in this file.
'use strict';

const ARGS = (typeof scriptArgs !== 'undefined') ? scriptArgs : arguments;
const ENGINE = (typeof FE_JS_ENGINE !== 'undefined') ? FE_JS_ENGINE : 'jsc';
const ROOT = ARGS[0];
const RESULTS = [];
function result(name, ok, detail) { RESULTS.push({ name, ok: !!ok, detail: detail == null ? '' : String(detail).slice(0, 400) }); }

// ---------------- fake DOM ----------------
const ATTRS = [];
const TAGS = [];
class FNode {
  constructor() { this.childNodes = []; this.parentNode = null; }
  appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.childNodes.push(c); return c; }
  removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) this.childNodes.splice(i, 1); c.parentNode = null; return c; }
  insertBefore(n, ref) { if (n.parentNode) n.parentNode.removeChild(n); n.parentNode = this; const i = ref ? this.childNodes.indexOf(ref) : -1; if (i < 0) this.childNodes.push(n); else this.childNodes.splice(i, 0, n); return n; }
  get firstChild() { return this.childNodes[0] || null; }
  get children() { return this.childNodes.filter(n => n.nodeType === 1); }
}
class FText extends FNode { constructor(t) { super(); this.nodeType = 3; this.data = String(t); } get textContent() { return this.data; } }
class FEl extends FNode {
  constructor(tag) {
    super(); this.nodeType = 1; this.tagName = String(tag).toUpperCase(); this.attrs = {}; this.style = {}; this._cls = '';
    TAGS.push(this.tagName);
    const self = this;
    this.classList = { add() {}, remove() {}, contains() { return false; } };
  }
  setAttribute(k, v) { ATTRS.push([String(k), String(v)]); this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  hasAttribute(k) { return k in this.attrs; }
  set className(v) { this._cls = String(v); }
  get className() { return this._cls; }
  set innerHTML(v) { throw new Error('innerHTML was set'); }
  get innerHTML() { throw new Error('innerHTML was read'); }
  set outerHTML(v) { throw new Error('outerHTML was set'); }
  insertAdjacentHTML() { throw new Error('insertAdjacentHTML was called'); }
  addEventListener() {}
  querySelector() { return null; }
  get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
  set textContent(v) { this.childNodes = [new FText(v)]; }
  get clientWidth() { return 640; }
  get offsetHeight() { return 120; }
  scrollIntoView() {}
}
globalThis.document = {
  createElement: t => new FEl(t), createTextNode: t => new FText(t), getElementById: () => null,
  addEventListener() {}, readyState: 'complete', body: new FEl('body'),
};
globalThis.FE_CONFIG = { appVersion: '3.40.0', caseTimestampEnabled: true };
globalThis.console = globalThis.console || { log: print, error: print };

// jsc has setTimeout but no setImmediate, which JSZip's bundled polyfill expects
// from a browser-like global. Test-environment shim only.
if (typeof setImmediate === 'undefined') globalThis.setImmediate = (f, ...a) => setTimeout(() => f(...a), 0);
load(ROOT + '/app/static/lib/jszip.min.js');
load(ROOT + '/app/static/casefile.js');
load(ROOT + '/app/static/counterparty.js');

function walk(node, fn) { fn(node); (node.childNodes || []).forEach(c => walk(c, fn)); }
const ALLOWED_TAGS = new Set(['DIV', 'P', 'SPAN', 'H3', 'TABLE', 'THEAD', 'TBODY', 'TR', 'TH', 'TD', 'DETAILS', 'SUMMARY', 'PRE', 'BUTTON', 'SELECT', 'OPTION', 'INPUT', 'TEXTAREA', 'A', 'BODY']);
function auditTree(name, root, payloadMarker) {
  const bad = [];
  let textHits = 0;
  walk(root, n => {
    if (n.nodeType === 1 && !ALLOWED_TAGS.has(n.tagName)) bad.push('tag ' + n.tagName);
    if (n.nodeType === 1) for (const [k, v] of Object.entries(n.attrs)) {
      if (/^on/i.test(k)) bad.push('attr ' + k);
      if (/^(href|src)$/i.test(k) && !/^(https?:\/\/|\/(?!\/)|#)/i.test(v)) bad.push('url ' + v);
      if (String(v).includes('<script')) bad.push('payload in attribute ' + k);
    }
    if (n.nodeType === 3 && n.data.includes(payloadMarker)) textHits += 1;
  });
  result(name + ': only allowed elements and attributes', bad.length === 0, bad.slice(0, 5).join('; '));
  result(name + ': payload rendered as inert text', textHits > 0, 'text nodes with payload: ' + textHits);
}

(async function main() {
  // ---- pure helpers ----
  result('sha256 empty', feSha256Hex('') === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  result('sha256 abc', feSha256Hex('abc') === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  result('sha256 multi-block', feSha256Hex('a'.repeat(1000)) === '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3');
  result('utf8 encoding', Array.from(feUtf8('é€\u{1F600}')).join(',') === '195,169,226,130,172,240,159,152,128');
  result('canonical json', feCanonicalJson({ b: 1, a: [true, null, { d: 'x', c: 2 }], 'é': 0 }) === '{"a":[true,null,{"c":2,"d":"x"}],"b":1,"é":0}');

  // Entities never include an email local part.
  const ents = feExtractEntities([{ id: 'P1', query: 'horsies.net', response: { from: 'very.private@horsies-billing.com', ip: '50.63.8.14', asn: 26496, tenant_id: '09457fb7-1a4e-4f6c-99d0-63d42fa4a812', url: 'https://bit.ly/x' } }]);
  const vals = ents.nodes.map(n => n.kind + '=' + n.value);
  result('entities: email domain only', vals.includes('email domain=horsies-billing.com') && !vals.some(v => v.includes('very.private')), vals.join(' '));
  result('entities: ip asn tenant url', ['ip=50.63.8.14', 'asn=AS26496', 'tenant=09457fb7-1a4e-4f6c-99d0-63d42fa4a812', 'url=https://bit.ly/x'].every(v => vals.includes(v)), vals.join(' '));

  // Correction G: the popover never covers its node or the node's label.
  let overlaps = 0, cases = 0;
  const W = 640, H = 360, pop = { w: 230, h: 120 };
  for (let x = 14; x < W; x += 37) for (let y = 14; y < H; y += 23) {
    const node = { x, y, r: 9 }, label = { x: x + 12, y: y - 8, w: 140, h: 14 };
    const p = fePlacePopover(node, label, pop, { w: W, h: H });
    cases += 1;
    const ax1 = Math.min(node.x - node.r, label.x), ay1 = Math.min(node.y - node.r, label.y);
    const ax2 = Math.max(node.x + node.r, label.x + label.w), ay2 = Math.max(node.y + node.r, label.y + label.h);
    const hit = !(p.x + pop.w <= ax1 || p.x >= ax2 || p.y + pop.h <= ay1 || p.y >= ay2);
    if (hit) overlaps += 1;
  }
  result('popover never covers its node or label', overlaps === 0, overlaps + ' of ' + cases);
  const mock = fePlacePopover({ x: 380, y: 240, r: 11 }, { x: 392, y: 232, w: 118, h: 14 }, pop, { w: W, h: H });
  result('popover for the mockup position (horsies-billing.com) is clear of the label', !(mock.x + 230 > 380 - 11 && mock.x < 510 && mock.y + 120 > 229 && mock.y < 251), JSON.stringify(mock));

  // Item 5 (v3.40.1): the graph layout never lets a node or its label overlap
  // another, even when the force layout piles everything onto the bottom row.
  let worst = 0;
  for (let trial = 0; trial < 20; trial++) {
    const nodes = [];
    for (let i = 0; i < 40; i++) nodes.push({ x: 20 + ((i * 97 + trial * 13) % 600), y: 360, r: 5 + (i % 4) * 2, label: i < 24 ? 'node-' + i + '.example.com' : '' });
    const H2 = feLayoutNoOverlap(nodes, 640, 380);
    const boxes = nodes.map(feNodeBox);
    for (let i = 0; i < boxes.length; i++) {
      const b = boxes[i];
      if (b.x1 < 0 || b.x2 > 640 || b.y1 < 0 || b.y2 > H2) worst += 1;
      for (let j = i + 1; j < boxes.length; j++) if (feBoxesOverlap(b, boxes[j])) worst += 1;
    }
  }
  result('graph nodes and labels never overlap or leave the graph', worst === 0, worst + ' overlaps in 20 piled-up layouts');

  // Field-level diff.
  const diff = feDiff({ dns: { A: ['50.63.8.14'] }, cache_hit: true }, { dns: { A: ['50.63.8.21'] }, cache_hit: false });
  result('diff names the changed field', diff.length === 1 && feDiffText(diff[0]) === 'dns.A changed from 50.63.8.14 to 50.63.8.21', JSON.stringify(diff));

  // ---- import: malicious, tampered, unknown file, bad schema ----
  const mal = await feImportArchive(readFile(ARGS[1], 'binary'));
  result('malicious case imports as data', mal.ok, (mal.error || '') + ' ' + (mal.debug || ''));
  if (mal.ok) {
    const rep = mal.report.pins;
    result('integrity badges: verified, mismatch, missing', rep.P1 === 'verified' && rep.P2 === 'mismatch' && rep.P3 === 'missing', JSON.stringify(rep));
    const host = new FEl('div');
    host.appendChild(feImportReport(mal.caseObj));
    host.appendChild(fePinsCard(mal.caseObj, true));
    auditTree('import report and pins', host, '<script>');
    const md = feReportMarkdown(mal.caseObj);
    result('markdown report escapes payloads', !md.includes('<script>') && md.includes('\\<script\\>'), md.slice(0, 200));
  }
  const tam = await feImportArchive(readFile(ARGS[2], 'binary'));
  result('tampered pin shows mismatch', tam.ok && tam.report.pins.P1 === 'mismatch', JSON.stringify(tam.report && tam.report.pins));
  const unk = await feImportArchive(readFile(ARGS[3], 'binary'));
  result('unexpected file is refused', !unk.ok && /unexpected file/.test(unk.error), unk.error);
  const bad = await feImportArchive(readFile(ARGS[4], 'binary'));
  result('unknown case.json field is refused', !bad.ok && /unknown field/.test(bad.error), bad.error + ' ' + (bad.debug || ''));

  // ---- counterparty renderer with hostile upstream strings ----
  const X = '<script>alert(1)</script><img src=x onerror=alert(2)>';
  const cp = { domain: 'x' + X, verdict: 'IDENTITY CONFLICT', checked_at: '2026-11-29T00:00:00Z', responded: 1, queried: 2,
    sentences: [{ text: 'Sentence ' + X, card: 'collision' }, { text: X, card: X }],
    sources: [{ label: X, ok: false }], age_days: 3, raw: { rdap: { x: X } },
    cards: { registration: { ok: true, created: X, registrar: X, status: [X], events: [{ action: X, date: X }], transfer_events: [] },
      archive: { ok: true, by_year: { 2020: 3 }, snapshots: [{ role: X, date: X, ok: true, title: X, og_site_name: X, replay_url: 'javascript:alert(1)' }], title_test: { evidence: 'match', shared: [X] }, longest_gap: {} },
      mail: { ok: true, mx: [[0, X]], provider: X, tenant: { tenant_id: X }, spf: X, dmarc: { found: true, record: X, policy: X }, dkim: { checked: [X], found: [] }, markers: [{ record: X, meaning: X }] },
      website: { ok: true, has_address: true, status: 200, final_url: X, redirect_chain: [{ url: X, status: X }], ip: X, asn: X, asn_holder: X },
      identity: { items: [{ type: 'licence', value: X, source: X, method: X }] },
      collision: { checked: true, collisions: [{ domain: X, matched: [{ type: 'phone', value: X }, { type: 'licence', value: X }], matched_labels: [X] }], related: [{ domain: X, matched_labels: [X] }], candidates_considered: 1, resolving: 1, fetched: 1, brand_label: X, rule: X } } };
  const cpHost = new FEl('div');
  try { cpRender(cpHost, cp); result('counterparty renders hostile data', true); } catch (e) { result('counterparty renders hostile data', false, e.message); }
  auditTree('counterparty cards', cpHost, '<script>');
  const licence = []; walk(cpHost, n => { if (n.nodeType === 3 && n.data.startsWith('Licence number (as published on the site, not checked with PCAB)')) licence.push(1); });
  result('licence label says it was not checked with PCAB', licence.length >= 2, licence.length);
  const pcabVerified = []; walk(cpHost, n => { if (n.nodeType === 3 && /PCAB licence/i.test(n.data)) pcabVerified.push(n.data); });
  result('never says "PCAB licence"', pcabVerified.length === 0, pcabVerified.join(' | '));
  const dkim = []; walk(cpHost, n => { if (n.nodeType === 3 && /DKIM may still be in use with another selector/.test(n.data)) dkim.push(1); });
  result('DKIM wording', dkim.length === 1);

  result('engine: ' + ENGINE, true);
  print('RESULTS ' + JSON.stringify(RESULTS));
})().catch(e => print('RESULTS ' + JSON.stringify(RESULTS.concat([{ name: 'harness crashed', ok: false, detail: String(e && e.stack || e) }]))));
