// FalconEye Case File (v3.40.0). Loaded after app.js.
//
// Cases live only in this browser (IndexedDB) and in the .fecase files a user
// exports. The server never stores a case. It sees a manifest hash when the
// user asks for a time-stamp, and pin contents only when the user asks for a
// summary.
//
// RENDERING RULE: nothing in this file (or counterparty.js) assigns innerHTML,
// outerHTML or calls insertAdjacentHTML. Every node is built with feEl(), which
// sets text through text nodes and refuses event-handler attributes and
// non-http links. Imported .fecase content is untrusted input; this rule is what
// keeps it inert, and tests/unit/test_casefile_dom_safety.py enforces it.
//
// No em dashes in this file.
'use strict';

// ======================================================================
// DOM builder
// ======================================================================

const FE_SAFE_URL = /^(https?:\/\/|\/(?!\/)|#)/i;

function feEl(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    const key = String(k);
    if (/^on/i.test(key) || key.toLowerCase() === 'srcdoc') throw new Error('feEl: refused attribute ' + key);
    if (key === 'class') { el.className = String(v); continue; }
    if (key === 'text') { el.appendChild(document.createTextNode(String(v))); continue; }
    if (key === 'href' || key === 'src' || key === 'action' || key === 'formaction') {
      const s = String(v).trim();
      if (!FE_SAFE_URL.test(s)) continue;
      el.setAttribute(key, s);
      continue;
    }
    el.setAttribute(key, v === true ? '' : String(v));
  }
  feAppend(el, children);
  return el;
}

function feAppend(el, children) {
  for (const c of children) {
    if (c == null || c === false) continue;
    if (Array.isArray(c)) { feAppend(el, c); continue; }
    if (typeof c === 'string' || typeof c === 'number') { el.appendChild(document.createTextNode(String(c))); continue; }
    el.appendChild(c);
  }
  return el;
}

function feClear(el) { while (el && el.firstChild) el.removeChild(el.firstChild); return el; }

function feOn(el, ev, fn) { el.addEventListener(ev, fn); return el; }

function feBtn(label, cls, fn, title) {
  const b = feEl('button', { type: 'button', class: cls || 'text-xs text-gray-400 border border-gray-700 hover:border-amber-400 hover:text-amber-400 rounded px-3 py-2', title: title || null }, label);
  if (fn) feOn(b, 'click', fn);
  return b;
}

const FE_SMALL_BTN = 'text-xs text-gray-500 hover:text-amber-400 transition border border-gray-700 hover:border-amber-400 rounded px-2 py-1 whitespace-nowrap';

function feToast(msg, kind) {
  let host = document.getElementById('fe-toast');
  if (!host) {
    host = feEl('div', { id: 'fe-toast', class: 'fixed bottom-4 right-4 z-50 space-y-2', role: 'status', 'aria-live': 'polite' });
    document.body.appendChild(host);
  }
  const color = kind === 'error' ? 'border-red-700 text-red-300' : kind === 'warn' ? 'border-yellow-700 text-yellow-300' : 'border-amber-400 text-gray-200';
  const t = feEl('div', { class: 'bg-gray-900 border ' + color + ' rounded px-3 py-2 text-xs shadow max-w-xs' }, msg);
  host.appendChild(t);
  setTimeout(() => { if (t.parentNode) t.parentNode.removeChild(t); }, 6000);
}

// ======================================================================
// Canonical JSON, UTF-8 and SHA-256 (pure, no crypto.subtle dependency)
// ======================================================================
//
// Canonical form, used for every hash in a case:
//   - object keys sorted by Unicode code point, at every depth
//   - no whitespace between tokens
//   - strings and numbers exactly as JSON.stringify writes them
//   - encoded as UTF-8
// The bytes of every pins/<id>.json and of manifest.json in an export ARE this
// form, so anyone can check a hash with sha256sum, without reimplementing it.

function feCmpCodePoint(a, b) {
  const A = Array.from(a), B = Array.from(b);
  const n = Math.min(A.length, B.length);
  for (let i = 0; i < n; i++) {
    const x = A[i].codePointAt(0), y = B[i].codePointAt(0);
    if (x !== y) return x - y;
  }
  return A.length - B.length;
}

function feCanonicalJson(v) {
  if (v === null || typeof v !== 'object') {
    if (typeof v === 'number' && !isFinite(v)) return 'null';
    if (v === undefined) return 'null';
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return '[' + v.map(x => (x === undefined ? 'null' : feCanonicalJson(x))).join(',') + ']';
  const keys = Object.keys(v).filter(k => v[k] !== undefined).sort(feCmpCodePoint);
  return '{' + keys.map(k => JSON.stringify(k) + ':' + feCanonicalJson(v[k])).join(',') + '}';
}

function feUtf8(str) {
  const out = [];
  for (const ch of String(str)) {
    let c = ch.codePointAt(0);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) {
      if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd;
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    } else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(out);
}

function feUtf8Decode(bytes) {
  let s = '', i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    let c;
    if (b < 0x80) { c = b; i += 1; }
    else if (b >= 0xc0 && b < 0xe0) { c = ((b & 31) << 6) | (bytes[i + 1] & 63); i += 2; }
    else if (b >= 0xe0 && b < 0xf0) { c = ((b & 15) << 12) | ((bytes[i + 1] & 63) << 6) | (bytes[i + 2] & 63); i += 3; }
    else { c = ((b & 7) << 18) | ((bytes[i + 1] & 63) << 12) | ((bytes[i + 2] & 63) << 6) | (bytes[i + 3] & 63); i += 4; }
    s += String.fromCodePoint(c > 0x10ffff ? 0xfffd : c);
  }
  return s;
}

const FE_K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function feSha256Hex(input) {
  const bytes = typeof input === 'string' ? feUtf8(input) : input;
  const len = bytes.length;
  const withPad = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(withPad);
  buf.set(bytes);
  buf[len] = 0x80;
  const bitLenHi = Math.floor(len / 0x20000000), bitLenLo = (len << 3) >>> 0;
  const dv = new DataView(buf.buffer);
  dv.setUint32(withPad - 8, bitLenHi);
  dv.setUint32(withPad - 4, bitLenLo);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
      h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < withPad; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + FE_K256[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => x.toString(16).padStart(8, '0')).join('');
}

// ======================================================================
// Limits and formats
// ======================================================================

const FE_CASE = {
  PIN_MAX: 2 * 1024 * 1024,
  CASE_MAX: 50 * 1024 * 1024,
  WARN_AT: 0.8,
  DB: 'falconeye-cases',
  STORE: 'cases',
  FORMAT: 'falconeye-case/1',
  IMPORT_MAX_FILE: 60 * 1024 * 1024,
  IMPORT_MAX_ENTRIES: 2000,
};

function feUtcIso(d) { return (d || new Date()).toISOString().replace(/\.\d{3}Z$/, 'Z'); }

function feManila(iso) {
  try {
    const d = new Date(iso);
    return new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Manila', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }).format(d).replace(',', '') + ' Asia/Manila';
  } catch (e) { return ''; }
}

function feBothTimes(iso) {
  if (!iso) return '';
  return iso.replace('T', ' ').replace('Z', ' UTC') + ' (' + feManila(iso) + ')';
}

function feBytes(n) {
  if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
  if (n >= 1024) return Math.round(n / 1024) + ' KB';
  return n + ' B';
}

// ======================================================================
// Tab wiring: which API response belongs to which tab, and where its cards are
// ======================================================================
//
// Every investigative tab is listed. A tab whose result is a map or a stream of
// UI state is pinned through its structured API data (Route Map: the analysed
// hop table JSON). "rerun: false" tabs cannot be replayed from the pin (an
// upload, a fresh traceroute, a one-time job, or generated output) and Refresh
// all pins says so instead of running them.

const FE_PIN_TABS = [
  { tab: 'counterparty', label: 'Counterparty Check', result: 'cp-result', api: [/^\/api\/counterparty\/check$/], rerun: true },
  { tab: 'domain', label: 'Domain', result: 'domain-result', api: [/^\/api\/domain\/lookup\//], rerun: true, refreshQuery: true },
  { tab: 'ip', label: 'IP Reputation', result: 'ip-result', api: [/^\/api\/ip\/lookup\//], rerun: true, refreshQuery: true },
  { tab: 'url', label: 'URL Expander', result: 'url-result', api: [/^\/api\/url\/expand/], rerun: true },
  { tab: 'scanner', label: 'Phishing', result: 'scan-result', api: [/^\/api\/scanner\/(scan|kit-report)/], rerun: true },
  { tab: 'email', label: 'Email Header', result: 'email-header-result', api: [/^\/api\/email-header\/(analyze|upload)/], rerun: true, llm: true },
  { tab: 'username', label: 'Username', result: 'username-result', api: [/^\/api\/username\/scan/], rerun: true },
  { tab: 'telegram', label: 'Telegram', result: 'telegram-result', api: [/^\/api\/telegram\/lookup/], rerun: true },
  { tab: 'breach', label: 'Breach Check', result: ['breach-email-result', 'breach-domain-result'], api: [/^\/api\/breach\/(email|domain|all)/], rerun: true },
  { tab: 'crypto', label: 'Crypto', result: 'crypto-result', api: [/^\/api\/crypto\/lookup\//], rerun: true },
  { tab: 'prospect', label: 'Company', result: 'prospect-result', api: [/^\/api\/prospect\//], rerun: true },
  { tab: 'ransomware', label: 'Ransomware Watch', result: ['rw-search-results'], api: [/^\/api\/ransomware\/search/], rerun: true },
  { tab: 'decoder', label: 'Script Decoder', result: 'decoder-result', api: [/^\/api\/script-decoder\/decode/], rerun: true, llm: true },
  { tab: 'dorks', label: 'Dork Gen', result: 'dork-result', api: [/^\/api\/dork-generator\/generate/], rerun: true, llm: true },
  { tab: 'qr', label: 'QR', result: 'qr-result', api: [/^\/api\/qr\/decode/], rerun: false, why: 'the image is not kept' },
  { tab: 'image', label: 'Image', result: 'image-result', api: [/^\/api\/image\/search/], rerun: false, why: 'the image is not kept' },
  { tab: 'routemap', label: 'Route Map', result: 'rm-result', api: [/^\/api\/routemap\/(analyze|trace|pending\/)/], rerun: false, why: 'a trace needs a new traceroute from you' },
  { tab: 'hunt', label: 'Phishing Hunt', result: 'hunt-result', api: [/^\/api\/hunt\/[A-Za-z0-9_-]+$/], rerun: false, why: 'a hunt is a one-time job' },
  { tab: 'attacksurface', label: 'Attack Surface', result: 'asm-result', api: [/^\/api\/asm\/scan\/[A-Za-z0-9_-]+$/], rerun: false, why: 'a scan needs a fresh verification' },
  { tab: 'sockpuppet', label: 'Sock Puppet Generator', result: 'sp-result', api: [/^\/api\/sockpuppet\/generate/], rerun: false, why: 'the output is generated, a re-run makes a different persona' },
];

function feTabConf(tab) { return FE_PIN_TABS.find(t => t.tab === tab) || null; }

function feTabForPath(path) {
  for (const t of FE_PIN_TABS) if (t.api.some(re => re.test(path))) return t;
  return null;
}

// ======================================================================
// Capture: the last API response each tab received, exactly as received
// ======================================================================

const FE_LAST = {};

(function feWrapFetch() {
  if (typeof window === 'undefined' || !window.fetch || window.__feFetchWrapped) return;
  window.__feFetchWrapped = true;
  const orig = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    const res = await orig(input, init);
    try {
      const url = typeof input === 'string' ? input : (input && input.url) || '';
      const u = new URL(url, window.location.origin);
      if (u.origin !== window.location.origin || !u.pathname.startsWith('/api/')) return res;
      const conf = feTabForPath(u.pathname);
      if (!conf || !res.ok) return res;
      const ctype = res.headers.get('content-type') || '';
      if (!ctype.includes('json')) return res;
      const method = ((init && init.method) || 'GET').toUpperCase();
      const body = init && typeof init.body === 'string' ? init.body : null;
      const clone = res.clone();
      clone.text().then(text => {
        if (text.length > FE_CASE.PIN_MAX) {
          FE_LAST[conf.tab] = { tooLarge: true, size: text.length, at: feUtcIso() };
          return;
        }
        FE_LAST[conf.tab] = {
          path: u.pathname + u.search, method, body,
          bodyKind: init && init.body && typeof init.body !== 'string' ? 'form' : (body ? 'json' : 'none'),
          text, at: feUtcIso(),
        };
        feRefreshPinBars(conf.tab);
      }).catch(() => {});
    } catch (e) { /* capture must never break the tab */ }
    return res;
  };
})();

const FE_QUERY_KEYS = ['input', 'domain', 'ip', 'url', 'address', 'q', 'query', 'keyword', 'username', 'email', 'target', 'goal', 'name'];

function feQueryFromRequest(rec) {
  if (!rec) return '';
  try {
    if (rec.body) {
      const b = JSON.parse(rec.body);
      if (b && typeof b === 'object') {
        if (typeof b.raw_header === 'string') return '(pasted header, ' + b.raw_header.split('\n').length + ' lines)';
        if (typeof b.code === 'string') return '(pasted script, ' + b.code.length + ' characters)';
        if (typeof b.trace_text === 'string') return '(pasted trace, ' + b.trace_text.split('\n').length + ' lines)';
        for (const k of FE_QUERY_KEYS) if (typeof b[k] === 'string' && b[k]) return b[k].slice(0, 300);
      }
    }
  } catch (e) { /* fall through */ }
  if (rec.bodyKind === 'form') return '(uploaded file)';
  const path = (rec.path || '').split('?')[0];
  const seg = path.split('/').filter(Boolean).pop() || '';
  try { return decodeURIComponent(seg).slice(0, 300); } catch (e) { return seg.slice(0, 300); }
}

// Sources the response itself names, plus the endpoint it came from.
function feSourcesFromResponse(data, rec) {
  const out = [];
  const add = s => { if (s && !out.includes(s)) out.push(String(s).slice(0, 120)); };
  const scan = v => {
    if (Array.isArray(v)) v.forEach(x => add(typeof x === 'string' ? x : (x && (x.label || x.name || x.source || x.key))));
    else if (v && typeof v === 'object') Object.keys(v).forEach(add);
  };
  if (data && typeof data === 'object') {
    for (const k of ['sources', 'data_sources', 'sources_queried', '_sources']) if (k in data) scan(data[k]);
    for (const k of ['reputation', 'result']) if (data[k] && typeof data[k] === 'object' && data[k].sources) scan(data[k].sources);
  }
  add('FalconEye ' + ((rec && rec.path) || '').split('?')[0]);
  return out.slice(0, 40);
}

// ======================================================================
// Storage: IndexedDB, every access guarded
// ======================================================================

let FE_DB_PROMISE = null;
let FE_STORAGE_ERROR = null;

function feDb() {
  if (FE_DB_PROMISE) return FE_DB_PROMISE;
  FE_DB_PROMISE = new Promise((resolve, reject) => {
    try {
      if (!window.indexedDB) throw new Error('IndexedDB is not available');
      const req = window.indexedDB.open(FE_CASE.DB, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(FE_CASE.STORE)) db.createObjectStore(FE_CASE.STORE, { keyPath: 'id' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('IndexedDB refused'));
      req.onblocked = () => reject(new Error('IndexedDB is blocked'));
    } catch (e) { reject(e); }
  }).catch(e => { FE_STORAGE_ERROR = e; FE_DB_PROMISE = null; throw e; });
  return FE_DB_PROMISE;
}

async function feTx(mode, fn) {
  const db = await feDb();
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(FE_CASE.STORE, mode);
      const store = tx.objectStore(FE_CASE.STORE);
      const out = fn(store);
      tx.oncomplete = () => resolve(out && out.result !== undefined ? out.result : out);
      tx.onerror = () => reject(tx.error || new Error('storage error'));
      tx.onabort = () => reject(tx.error || new Error('storage aborted (the browser may be out of space)'));
    } catch (e) { reject(e); }
  });
}

async function feListCases() {
  const db = await feDb();
  return new Promise((resolve, reject) => {
    try {
      const req = db.transaction(FE_CASE.STORE, 'readonly').objectStore(FE_CASE.STORE).getAll();
      req.onsuccess = () => resolve((req.result || []).sort((a, b) => (a.created < b.created ? 1 : -1)));
      req.onerror = () => reject(req.error);
    } catch (e) { reject(e); }
  });
}

async function feGetCase(id) {
  const db = await feDb();
  return new Promise((resolve, reject) => {
    try {
      const req = db.transaction(FE_CASE.STORE, 'readonly').objectStore(FE_CASE.STORE).get(id);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    } catch (e) { reject(e); }
  });
}

async function fePutCase(c) { return feTx('readwrite', s => s.put(c)); }
async function feDeleteCase(id) { return feTx('readwrite', s => s.delete(id)); }

function feActiveId(set) {
  try {
    if (set !== undefined) { if (set) localStorage.setItem('fe_case_active', set); else localStorage.removeItem('fe_case_active'); }
    return localStorage.getItem('fe_case_active');
  } catch (e) { return null; }
}

function feNewCaseObj(name) {
  const now = feUtcIso();
  const rand = Array.from({ length: 4 }, () => Math.floor(Math.random() * 0x10000).toString(16).padStart(4, '0')).join('');
  return { id: 'case-' + now.replace(/[^0-9]/g, '').slice(0, 14) + '-' + rand, name: name || ('Case ' + now.slice(0, 10)),
           created: now, notes: '', pins: [], timestamp: null, imported: null, summary: null,
           app_version: (typeof FE_CONFIG !== 'undefined' && FE_CONFIG.appVersion) || '' };
}

function feCaseSize(c) { return (c.pins || []).reduce((n, p) => n + (p.size_bytes || 0), 0); }

// ======================================================================
// Pins
// ======================================================================

function fePinBody(pin) {
  const copy = {};
  for (const k of Object.keys(pin)) if (k !== 'sha256' && k !== 'integrity') copy[k] = pin[k];
  return copy;
}

function fePinHash(pin) { return feSha256Hex(feCanonicalJson(fePinBody(pin))); }

function feNextPinId(c) {
  let n = 0;
  for (const p of c.pins || []) { const m = /^P(\d+)$/.exec(p.id); if (m) n = Math.max(n, +m[1]); }
  return 'P' + (n + 1);
}

function feBuildPin(c, conf, rec, card, extra) {
  let data;
  try { data = JSON.parse(rec.text); } catch (e) { data = rec.text; }
  const pin = {
    id: feNextPinId(c),
    tab: conf.tab,
    tab_label: conf.label,
    card: card || null,
    query: feQueryFromRequest(rec),
    request: { method: rec.method, path: rec.path, body: rec.body, body_kind: rec.bodyKind },
    response: data,
    sources: feSourcesFromResponse(data, rec),
    received_at: rec.at,
    pinned_at: feUtcIso(),
    app_version: (typeof FE_CONFIG !== 'undefined' && FE_CONFIG.appVersion) || '',
    version: 1,
    version_of: null,
  };
  Object.assign(pin, extra || {});
  const canon = feCanonicalJson(fePinBody(pin));
  pin.size_bytes = feUtf8(canon).length;
  pin.sha256 = feSha256Hex(feCanonicalJson(fePinBody(pin)));
  return pin;
}

async function feEnsureActiveCase() {
  const id = feActiveId();
  let c = id ? await feGetCase(id) : null;
  if (!c) {
    const all = await feListCases();
    c = all[0] || feNewCaseObj();
    if (!all.length) await fePutCase(c);
    feActiveId(c.id);
  }
  return c;
}

// Pinning makes no network request: it stores what the tab already received.
async function fePinTab(tab, card) {
  const conf = feTabConf(tab);
  const rec = FE_LAST[tab];
  if (!conf || !rec) { feToast('Nothing to pin yet: run a lookup in this tab first.', 'warn'); return; }
  if (rec.tooLarge) { feToast('This result is ' + feBytes(rec.size) + ', over the 2 MB limit for one pin, so it cannot be pinned.', 'error'); return; }
  let c;
  try { c = await feEnsureActiveCase(); } catch (e) { feToast('Browser storage is not available, so pins cannot be saved here. ' + (e && e.message ? e.message : ''), 'error'); return; }
  const pin = feBuildPin(c, conf, rec, card);
  if (pin.size_bytes > FE_CASE.PIN_MAX) { feToast('This pin would be ' + feBytes(pin.size_bytes) + ', over the 2 MB limit.', 'error'); return; }
  const used = feCaseSize(c);
  if (used + pin.size_bytes > FE_CASE.CASE_MAX) {
    feToast('Pin refused: this case would reach ' + feBytes(used + pin.size_bytes) + ', over the 50 MB limit. Export the case and start a new one.', 'error');
    return;
  }
  c.pins.push(pin);
  try { await fePutCase(c); } catch (e) { feToast('The browser refused to save the pin: ' + (e && e.message ? e.message : 'storage error'), 'error'); return; }
  const pct = (used + pin.size_bytes) / FE_CASE.CASE_MAX;
  feToast('Pinned as ' + pin.id + ' to "' + c.name + '".' + (pct >= FE_CASE.WARN_AT ? ' The case is at ' + Math.round(pct * 100) + ' percent of its 50 MB limit.' : ''), pct >= FE_CASE.WARN_AT ? 'warn' : null);
  if (typeof feRenderCaseTab === 'function' && document.getElementById('tab-casefile') && !document.getElementById('tab-casefile').classList.contains('hidden')) feRenderCaseTab();
}

// ======================================================================
// Pin controls in every other tab
// ======================================================================

function feCardTitle(card) {
  const h = card.querySelector('h3, h4, strong, .brand-badge');
  return h ? (h.textContent || '').trim().slice(0, 80) : null;
}

function fePinButton(tab, card) {
  const b = feBtn('\u{1F4CC} Pin to case', FE_SMALL_BTN, () => fePinTab(tab, card ? feCardTitle(card) : null),
    'Store this result, its sources and a SHA-256 in a case in this browser. No network request.');
  b.setAttribute('data-fe-pin', '1');
  return b;
}

function feDecorateContainer(conf, el) {
  if (!el || el.__feBusy) return;
  el.__feBusy = true;
  try {
    const hasContent = Array.from(el.children).some(ch => !ch.hasAttribute('data-fe-pin-bar'));
    let bar = Array.from(el.children).find(ch => ch.hasAttribute('data-fe-pin-bar'));
    if (!hasContent || !FE_LAST[conf.tab]) { if (bar) el.removeChild(bar); return; }
    if (!bar) {
      bar = feEl('div', { 'data-fe-pin-bar': '1', class: 'flex justify-end' }, fePinButton(conf.tab, null));
      el.insertBefore(bar, el.firstChild);
    }
    for (const card of Array.from(el.children)) {
      if (card === bar || card.hasAttribute('data-fe-pin-bar')) continue;
      // a notice inside a result (for example the Route Map database note) is not a result card
      if (card.hasAttribute('data-fe-no-pin')) continue;
      const cls = card.className || '';
      if (typeof cls !== 'string' || !/\brounded\b/.test(cls) || !/(bg-gray-900|border)/.test(cls)) continue;
      if (card.querySelector(':scope > [data-fe-card-pin]')) continue;
      const row = feEl('div', { 'data-fe-card-pin': '1', class: 'flex justify-end mt-3' }, fePinButton(conf.tab, card));
      card.appendChild(row);
    }
  } finally { el.__feBusy = false; }
}

function feRefreshPinBars(tab) {
  const conf = feTabConf(tab);
  if (!conf || tab === 'counterparty') return;
  const ids = Array.isArray(conf.result) ? conf.result : [conf.result];
  ids.forEach(id => feDecorateContainer(conf, document.getElementById(id)));
}

let FE_PIN_WIRED = false;
function feWirePinControls() {
  if (FE_PIN_WIRED || typeof MutationObserver === 'undefined') return;
  FE_PIN_WIRED = true;
  for (const conf of FE_PIN_TABS) {
    if (conf.tab === 'counterparty') continue;
    const ids = Array.isArray(conf.result) ? conf.result : [conf.result];
    for (const id of ids) {
      const el = document.getElementById(id);
      if (!el) continue;
      new MutationObserver(() => feDecorateContainer(conf, el)).observe(el, { childList: true });
    }
  }
}

// ======================================================================
// Entities and the pivot graph
// ======================================================================

const FE_RE_DOMAIN = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;
const FE_RE_IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const FE_RE_IPV6 = /^(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}$/i;
const FE_RE_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FE_RE_EMAIL = /^[^\s@]{1,64}@([a-z0-9.-]+\.[a-z]{2,24})$/i;
const FE_RE_HEXFP = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const FE_NOT_DOMAINS = /\.(js|css|png|jpe?g|gif|svg|json|html?|php|aspx?|txt|pdf|zip|exe|ico|woff2?)$/i;
// Hosts that appear in raw evidence because FalconEye or a registry used them
// (archive requests, RDAP links, schema URLs). They are tooling, not entities of
// the case, so they never become nodes.
const FE_NOISE_HOST = /(^|\.)(archive\.org|icann\.org|iana\.org|schema\.org|w3\.org|ripe\.net|arin\.net|apnic\.net|lacnic\.net|afrinic\.net|microsoftonline\.com|urlscan\.io|crt\.sh|certspotter\.com|ietf\.org|example\.com)$|^rdap\.|^whois\./i;
const FE_MAX_URL_NODES = 12;

function feEntitiesFromValue(v, key, out) {
  const k = String(key || '').toLowerCase();
  if (typeof v === 'number') {
    if (/(^|_)asn$|asn_number|origin_as/.test(k) && v > 0 && v < 4294967296) out.push(['asn', 'AS' + v]);
    return;
  }
  if (typeof v !== 'string') return;
  const s = v.trim();
  if (!s || s.length > 2048) return;
  let m;
  if (FE_RE_IPV4.test(s) || FE_RE_IPV6.test(s)) { out.push(['ip', s.toLowerCase()]); return; }
  if ((m = FE_RE_EMAIL.exec(s))) { out.push(['email domain', m[1].toLowerCase()]); return; }
  if (/tenant/.test(k) && FE_RE_GUID.test(s)) { out.push(['tenant', s.toLowerCase()]); return; }
  if (/(fingerprint|sha256|sha1)/.test(k) && FE_RE_HEXFP.test(s)) { out.push(['cert', s.toLowerCase()]); return; }
  if (/^AS\d{1,10}$/i.test(s) && /asn/.test(k)) { out.push(['asn', s.toUpperCase()]); return; }
  if (/(^|_)asn$/.test(k) && /^\d{1,10}$/.test(s)) { out.push(['asn', 'AS' + s]); return; }
  if (/^https?:\/\//i.test(s)) {
    const host = ((/^https?:\/\/(?:[^@\/?#]*@)?([^\/:?#]+)/i.exec(s) || [])[1] || '').toLowerCase();
    if (FE_NOISE_HOST.test(host)) return;
    out.push(['url', s.slice(0, 300)]);
    if (FE_RE_DOMAIN.test(host)) out.push(['domain', host.replace(/^www\./, '')]);
    return;
  }
  if (FE_RE_DOMAIN.test(s) && !FE_NOT_DOMAINS.test(s) && !/^\d+(\.\d+)+$/.test(s) && !FE_NOISE_HOST.test(s.toLowerCase())) out.push(['domain', s.toLowerCase().replace(/^www\./, '')]);
}

function feWalk(v, key, out, depth) {
  if (depth > 12 || out.length > 4000) return;
  if (Array.isArray(v)) { for (const x of v.slice(0, 500)) feWalk(x, key, out, depth + 1); return; }
  if (v && typeof v === 'object') { for (const [k, x] of Object.entries(v)) feWalk(x, k, out, depth + 1); return; }
  feEntitiesFromValue(v, key, out);
}

// Entities from pins. Email addresses contribute their domain only: the local
// part is never extracted, never shown and never becomes a node.
function feExtractEntities(pins) {
  const nodes = new Map();
  const links = new Map();
  const node = (kind, value) => {
    const id = kind + ':' + value;
    if (!nodes.has(id)) nodes.set(id, { id, kind, value, pins: new Set() });
    return nodes.get(id);
  };
  for (const p of pins) {
    const found = [];
    feWalk(p.response, '', found, 0);
    const q = [];
    feEntitiesFromValue(p.query, 'query', q);
    const primary = q[0] ? node(q[0][0], q[0][1]) : null;
    if (primary) primary.pins.add(p.id);
    const seen = new Set();
    for (const [kind, value] of found) {
      const n = node(kind, value);
      n.pins.add(p.id);
      if (primary && n !== primary && !seen.has(n.id)) {
        seen.add(n.id);
        const lid = primary.id + '|' + n.id;
        if (!links.has(lid)) links.set(lid, { source: primary.id, target: n.id });
      }
    }
  }
  const order = { domain: 0, 'email domain': 1, ip: 2, asn: 3, tenant: 4, cert: 5, url: 6 };
  let list = Array.from(nodes.values()).sort((a, b) => (b.pins.size - a.pins.size) || (order[a.kind] - order[b.kind]));
  let urls = 0;
  list = list.filter(n => n.kind !== 'url' || ++urls <= FE_MAX_URL_NODES).slice(0, 150);
  const keep = new Set(list.map(n => n.id));
  return {
    nodes: list.map(n => ({ id: n.id, kind: n.kind, value: n.value, pins: Array.from(n.pins).sort() })),
    links: Array.from(links.values()).filter(l => keep.has(l.source) && keep.has(l.target)),
  };
}

// Tabs that take an entity as input. The graph only prefills; it never runs a
// lookup, because a lookup costs rate limit.
const FE_OPEN_IN = {
  domain: [['counterparty', 'Counterparty Check', 'cp-input'], ['domain', 'Domain', 'domain-input'], ['hunt', 'Phishing Hunt', 'hunt-legit']],
  'email domain': [['counterparty', 'Counterparty Check', 'cp-input'], ['domain', 'Domain', 'domain-input']],
  ip: [['ip', 'IP Reputation', 'ip-input']],
  url: [['url', 'URL Expander', 'url-input']],
  asn: [], tenant: [], cert: [],
};

function feOpenIn(tab, inputId, value) {
  const input = document.getElementById(inputId);
  if (input) input.value = value;
  if (tab === 'hunt') {
    const kw = document.getElementById('hunt-keyword');
    if (kw && !kw.value) kw.value = String(value).split('.')[0];
  }
  window.location.hash = '#' + tab;
}

// Where to put a node's popover: never over the node or its label. Tries below,
// above, left and right, inside the graph's bounds. Pure, unit tested.
function fePlacePopover(node, label, pop, bounds, gap) {
  gap = gap == null ? 8 : gap;
  const avoid = {
    x1: Math.min(node.x - node.r, label.x), y1: Math.min(node.y - node.r, label.y),
    x2: Math.max(node.x + node.r, label.x + label.w), y2: Math.max(node.y + node.r, label.y + label.h),
  };
  const clampX = x => Math.max(0, Math.min(x, bounds.w - pop.w));
  const clampY = y => Math.max(0, Math.min(y, bounds.h - pop.h));
  const tries = [
    { x: clampX(avoid.x1), y: avoid.y2 + gap },
    { x: clampX(avoid.x1), y: avoid.y1 - gap - pop.h },
    { x: avoid.x1 - gap - pop.w, y: clampY(avoid.y1) },
    { x: avoid.x2 + gap, y: clampY(avoid.y1) },
  ];
  const fits = t => t.x >= 0 && t.y >= 0 && t.x + pop.w <= bounds.w && t.y + pop.h <= bounds.h;
  const overlaps = t => !(t.x + pop.w <= avoid.x1 || t.x >= avoid.x2 || t.y + pop.h <= avoid.y1 || t.y >= avoid.y2);
  for (const t of tries) if (fits(t) && !overlaps(t)) return { x: t.x, y: t.y, side: ['below', 'above', 'left', 'right'][tries.indexOf(t)] };
  // Nothing fits inside: go below the avoided box and let the container grow.
  return { x: clampX(avoid.x1), y: avoid.y2 + gap, side: 'below', overflow: true };
}

// Graph layout, after the force simulation (v3.40.1). Every node is a box: its
// circle plus, when labelled, its label to the right. Boxes are placed in
// order of importance; a box that overlaps one already placed is moved to the
// nearest free spot inside the margin, and if there is none it goes to a new
// row below, growing the graph. So no node or label ever overlaps another,
// including on the bottom row. Pure, unit tested in tests/js/casefile_harness.js.
const FE_GRAPH_MARGIN = 14;
const FE_LABEL_CHAR_W = 6.2;

function feLabelWidth(text) { return text ? Math.ceil(String(text).length * FE_LABEL_CHAR_W) + 14 : 0; }

function feNodeBox(n) {
  return { x1: n.x - n.r - 2, y1: n.y - Math.max(n.r, 7) - 2,
           x2: n.x + n.r + 2 + (n.label ? feLabelWidth(n.label) : 0), y2: n.y + Math.max(n.r, 7) + 2 };
}

function feBoxesOverlap(a, b) { return !(a.x2 <= b.x1 || a.x1 >= b.x2 || a.y2 <= b.y1 || a.y1 >= b.y2); }

function feLayoutNoOverlap(nodes, W, H) {
  const M = FE_GRAPH_MARGIN, placed = [];
  let height = H;
  const fits = n => { const b = feNodeBox(n); return b.x1 >= 0 && b.x2 <= W && b.y1 >= 0 && b.y2 <= height && !placed.some(p => feBoxesOverlap(b, p)); };
  for (const n of nodes) {
    const w = feNodeBox(n).x2 - feNodeBox(n).x1;
    n.x = Math.max(M + n.r, Math.min(W - M - (w - n.r), n.x));
    n.y = Math.max(M + n.r, Math.min(height - M - n.r, n.y));
    if (!fits(n)) {
      const ox = n.x, oy = n.y;
      let found = false;
      for (let rad = 8; rad <= 260 && !found; rad += 8) {
        for (let a = 0; a < 16 && !found; a++) {
          n.x = ox + Math.cos(a * Math.PI / 8) * rad;
          n.y = oy + Math.sin(a * Math.PI / 8) * rad;
          found = fits(n);
        }
      }
      if (!found) {
        // A new row below everything placed so far.
        const bottom = placed.reduce((m, p) => Math.max(m, p.y2), 0);
        n.x = M + n.r; n.y = bottom + Math.max(n.r, 7) + 6;
        while (!fits(n)) {
          n.x += 12;
          if (feNodeBox(n).x2 > W) { n.x = M + n.r; n.y += 18; }
          if (n.y + Math.max(n.r, 7) + 2 > height) height = n.y + Math.max(n.r, 7) + M;
        }
      }
    }
    placed.push(feNodeBox(n));
  }
  return height;
}

const FE_KIND_COLOR = { domain: '--am400', 'email domain': '--rd400', ip: '--bl400', asn: '--pu400', tenant: '--gn400', cert: '--or300', url: '--g500' };

function feRenderGraph(host, pins) {
  feClear(host);
  const g = feExtractEntities(pins);
  if (!g.nodes.length) { host.appendChild(feEl('p', { class: 'text-xs text-gray-500' }, 'No domains, IPs, ASNs, tenant IDs, certificate fingerprints, email domains or URLs found in the pins yet.')); return; }
  if (typeof d3 === 'undefined') { host.appendChild(feEl('p', { class: 'text-xs text-gray-500' }, 'The graph library did not load.')); return; }
  const W = Math.max(320, Math.round((host.getBoundingClientRect && host.getBoundingClientRect().width) || host.clientWidth || 640)), H = 380;
  // Label only the busiest nodes (and every node that was a pin's query); the
  // rest show their value in the popover. Keeps the picture readable.
  const labelled = new Set(g.nodes.slice(0, 24).map(n => n.id));
  const wrap = feEl('div', { class: 'relative', style: 'min-height:' + H + 'px' });
  host.appendChild(wrap);
  const nodes = g.nodes.map(n => Object.assign({}, n));
  const links = g.links.map(l => Object.assign({}, l));
  const sim = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(links).id(d => d.id).distance(70))
    .force('charge', d3.forceManyBody().strength(-160))
    .force('center', d3.forceCenter(W / 2, H / 2))
    .force('collide', d3.forceCollide(18))
    .stop();
  for (let i = 0; i < 260; i++) sim.tick();
  nodes.forEach(n => {
    n.r = 5 + Math.min(6, n.pins.length * 1.5);
    n.label = labelled.has(n.id) ? (n.value.length > 30 ? n.value.slice(0, 29) + '...' : n.value) : '';
  });
  const order = nodes.slice().sort((a, b) => (b.label ? 1 : 0) - (a.label ? 1 : 0) || b.pins.length - a.pins.length);
  const GH = feLayoutNoOverlap(order, W, H);
  wrap.style.minHeight = GH + 'px';
  const svg = d3.select(wrap).append('svg').attr('viewBox', '0 0 ' + W + ' ' + GH).attr('width', '100%').attr('height', GH)
    .attr('class', 'bg-gray-950 border border-gray-800 rounded').attr('role', 'img').attr('aria-label', 'Pivot graph of entities found in the pins');
  svg.append('g').selectAll('line').data(links).enter().append('line')
    .attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y)
    .attr('stroke', 'rgb(var(--g700))').attr('stroke-width', 1.2);
  const ng = svg.append('g').selectAll('g').data(nodes).enter().append('g').attr('class', 'fe-node').style('cursor', 'pointer')
    .attr('tabindex', 0).attr('role', 'button');
  ng.append('circle').attr('cx', d => d.x).attr('cy', d => d.y).attr('r', d => d.r)
    .attr('fill', d => 'rgb(var(' + (FE_KIND_COLOR[d.kind] || '--g500') + '))').attr('stroke', 'rgb(var(--g950))');
  ng.append('title').text(d => d.kind + ': ' + d.value);
  ng.filter(d => !!d.label).append('text').attr('x', d => d.x + d.r + 6).attr('y', d => d.y + 4).attr('font-size', 10).attr('fill', 'rgb(var(--g400))')
    .text(d => d.label);
  let pop = null;
  const close = () => { if (pop && pop.parentNode) pop.parentNode.removeChild(pop); pop = null; };
  const open = (ev, d) => {
    close();
    const targets = FE_OPEN_IN[d.kind] || [];
    pop = feEl('div', { class: 'absolute bg-gray-900 border border-amber-400 rounded p-2 text-xs shadow-lg z-10', style: 'width:230px' },
      feEl('p', { class: 'text-white font-bold mb-1 break-all' }, d.value),
      feEl('p', { class: 'text-gray-500 mb-1' }, d.kind + ', from ' + d.pins.join(', ')),
      targets.length ? targets.map(([tab, label, input]) => feOn(feEl('button', { type: 'button', class: 'block text-amber-400 hover:underline text-left' }, 'Open in ' + label + ' →'), 'click', () => feOpenIn(tab, input, d.value)))
        : feEl('p', { class: 'text-gray-500' }, 'No tab takes this as input.'),
      feEl('p', { class: 'text-[10px] text-gray-600 mt-1' }, 'Opens the tab with the input filled in. You start the lookup.'),
      feOn(feEl('button', { type: 'button', class: 'absolute top-1 right-2 text-gray-500 hover:text-amber-400', 'aria-label': 'Close' }, '×'), 'click', close));
    wrap.appendChild(pop);
    const sx = (wrap.clientWidth || W) / W;
    const textEl = ev.currentTarget.querySelector('text');
    let lw = 0;
    try { lw = textEl ? textEl.getComputedTextLength() : 0; } catch (e) { lw = 120; }
    const r = 5 + Math.min(6, d.pins.length * 1.5);
    const place = fePlacePopover({ x: d.x * sx, y: d.y, r: r * sx }, { x: (d.x + d.r + 6) * sx, y: d.y - 8, w: lw * sx, h: 14 },
      { w: 230, h: pop.offsetHeight || 120 }, { w: wrap.clientWidth || W, h: GH });
    pop.style.left = place.x + 'px';
    pop.style.top = place.y + 'px';
    if (place.overflow) wrap.style.minHeight = (place.y + (pop.offsetHeight || 120) + 8) + 'px';
  };
  ng.on('click', function (ev, d) { open(ev, d); });
  ng.on('keydown', function (ev, d) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(ev, d); } });
  host.appendChild(feEl('p', { class: 'text-[11px] text-gray-600 mt-2' }, nodes.length + ' entities from ' + pins.length + ' pins. The busiest ' + Math.min(24, nodes.length) + ' are labelled; select any node for its value. Email local parts are never extracted, and archive, registry and lookup-service links are left out.'));
}

// ======================================================================
// Manifest and time-stamp
// ======================================================================

function feManifest(c) {
  return {
    format: FE_CASE.FORMAT,
    case: { id: c.id, name: c.name, created: c.created, notes_sha256: feSha256Hex(c.notes || '') },
    pins: (c.pins || []).map(p => ({ id: p.id, tab: p.tab, pinned_at: p.pinned_at, sha256: p.sha256 })),
    app_version: (typeof FE_CONFIG !== 'undefined' && FE_CONFIG.appVersion) || c.app_version || '',
  };
}

function feManifestText(c) { return feCanonicalJson(feManifest(c)); }
function feManifestHash(c) { return feSha256Hex(feManifestText(c)); }

async function feTimestampCase(c, statusEl) {
  const text = feManifestText(c);
  const hash = feSha256Hex(text);
  if (statusEl) { feClear(statusEl); statusEl.appendChild(feEl('p', { class: 'text-xs text-gray-400' }, 'Requesting a time-stamp for manifest ' + hash.slice(0, 8) + '...' + hash.slice(-4) + '. Only this hash is sent.')); }
  let res, data;
  try {
    res = await fetch('/api/case/timestamp', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ manifest_sha256: hash }) });
    data = await res.json();
  } catch (e) { data = { detail: 'The server did not answer.' }; res = { ok: false }; }
  if (!res.ok) {
    c.timestamp_error = { at: feUtcIso(), detail: String((data && data.detail) || 'The time-stamp failed.') };
    await fePutCase(c);
    return false;
  }
  // The server returns a token only after verifying its imprint, nonce,
  // signature and chain. Check the imprint here too before keeping it.
  if (data.verified !== true || data.imprint_sha256 !== hash || data.manifest_sha256 !== hash) {
    c.timestamp_error = { at: feUtcIso(), detail: 'The token did not match this manifest, so it was not kept.' };
    await fePutCase(c);
    return false;
  }
  c.timestamp = { manifest_sha256: hash, manifest_json: text, tsr_base64: data.tsr_base64, tsq_base64: data.tsq_base64,
                  gen_time: data.gen_time, serial: data.serial, policy: data.policy, tsa_url: data.tsa_url,
                  tsa_subject: data.tsa_subject, verified_by_server: true, verified_at: feUtcIso() };
  c.timestamp_error = null;
  await fePutCase(c);
  return true;
}

// ======================================================================
// Export (.fecase)
// ======================================================================

function feB64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function feVerifyText(c) {
  const lines = [
    'FalconEye case file: how to verify it offline',
    '==============================================',
    '',
    'Case: ' + c.name,
    'Exported: ' + feUtcIso(),
    '',
    'Every hash in this file is SHA-256 over the exact bytes of a file in this',
    'archive. Nothing needs to be re-serialised: the files ARE the canonical form.',
    '',
    '1. Recompute every pin hash and compare with manifest.json',
    '',
    '   Linux:  sha256sum pins/*.json',
    '   macOS:  shasum -a 256 pins/*.json',
    '',
    '   Each value must equal the "sha256" of the same pin id in manifest.json.',
    '',
    '2. Recompute the manifest hash',
    '',
    '   sha256sum manifest.json        (macOS: shasum -a 256 manifest.json)',
    '',
    '   It must equal the first field of manifest.sha256.',
    '',
  ];
  if (c.timestamp) {
    lines.push(
      '3. Verify the RFC 3161 time-stamp token',
      '',
      '   The token in timestamp/ covers timestamp/manifest.json, the manifest as it',
      '   was when the case was time-stamped (' + c.timestamp.gen_time + ').',
      '',
      '   Show the token:',
      '     openssl ts -reply -in timestamp/manifest.tsr -text',
      '',
      '   Verify it against the manifest file it covers:',
      '     openssl ts -verify -data timestamp/manifest.json -in timestamp/manifest.tsr \\',
      '       -CAfile cacert.pem -untrusted tsa.crt',
      '',
      '   Verify it against the original request (also checks the nonce):',
      '     openssl ts -verify -queryfile timestamp/manifest.tsq -in timestamp/manifest.tsr \\',
      '       -CAfile cacert.pem -untrusted tsa.crt',
      '',
      '   Both must print "Verification: OK". cacert.pem and tsa.crt are the',
      '   authority\'s certificates (' + (c.timestamp.tsa_url || '') + ').',
      '',
      '   If timestamp/manifest.json differs from manifest.json, pins were added or',
      '   changed after the time-stamp; those pins are not covered by it.',
      '',
    );
  } else {
    lines.push('3. Time-stamp: this case was not time-stamped.', '');
  }
  lines.push(
    'Canonical JSON used for every hash:',
    '  object keys sorted by Unicode code point at every depth, no whitespace between',
    '  tokens, strings and numbers as JavaScript JSON.stringify writes them, UTF-8.',
    '  A pin\'s hash covers every field of the pin except "sha256" itself.',
    '',
  );
  return lines.join('\n');
}

async function feExportCase(c) {
  if (typeof JSZip === 'undefined') { feToast('The zip library did not load, so the case cannot be exported.', 'error'); return; }
  const zip = new JSZip();
  const manifestText = feManifestText(c);
  const manifestHash = feSha256Hex(manifestText);
  zip.file('manifest.json', manifestText);
  zip.file('manifest.sha256', manifestHash + '  manifest.json\n');
  for (const p of c.pins) zip.file('pins/' + p.id + '.json', feCanonicalJson(fePinBody(p)));
  const caseJson = { format: FE_CASE.FORMAT, id: c.id, name: c.name, created: c.created, notes: c.notes || '',
                     app_version: c.app_version || '', exported_at: feUtcIso(), manifest_sha256: manifestHash,
                     timestamp: c.timestamp ? { manifest_sha256: c.timestamp.manifest_sha256, gen_time: c.timestamp.gen_time,
                       serial: c.timestamp.serial, policy: c.timestamp.policy, tsa_url: c.timestamp.tsa_url } : null };
  zip.file('case.json', JSON.stringify(caseJson, null, 2));
  if (c.timestamp) {
    zip.file('timestamp/manifest.json', c.timestamp.manifest_json);
    zip.file('timestamp/manifest.tsr', feB64ToBytes(c.timestamp.tsr_base64));
    if (c.timestamp.tsq_base64) zip.file('timestamp/manifest.tsq', feB64ToBytes(c.timestamp.tsq_base64));
  }
  try {
    const certs = await (await fetch('/api/case/tsa-certs')).json();
    zip.file('cacert.pem', certs.cacert_pem);
    zip.file('tsa.crt', certs.tsa_crt_pem);
  } catch (e) { /* certificates are optional when not time-stamped */ }
  zip.file('VERIFY.txt', feVerifyText(c));
  const blob = await zip.generateAsync({ type: 'blob', compression: 'DEFLATE' });
  const a = feEl('a', { href: '#', download: 'falconeye-' + feCaseFileName(c.name) + '-' + feUtcIso().slice(0, 10) + '.fecase' });
  a.href = URL.createObjectURL(blob);
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.parentNode && a.parentNode.removeChild(a); }, 2000);
}

function feCaseFileName(s) {
  return String(s || 'case').replace(/[^A-Za-z0-9_-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'case';
}

// ======================================================================
// Import: untrusted input
// ======================================================================

const FE_ALLOWED_FILES = /^(case\.json|manifest\.json|manifest\.sha256|VERIFY\.txt|cacert\.pem|tsa\.crt|timestamp\/manifest\.(json|tsr|tsq)|pins\/P\d{1,4}\.json)$/;
const FE_PIN_KEYS = ['id', 'tab', 'tab_label', 'card', 'query', 'request', 'response', 'sources', 'received_at', 'pinned_at', 'app_version', 'version', 'version_of', 'size_bytes'];
const FE_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const FE_HEX64 = /^[0-9a-f]{64}$/;

function feStr(v, max) { return typeof v === 'string' && v.length <= max; }
function feOptStr(v, max) { return v === null || feStr(v, max); }

// Strict schema checks. Returns an error string, or null when valid.
function feValidateCaseJson(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return 'case.json is not an object';
  const allowed = ['format', 'id', 'name', 'created', 'notes', 'app_version', 'exported_at', 'manifest_sha256', 'timestamp'];
  for (const k of Object.keys(o)) if (!allowed.includes(k)) return 'case.json has an unknown field "' + k.slice(0, 40) + '"';
  if (o.format !== FE_CASE.FORMAT) return 'case.json is not a ' + FE_CASE.FORMAT + ' file';
  if (!feStr(o.id, 80) || !feStr(o.name, 200) || !FE_ISO.test(String(o.created))) return 'case.json is missing its id, name or created time';
  if (!feStr(o.notes || '', 20000)) return 'case.json notes are too long';
  if (o.timestamp !== null && o.timestamp !== undefined) {
    const t = o.timestamp;
    if (typeof t !== 'object' || !FE_HEX64.test(String(t.manifest_sha256))) return 'case.json timestamp is malformed';
  }
  return null;
}

function feValidateManifest(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return 'manifest.json is not an object';
  for (const k of Object.keys(o)) if (!['format', 'case', 'pins', 'app_version'].includes(k)) return 'manifest.json has an unknown field "' + k.slice(0, 40) + '"';
  if (o.format !== FE_CASE.FORMAT) return 'manifest.json has the wrong format';
  if (!Array.isArray(o.pins)) return 'manifest.json is missing the field "pins"';
  if (o.pins.length > 5000) return 'manifest.json lists too many pins';
  for (const p of o.pins) {
    if (!p || typeof p !== 'object' || !/^P\d{1,4}$/.test(String(p.id)) || !FE_HEX64.test(String(p.sha256)) || !feStr(p.tab, 40) || !FE_ISO.test(String(p.pinned_at))) return 'manifest.json has a malformed pin entry';
  }
  const ids = o.pins.map(p => p.id);
  if (new Set(ids).size !== ids.length) return 'manifest.json lists a pin id twice';
  return null;
}

function feValidatePin(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return 'not an object';
  for (const k of Object.keys(o)) if (!FE_PIN_KEYS.includes(k)) return 'unknown field "' + k.slice(0, 40) + '"';
  if (!/^P\d{1,4}$/.test(String(o.id)) || !feStr(o.tab, 40) || !FE_ISO.test(String(o.pinned_at))) return 'missing id, tab or time';
  if (!feOptStr(o.card, 200) || !feStr(o.query || '', 4000) || !feOptStr(o.tab_label || null, 80)) return 'a text field is too long';
  if (o.sources !== undefined && (!Array.isArray(o.sources) || o.sources.some(s => !feStr(s, 200)))) return 'sources is malformed';
  if (o.request !== undefined && (typeof o.request !== 'object' || o.request === null || Array.isArray(o.request))) return 'request is malformed';
  return null;
}

// Parse a .fecase archive. Every value is treated as text; nothing is evaluated.
// Returns { ok, error, caseObj, report }.
async function feImportArchive(fileBytes) {
  if (typeof JSZip === 'undefined') return { ok: false, error: 'The zip library did not load.' };
  if (fileBytes.length > FE_CASE.IMPORT_MAX_FILE) return { ok: false, error: 'The file is over 60 MB.' };
  let zip;
  try { zip = await JSZip.loadAsync(fileBytes); } catch (e) { return { ok: false, error: 'Not a valid .fecase file (not a zip archive).' }; }
  const names = Object.keys(zip.files).filter(n => !zip.files[n].dir);
  if (names.length > FE_CASE.IMPORT_MAX_ENTRIES) return { ok: false, error: 'The archive has too many files.' };
  for (const n of names) {
    if (!FE_ALLOWED_FILES.test(n)) return { ok: false, error: 'Not a valid .fecase file: unexpected file "' + n.slice(0, 80) + '". Nothing was imported.' };
    const declared = zip.files[n]._data && zip.files[n]._data.uncompressedSize;
    if (typeof declared === 'number' && declared > FE_CASE.PIN_MAX * 2 + 1024 * 1024) return { ok: false, error: 'A file in the archive is too large.' };
  }
  const readText = async n => (zip.files[n] ? feUtf8Decode(await zip.files[n].async('uint8array')) : null);
  const readBytes = async n => (zip.files[n] ? await zip.files[n].async('uint8array') : null);
  let total = 0;
  const bump = n => { total += n; if (total > FE_CASE.CASE_MAX + 4 * 1024 * 1024) throw new Error('too large'); };
  try {
    const caseText = await readText('case.json');
    const manText = await readText('manifest.json');
    if (caseText == null || manText == null) return { ok: false, error: 'Not a valid .fecase file: case.json or manifest.json is missing. Nothing was imported.' };
    bump(caseText.length + manText.length);
    let caseObj, man;
    try { caseObj = JSON.parse(caseText); man = JSON.parse(manText); } catch (e) { return { ok: false, error: 'Not a valid .fecase file: case.json or manifest.json is not JSON. Nothing was imported.' }; }
    let err = feValidateCaseJson(caseObj) || feValidateManifest(man);
    if (err) return { ok: false, error: 'Not a valid .fecase file: ' + err + '. Nothing was imported.' };
    const manHash = feSha256Hex(feUtf8(manText));
    const shaFile = await readText('manifest.sha256');
    const report = { manifest_sha256: manHash, manifest_hash_file_matches: !!(shaFile && shaFile.trim().split(/\s+/)[0] === manHash),
                     manifest_canonical: feCanonicalJson(man) === manText, pins: {}, timestamp: null };
    const pins = [];
    for (const entry of man.pins) {
      const bytes = await readBytes('pins/' + entry.id + '.json');
      if (!bytes) { report.pins[entry.id] = 'missing'; continue; }
      bump(bytes.length);
      const actual = feSha256Hex(bytes);
      let pin;
      try { pin = JSON.parse(feUtf8Decode(bytes)); } catch (e) { report.pins[entry.id] = 'mismatch'; continue; }
      const perr = feValidatePin(pin);
      if (perr || pin.id !== entry.id) { report.pins[entry.id] = 'mismatch'; continue; }
      report.pins[entry.id] = actual === entry.sha256 ? 'verified' : 'mismatch';
      pin.sha256 = entry.sha256;
      pin.integrity = report.pins[entry.id];
      pins.push(pin);
    }
    for (const n of names) {
      const m = /^pins\/(P\d+)\.json$/.exec(n);
      if (m && !(m[1] in report.pins)) report.pins[m[1]] = 'unlisted';
    }
    const tsr = await readBytes('timestamp/manifest.tsr');
    const tsMan = await readText('timestamp/manifest.json');
    if (tsr && tsMan) {
      const stampedHash = feSha256Hex(feUtf8(tsMan));
      report.timestamp = { manifest_sha256: stampedHash, covers_current_manifest: stampedHash === manHash, server: null };
      let b64 = '';
      for (let i = 0; i < tsr.length; i++) b64 += String.fromCharCode(tsr[i]);
      report.timestamp.tsr_base64 = btoa(b64);
      report.timestamp.manifest_json = tsMan;
    }
    const imported = feNewCaseObj(String(caseObj.name).slice(0, 180) + ' (imported)');
    imported.notes = String(caseObj.notes || '');
    imported.created = caseObj.created;
    imported.pins = pins;
    imported.imported = { at: feUtcIso(), report };
    imported.app_version = String(caseObj.app_version || '').slice(0, 20);
    return { ok: true, caseObj: imported, report };
  } catch (e) {
    return { ok: false, error: 'Not a valid .fecase file: it is too large or damaged. Nothing was imported.', debug: String(e && e.message || e).slice(0, 200) };
  }
}

async function feVerifyImportedToken(c) {
  const t = c.imported && c.imported.report && c.imported.report.timestamp;
  if (!t || !t.tsr_base64) return;
  try {
    const res = await fetch('/api/case/verify-token', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tsr_base64: t.tsr_base64, manifest_sha256: t.manifest_sha256 }) });
    const data = await res.json();
    t.server = res.ok && data.verified === true && data.imprint_sha256 === t.manifest_sha256
      ? { verified: true, gen_time: data.gen_time, serial: data.serial, tsa_subject: data.tsa_subject }
      : { verified: false, detail: String((data && data.detail) || 'The token did not verify.') };
    if (t.server.verified) {
      c.timestamp = { manifest_sha256: t.manifest_sha256, manifest_json: t.manifest_json, tsr_base64: t.tsr_base64, tsq_base64: null,
                      gen_time: data.gen_time, serial: data.serial, policy: data.policy, tsa_url: data.tsa_url || '',
                      tsa_subject: data.tsa_subject, verified_by_server: true, verified_at: feUtcIso() };
    }
  } catch (e) { t.server = { verified: false, detail: 'The server did not answer.' }; }
}

// ======================================================================
// Field-level diff for Refresh all pins
// ======================================================================

// Fields that change on every query without meaning anything changed. RDAP's
// "last update of RDAP database" event is the registry's clock, not the domain's.
const FE_VOLATILE = /(^|\.)(cache_hit|fetched_at|checked_at|cached_at|generated_at|remaining_today|elapsed_ms|duration|took_ms|request_id|_cache_failures|last update of RDAP database)$/;

function feFlatten(v, path, out) {
  if (Array.isArray(v)) {
    // A list of plain values is compared as a set: DNS answers come back in any order.
    if (v.every(x => x === null || typeof x !== 'object')) { out[path] = v.map(x => String(x)).sort().join(', '); return out; }
    // Objects in a list are keyed by their RDAP action when they have one, so an
    // event that moved position is not reported as a change.
    v.slice(0, 200).forEach((x, i) => feFlatten(x, path + '[' + (x && typeof x === 'object' && typeof x.action === 'string' ? x.action : i) + ']', out));
    return out;
  }
  if (v && typeof v === 'object') { for (const k of Object.keys(v)) feFlatten(v[k], path ? path + '.' + k : k, out); return out; }
  out[path] = v === null ? 'null' : String(v);
  return out;
}

function feDiff(a, b, max) {
  const A = feFlatten(a, '', {}), B = feFlatten(b, '', {});
  const out = [];
  const keys = Array.from(new Set(Object.keys(A).concat(Object.keys(B)))).sort();
  for (const k of keys) {
    if (FE_VOLATILE.test(k) || k.includes('last update of RDAP database')) continue;
    if (A[k] === B[k]) continue;
    if (!(k in A)) out.push({ path: k, change: 'added', to: B[k] });
    else if (!(k in B)) out.push({ path: k, change: 'removed', from: A[k] });
    else out.push({ path: k, change: 'changed', from: A[k], to: B[k] });
    if (out.length >= (max || 50)) break;
  }
  return out;
}

function feDiffText(d) {
  const cut = s => (String(s).length > 120 ? String(s).slice(0, 117) + '...' : String(s));
  if (d.change === 'added') return d.path + ' added: ' + cut(d.to);
  if (d.change === 'removed') return d.path + ' removed (was ' + cut(d.from) + ')';
  return d.path + ' changed from ' + cut(d.from) + ' to ' + cut(d.to);
}

// ======================================================================
// Reports
// ======================================================================

function feMdEscape(s) { return String(s == null ? '' : s).replace(/([\\`*_{}\[\]()#+\-.!|<>])/g, '\\$1').replace(/\r?\n/g, ' '); }

function feReportModel(c) {
  const g = feExtractEntities(c.pins);
  const tabs = {};
  for (const p of c.pins) {
    tabs[p.tab_label || p.tab] = tabs[p.tab_label || p.tab] || new Set();
    (p.sources || []).forEach(s => tabs[p.tab_label || p.tab].add(s));
  }
  return { g, tabs, manifestHash: feManifestHash(c) };
}

function feReportMarkdown(c) {
  const m = feReportModel(c);
  const L = [];
  L.push('# Case report: ' + feMdEscape(c.name), '');
  L.push('Generated ' + feBothTimes(feUtcIso()) + ' by FalconEye ' + feMdEscape((typeof FE_CONFIG !== 'undefined' && FE_CONFIG.appVersion) || ''), '');
  L.push('## Case summary', '');
  L.push('- Created: ' + feBothTimes(c.created));
  L.push('- Pins: ' + c.pins.length);
  if (c.notes) L.push('- Notes: ' + feMdEscape(c.notes));
  L.push('');
  if (c.summary && c.summary.sentences) {
    L.push('## Summary draft', '', 'Machine-written. Citations and the values each sentence quotes were checked against the cited pins; the reasoning was not. Read every sentence against its pin.', '');
    for (const s of c.summary.sentences) L.push('- ' + (s.removed ? '*' + feMdEscape(s.text) + '*' : feMdEscape(s.text) + ' ' + s.cites.map(x => '[' + x + ']').join(' ')));
    L.push('');
  }
  L.push('## Findings by entity', '', 'Each entity below appears in the pins listed. This states where a value was seen, not what it means.', '');
  for (const n of m.g.nodes.slice(0, 80)) L.push('- ' + feMdEscape(n.kind) + ' `' + String(n.value).replace(/`/g, "'") + '`: ' + n.pins.join(', '));
  L.push('', '## Methodology', '', 'Tabs and sources, taken from the pins:', '');
  for (const [tab, srcs] of Object.entries(m.tabs)) L.push('- ' + feMdEscape(tab) + ': ' + feMdEscape(Array.from(srcs).join(', ')));
  L.push('', '## Evidence appendix', '', '| Pin | Tab | Card | Query | Pinned (UTC) | SHA-256 |', '|---|---|---|---|---|---|');
  for (const p of c.pins) L.push('| ' + [p.id, p.tab_label || p.tab, p.card || '', p.query, p.pinned_at, p.sha256].map(x => feMdEscape(x)).join(' | ') + ' |');
  L.push('', '## Integrity', '');
  L.push('- Manifest SHA-256: `' + m.manifestHash + '`');
  if (c.timestamp) {
    L.push('- Time-stamp: granted at ' + feBothTimes(c.timestamp.gen_time) + ', serial ' + feMdEscape(c.timestamp.serial) + ', by ' + feMdEscape(c.timestamp.tsa_url) + '; verified by the server before it was kept.');
    L.push('- Time-stamped manifest SHA-256: `' + c.timestamp.manifest_sha256 + '`' + (c.timestamp.manifest_sha256 === m.manifestHash ? ' (the current manifest)' : ' (pins changed after the time-stamp; those are not covered)'));
  } else L.push('- Time-stamp: not timestamped');
  return L.join('\n') + '\n';
}

function feDownloadText(name, text, type) {
  const blob = new Blob([text], { type: type || 'text/plain' });
  const a = feEl('a', { href: '#', download: name });
  a.href = URL.createObjectURL(blob);
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.parentNode && a.parentNode.removeChild(a); }, 2000);
}

function feReportPdf(c) {
  if (typeof fePdfReady !== 'function' || !fePdfReady()) { feToast('The PDF library did not load.', 'error'); return; }
  const m = feReportModel(c);
  const st = fePdfNew();
  const now = feUtcIso();
  feBrandHeader(st, 'Case report, ' + c.name, ['Generated ' + feBothTimes(now), 'States only what the pinned evidence shows.']);
  feHeading(st, 'Case summary');
  feKeyVal(st, 'Created', feBothTimes(c.created));
  feKeyVal(st, 'Pins', String(c.pins.length));
  if (c.notes) feKeyVal(st, 'Notes', c.notes);
  if (c.summary && c.summary.sentences) {
    feHeading(st, 'Summary draft');
    feText(st, 'Machine-written. Citations and quoted values were checked against the cited pins; the reasoning was not. Read every sentence against its pin.', { size: 8.5, color: FE_PDF.muted, gapAfter: 1 });
    for (const s of c.summary.sentences) feText(st, s.removed ? s.text : s.text + ' ' + s.cites.map(x => '[' + x + ']').join(' '), { size: 9.5, color: s.removed ? FE_PDF.muted : FE_PDF.ink, gapAfter: 0.5 });
  }
  feHeading(st, 'Findings by entity');
  feTable(st, [{ title: 'Entity', kind: 'nowrap' }, { title: 'Value', kind: 'words', mono: true }, { title: 'Pins', kind: 'words' }],
    m.g.nodes.slice(0, 80).map(n => [n.kind, n.value, n.pins.join(', ')]));
  feHeading(st, 'Methodology');
  for (const [tab, srcs] of Object.entries(m.tabs)) feKeyVal(st, tab, Array.from(srcs).join(', '));
  feHeading(st, 'Evidence appendix');
  feTable(st, [{ title: 'Pin', kind: 'nowrap' }, { title: 'Tab / query', kind: 'words' }, { title: 'Pinned (UTC)', kind: 'nowrap' }, { title: 'SHA-256', kind: 'nowrap', mono: true }],
    c.pins.map(p => [p.id, (p.tab_label || p.tab) + (p.card ? ' / ' + p.card : '') + ': ' + p.query, p.pinned_at, p.sha256]));
  feHeading(st, 'Integrity');
  feKeyVal(st, 'Manifest SHA-256', m.manifestHash, { mono: true });
  if (c.timestamp) {
    feKeyVal(st, 'Time-stamp', 'Granted at ' + feBothTimes(c.timestamp.gen_time) + ', serial ' + c.timestamp.serial + ', ' + c.timestamp.tsa_url + '. Verified by the server (imprint, signature, chain) before it was kept.');
    feKeyVal(st, 'Covers manifest', c.timestamp.manifest_sha256, { mono: true });
  } else feKeyVal(st, 'Time-stamp', 'not timestamped');
  feFooterAll(st, ['Generated by FalconEye ' + ((FE_CONFIG && FE_CONFIG.appVersion) || '') + ' · ' + now.replace('T', ' ').replace('Z', ' UTC'), 'Case ' + c.id]);
  st.doc.save('falconeye-case-' + feCaseFileName(c.name) + '-' + now.slice(0, 10) + '.pdf');
}

// ======================================================================
// Summary (optional, server flag)
// ======================================================================

// nginx accepts request bodies up to 2 MB, so each pin's data goes as JSON text
// cut to its share of a 1.5 MB budget. The server checks every sentence against
// exactly what was sent, so a cut can only remove sentences, never pass one.
const FE_SUMMARY_BUDGET = 1500000;

async function feRequestSummary(c) {
  const per = Math.max(2000, Math.min(60000, Math.floor(FE_SUMMARY_BUDGET / Math.max(1, c.pins.length))));
  const cut = [];
  const body = { pins: c.pins.slice(0, 60).map(p => {
    let data = JSON.stringify(p.response);
    if (data.length > per) { data = data.slice(0, per); cut.push(p.id); }
    return { id: p.id, tab: p.tab_label || p.tab, query: p.query, data };
  }) };
  let res, data;
  try {
    res = await fetch('/api/case/summary', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    data = await res.json();
  } catch (e) { feToast('The server did not answer.', 'error'); return; }
  if (!res.ok) { feToast(String((data && data.detail) || 'The summary failed.'), 'error'); return; }
  c.summary = { at: feUtcIso(), sentences: (data.sentences || []).map(s => ({ removed: !!s.removed, text: String(s.text || ''), cites: Array.isArray(s.cites) ? s.cites.map(String) : [], reason: s.reason ? String(s.reason) : '' })),
                model: String(data.model || ''),
                truncated: Array.from(new Set(cut.concat(Array.isArray(data.truncated_pins) ? data.truncated_pins.map(String) : []))) };
  await fePutCase(c);
}

// ======================================================================
// Refresh all pins
// ======================================================================

function feRefreshPlan(c) {
  const latest = new Map();
  for (const p of c.pins) latest.set(p.version_of || p.id, p);
  const run = [], skip = [];
  for (const p of latest.values()) {
    const conf = feTabConf(p.tab);
    const r = p.request || {};
    if (!conf || !conf.rerun || r.body_kind === 'form' || !r.path) skip.push({ pin: p, why: conf && conf.why ? conf.why : 'it cannot be replayed from the pin' });
    else run.push({ pin: p, conf });
  }
  return { run, skip };
}

async function feRefreshAll(c, out) {
  const plan = feRefreshPlan(c);
  const results = [];
  for (const { pin, conf } of plan.run) {
    const r = pin.request;
    let path = r.path, body = r.body;
    if (conf.refreshQuery) path += (path.includes('?') ? '&' : '?') + 'refresh=1';
    if (conf.tab === 'counterparty' && body) { try { const b = JSON.parse(body); b.refresh = true; body = JSON.stringify(b); } catch (e) { /* keep */ } }
    let res, text;
    try {
      res = await fetch(path, { method: r.method || 'GET', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body || undefined });
      text = await res.text();
    } catch (e) { results.push({ pin, error: 'no answer' }); continue; }
    if (!res.ok) { results.push({ pin, error: 'HTTP ' + res.status }); continue; }
    const rec = { path: r.path, method: r.method, body: r.body, bodyKind: r.body_kind, text, at: feUtcIso() };
    const root = pin.version_of || pin.id;
    const np = feBuildPin(c, conf, rec, pin.card, { version: (pin.version || 1) + 1, version_of: root });
    if (feCaseSize(c) + np.size_bytes > FE_CASE.CASE_MAX) { results.push({ pin, error: 'the case would pass 50 MB' }); continue; }
    c.pins.push(np);
    let newData; try { newData = JSON.parse(text); } catch (e) { newData = text; }
    results.push({ pin, newPin: np, diff: feDiff(pin.response, newData, 30) });
  }
  c.last_refresh = { at: feUtcIso(), results: results.map(x => ({ from: x.pin.id, to: x.newPin ? x.newPin.id : null, error: x.error || null, diff: (x.diff || []).map(feDiffText) })),
                     skipped: plan.skip.map(s => ({ pin: s.pin.id, tab: s.pin.tab_label || s.pin.tab, why: s.why })) };
  await fePutCase(c);
}

// ======================================================================
// The Case File tab
// ======================================================================

let FE_CASE_UI = { confirmDelete: false, refreshConfirm: false, busy: '' };

function initCaseFile() { feRenderCaseTab(); }

function feBadge(b) {
  if (b === 'verified') return feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-green-900 text-green-300 border border-green-700' }, '✓ verified');
  if (b === 'mismatch') return feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-red-950 text-red-300 border border-red-800' }, '✗ hash mismatch');
  if (b === 'missing') return feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-yellow-950 text-yellow-300 border border-yellow-700' }, '? missing');
  if (b === 'unlisted') return feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-yellow-950 text-yellow-300 border border-yellow-700' }, 'not in manifest');
  return feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-gray-800 text-gray-400 border border-gray-700' }, 'local');
}

function feCard(title, ...body) {
  return feEl('div', { class: 'bg-gray-900 border border-gray-800 rounded p-5' },
    title ? feEl('h3', { class: 'text-sm font-bold text-gray-300 uppercase tracking-wide mb-3' }, title) : null, ...body);
}

function feErrorBox(title, text) {
  return feEl('div', { class: 'bg-red-950 border border-red-800 rounded p-4 text-sm text-red-200' },
    feEl('p', { class: 'font-bold text-red-300' }, title), feEl('p', { class: 'mt-1 text-xs' }, text));
}

async function feRenderCaseTab() {
  const host = document.getElementById('casefile-body');
  if (!host) return;
  let cases;
  try { cases = await feListCases(); } catch (e) {
    feClear(host);
    host.appendChild(feErrorBox('Browser storage is not available',
      'Case File keeps cases in this browser\'s IndexedDB, and the browser refused access (a private window, blocked site data, or storage full). Pins cannot be saved here. You can still import a .fecase file to read and verify it; it will not be kept after you leave the page.'));
    host.appendChild(feImportControl(null));
    return;
  }
  feClear(host);
  if (!cases.length) {
    host.appendChild(feEl('div', { class: 'border border-dashed border-gray-800 rounded p-8 text-center' },
      feEl('p', { class: 'text-sm text-gray-300' }, 'No cases in this browser yet.'),
      feEl('p', { class: 'text-xs text-gray-500 mt-2' }, 'Press "Pin to case" on any result in any tab, or start a case here.'),
      feEl('div', { class: 'flex gap-2 justify-center mt-4 flex-wrap' },
        feBtn('+ New case', 'bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-xs', async () => { const c = feNewCaseObj(); await fePutCase(c); feActiveId(c.id); feRenderCaseTab(); }),
        feImportControl(null)),
      feEl('p', { class: 'text-[11px] text-gray-600 mt-4' }, 'Limits: 2 MB per pin, 50 MB per case.')));
    return;
  }
  let active = cases.find(c => c.id === feActiveId()) || cases[0];
  feActiveId(active.id);

  const select = feEl('select', { id: 'casefile-select', class: 'bg-gray-900 border border-gray-700 rounded px-3 py-2 text-sm font-mono flex-1 min-w-0', 'aria-label': 'Case' },
    cases.map(c => { const o = feEl('option', { value: c.id }, c.name + ' (' + c.pins.length + ' pins)'); if (c.id === active.id) o.selected = true; return o; }));
  feOn(select, 'change', () => { feActiveId(select.value); FE_CASE_UI.confirmDelete = false; feRenderCaseTab(); });
  const del = feBtn(FE_CASE_UI.confirmDelete ? 'Confirm delete' : 'Delete case', 'text-xs text-red-400 border ' + (FE_CASE_UI.confirmDelete ? 'border-red-400' : 'border-gray-700') + ' hover:border-red-400 rounded px-3 py-2', async () => {
    if (!FE_CASE_UI.confirmDelete) { FE_CASE_UI.confirmDelete = true; feRenderCaseTab(); return; }
    FE_CASE_UI.confirmDelete = false;
    await feDeleteCase(active.id); feActiveId(null); feToast('Deleted "' + active.name + '".'); feRenderCaseTab();
  });
  host.appendChild(feEl('div', { class: 'flex flex-col sm:flex-row sm:items-center gap-3' }, select,
    feEl('div', { class: 'flex gap-2 flex-wrap' },
      feBtn('+ New case', null, async () => { const c = feNewCaseObj(); await fePutCase(c); feActiveId(c.id); feRenderCaseTab(); }),
      feImportControl(active), del)));
  if (FE_CASE_UI.confirmDelete) host.appendChild(feEl('p', { class: 'text-xs text-red-300' }, 'Deleting removes "' + active.name + '" and its ' + active.pins.length + ' pins from this browser. It cannot be undone. Press Confirm delete to go ahead, or pick another case to cancel.'));

  // Metadata
  const used = feCaseSize(active), pct = used / FE_CASE.CASE_MAX;
  const nameIn = feEl('input', { id: 'casefile-name', class: 'bg-gray-950 border border-gray-800 rounded px-2 py-1 text-sm text-white font-bold w-full', value: active.name, 'aria-label': 'Case name', maxlength: '180' });
  const notes = feEl('textarea', { id: 'casefile-notes', class: 'mt-3 w-full bg-gray-950 border border-gray-800 rounded p-2 text-xs text-gray-300 font-mono', rows: '3', 'aria-label': 'Case notes', placeholder: 'Notes: what this case is about. Kept in this browser and in exports.' });
  notes.value = active.notes || '';
  const save = async () => { active.name = nameIn.value.trim().slice(0, 180) || active.name; active.notes = notes.value.slice(0, 20000); await fePutCase(active); };
  feOn(nameIn, 'change', save); feOn(notes, 'change', save);
  host.appendChild(feEl('div', { class: 'bg-gray-900 border border-gray-800 rounded p-5' },
    feEl('div', { class: 'flex items-start justify-between gap-3 flex-wrap' },
      feEl('div', { class: 'flex-1 min-w-0' }, nameIn, feEl('p', { class: 'text-xs text-gray-500 mt-1' }, 'created ' + feBothTimes(active.created) + (active.app_version ? ', FalconEye ' + active.app_version : ''))),
      feEl('div', { class: 'text-right' }, feEl('p', { class: 'text-xs text-gray-400' }, feBytes(used) + ' of 50 MB'),
        feEl('div', { class: 'w-40 h-1.5 bg-gray-800 rounded mt-1' }, feEl('div', { class: 'h-1.5 rounded ' + (pct >= FE_CASE.WARN_AT ? 'bg-yellow-400' : 'bg-amber-400'), style: 'width:' + Math.min(100, Math.max(1, Math.round(pct * 100))) + '%' })))),
    notes));
  if (pct >= FE_CASE.WARN_AT) host.appendChild(feEl('div', { class: 'bg-yellow-950 border border-yellow-700 rounded p-3 text-xs text-yellow-200' }, 'This case is at ' + Math.round(pct * 100) + ' percent of its 50 MB limit.'));

  // Imported report
  if (active.imported && active.imported.report) host.appendChild(feImportReport(active));

  // Pins
  host.appendChild(fePinsCard(active));
  // Graph
  const gHost = feEl('div', { id: 'casefile-graph' });
  host.appendChild(feCard('Pivot graph', gHost));
  setTimeout(() => feRenderGraph(gHost, active.pins), 0);
  // Integrity
  host.appendChild(feIntegrityCard(active));
  // Summary
  if (typeof FE_CONFIG !== 'undefined' && FE_CONFIG.caseSummaryEnabled) host.appendChild(feSummaryCard(active));
}

function feImportControl(active) {
  const input = feEl('input', { type: 'file', accept: '.fecase,application/zip', class: 'hidden', id: 'casefile-import-file' });
  const btn = feBtn('↑ Import .fecase', null, () => input.click());
  feOn(input, 'change', async () => {
    const f = input.files && input.files[0];
    if (!f) return;
    if (f.size > FE_CASE.IMPORT_MAX_FILE) { feToast('The file is over 60 MB.', 'error'); return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    const r = await feImportArchive(bytes);
    input.value = '';
    if (!r.ok) { feToast(r.error, 'error'); return; }
    await feVerifyImportedToken(r.caseObj);
    try { await fePutCase(r.caseObj); feActiveId(r.caseObj.id); feRenderCaseTab(); }
    catch (e) {
      // Storage unavailable: show the imported case read-only, not kept.
      const host = document.getElementById('casefile-body');
      if (host) { feClear(host); host.appendChild(feImportReport(r.caseObj)); host.appendChild(fePinsCard(r.caseObj, true)); }
    }
  });
  return feEl('span', null, btn, input);
}

function feImportReport(c) {
  const rep = c.imported.report;
  const ids = Object.keys(rep.pins);
  const ok = ids.filter(i => rep.pins[i] === 'verified').length;
  const bad = ids.filter(i => rep.pins[i] === 'mismatch');
  const miss = ids.filter(i => rep.pins[i] === 'missing');
  const unl = ids.filter(i => rep.pins[i] === 'unlisted');
  const all = ok === ids.length && rep.manifest_hash_file_matches;
  const lines = [];
  if (bad.length) lines.push(bad.join(', ') + ' do' + (bad.length === 1 ? 'es' : '') + ' not match the recorded SHA-256: the content changed after it was pinned.');
  if (miss.length) lines.push(miss.join(', ') + (miss.length === 1 ? ' is' : ' are') + ' listed in the manifest but missing from the archive.');
  if (unl.length) lines.push(unl.join(', ') + (unl.length === 1 ? ' is' : ' are') + ' in the archive but not in the manifest, so not imported.');
  if (!rep.manifest_hash_file_matches) lines.push('manifest.sha256 does not match manifest.json.');
  const t = rep.timestamp;
  if (t && t.server && t.server.verified) lines.push('The time-stamp token verified on the server: the time-stamped manifest is as it was at ' + feBothTimes(t.server.gen_time) + '.' + (t.covers_current_manifest ? '' : ' It covers an earlier manifest than the one in this file.'));
  else if (t && t.server) lines.push('The time-stamp token did not verify: ' + t.server.detail);
  else if (!t) lines.push('The case was not time-stamped.');
  return feEl('div', { class: (all ? 'bg-gray-900 border border-green-700' : 'bg-yellow-950 border border-yellow-700') + ' rounded p-4 text-sm' },
    feEl('p', { class: 'font-bold ' + (all ? 'text-green-400' : 'text-yellow-300') }, 'Imported case: ' + ok + ' of ' + ids.length + ' pins verified'),
    lines.map(l => feEl('p', { class: 'text-xs text-gray-300 mt-1' }, l)),
    feEl('p', { class: 'text-[11px] text-gray-500 mt-2' }, 'Imported content is shown as text only. Nothing in it runs.'));
}

// Recomputing every hash on each render is wasteful for a 50 MB case, so a
// pin's check is cached against its stored hash and size.
const FE_INTEGRITY_CACHE = new Map();
function feLocalIntegrity(p) {
  const key = p.id + '|' + p.sha256 + '|' + p.size_bytes;
  if (!FE_INTEGRITY_CACHE.has(key)) FE_INTEGRITY_CACHE.set(key, fePinHash(p) === p.sha256 ? 'verified' : 'mismatch');
  return FE_INTEGRITY_CACHE.get(key);
}

function fePinsCard(c, readOnly) {
  const rows = c.pins.map(p => {
    const integrity = p.integrity || (c.imported ? null : feLocalIntegrity(p));
    const det = feEl('details', { class: 'mt-1' }, feEl('summary', { class: 'text-[11px] text-gray-500 hover:text-amber-400' }, 'Raw evidence'),
      feEl('pre', { class: 'mt-1 text-[11px] leading-snug bg-gray-950 border border-gray-800 rounded p-2 overflow-x-auto text-gray-400 max-h-64' }, JSON.stringify(p.response, null, 2).slice(0, 200000)));
    return feEl('tr', { class: 'border-t border-gray-800/50 align-top' },
      feEl('td', { class: 'py-1.5 text-amber-300 font-bold whitespace-nowrap' }, p.id, p.version > 1 ? feEl('span', { class: 'text-gray-500 font-normal' }, ' v' + p.version + ' of ' + p.version_of) : null),
      feEl('td', { class: 'text-gray-300' }, p.tab_label || p.tab, p.card ? feEl('div', { class: 'text-[10px] text-gray-500' }, p.card) : null),
      feEl('td', { class: 'text-gray-400 break-all' }, p.query, det),
      feEl('td', { class: 'text-gray-500 hidden md:table-cell whitespace-nowrap' }, p.pinned_at),
      feEl('td', { class: 'text-gray-500 font-mono hidden md:table-cell', title: p.sha256 }, String(p.sha256).slice(0, 12) + '...' + String(p.sha256).slice(-4)),
      feEl('td', null, feBadge(integrity)));
  });
  const card = feCard(null,
    feEl('div', { class: 'flex items-center justify-between gap-3 flex-wrap mb-3' },
      feEl('h3', { class: 'text-sm font-bold text-gray-300 uppercase tracking-wide' }, 'Pins'),
      readOnly || c.imported || !c.pins.length ? null : feBtn('↻ Refresh all pins', FE_SMALL_BTN, () => { FE_CASE_UI.refreshConfirm = true; feRenderCaseTab(); })),
    c.pins.length ? feEl('div', { class: 'overflow-x-auto' }, feEl('table', { class: 'w-full text-xs' },
      feEl('thead', null, feEl('tr', { class: 'text-[10px] text-gray-500 uppercase tracking-wide text-left' },
        ['Pin', 'Tab', 'Query', 'UTC', 'SHA-256', 'Integrity'].map((h, i) => feEl('th', { class: 'py-1 font-normal' + (i === 3 || i === 4 ? ' hidden md:table-cell' : '') }, h)))),
      feEl('tbody', null, rows)))
      : feEl('p', { class: 'text-xs text-gray-500' }, 'No pins yet. Press "Pin to case" on a result in any tab.'));
  if (FE_CASE_UI.refreshConfirm && !readOnly) card.appendChild(feRefreshConfirm(c));
  if (c.last_refresh) card.appendChild(feRefreshResults(c.last_refresh));
  return card;
}

function feRefreshConfirm(c) {
  const plan = feRefreshPlan(c);
  const counts = {};
  plan.run.forEach(r => { counts[r.conf.label] = (counts[r.conf.label] || 0) + 1; });
  const parts = Object.entries(counts).map(([k, n]) => n + ' ' + k);
  const llm = plan.run.filter(r => r.conf.llm).length;
  return feEl('div', { class: 'mt-4 pt-3 border-t border-gray-800 text-xs text-gray-400' },
    feEl('p', { class: 'uppercase tracking-wide text-gray-400 mb-1' }, 'Refresh all pins, before it runs'),
    feEl('p', null, plan.run.length ? 'Re-runs ' + plan.run.length + ' lookups: ' + parts.join(', ') + '. Each counts against that tab\'s daily limit' + (llm ? ', and ' + llm + ' may use the server\'s LLM budget' : '') + '.' : 'No pin can be re-run.'),
    plan.skip.length ? feEl('p', { class: 'mt-1' }, 'Not re-run: ' + plan.skip.map(s => s.pin.id + ' (' + (s.pin.tab_label || s.pin.tab) + ', ' + s.why + ')').join('; ') + '. The original pins stay.') : null,
    feEl('div', { class: 'mt-2 flex gap-3' },
      plan.run.length ? feBtn('Run ' + plan.run.length + ' lookups', 'text-amber-400 hover:underline', async () => {
        FE_CASE_UI.refreshConfirm = false; feToast('Re-running ' + plan.run.length + ' lookups...');
        await feRefreshAll(c); feRenderCaseTab();
      }) : null,
      feBtn('Cancel', 'text-gray-400 hover:underline', () => { FE_CASE_UI.refreshConfirm = false; feRenderCaseTab(); })));
}

function feRefreshResults(r) {
  const done = r.results.filter(x => x.to).length;
  return feEl('div', { class: 'mt-4 pt-3 border-t border-gray-800' },
    feEl('p', { class: 'text-xs text-gray-400 uppercase tracking-wide mb-2' }, 'Refresh all pins: ' + done + ' of ' + (r.results.length + r.skipped.length) + ' re-ran, ' + feBothTimes(r.at)),
    feEl('div', { class: 'text-xs space-y-1' },
      r.results.map(x => x.error
        ? feEl('p', { class: 'text-red-400' }, x.from + ': not refreshed (' + x.error + '). The original pin is kept.')
        : feEl('div', null, feEl('p', null, feEl('span', { class: 'text-amber-300' }, x.from + ' → ' + x.to), x.diff.length ? ': ' + x.diff.length + ' field' + (x.diff.length === 1 ? '' : 's') + ' changed' : ': no field changed'),
            x.diff.slice(0, 12).map(d => feEl('p', { class: 'text-gray-400 pl-4 break-all' }, d)))),
      r.skipped.map(s => feEl('p', { class: 'text-gray-500' }, s.pin + ' (' + s.tab + '): not re-run, ' + s.why + '.'))));
}

function feIntegrityCard(c) {
  const hash = feManifestHash(c);
  const status = feEl('div', { id: 'casefile-ts-status' });
  const t = c.timestamp;
  const tsLine = t && t.verified_by_server
    ? feEl('span', { class: 'text-green-400' }, 'Granted by ' + (t.tsa_url || 'the time-stamp authority') + ' at ' + feBothTimes(t.gen_time) + ', serial ' + t.serial + '. Imprint matches; signature and certificate chain verified by the server.')
    : c.timestamp_error ? feEl('span', { class: 'text-red-400' }, c.timestamp_error.detail + ' The case is unchanged and has no token.')
    : feEl('span', { class: 'text-gray-500' }, 'not timestamped');
  const stale = t && t.manifest_sha256 !== hash;
  const tsEnabled = typeof FE_CONFIG === 'undefined' || FE_CONFIG.caseTimestampEnabled !== false;
  const stampBtn = feBtn('Timestamp this case', 'bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-xs', async () => {
    if (!c.pins.length) { feToast('Pin something first.', 'warn'); return; }
    stampBtn.disabled = true;
    const ok = await feTimestampCase(c, status);
    feToast(ok ? 'Time-stamp granted and verified.' : 'The time-stamp failed. The case is usable without one.', ok ? null : 'error');
    feRenderCaseTab();
  });
  return feCard('Integrity',
    feEl('div', { class: 'text-sm space-y-1' },
      feEl('div', { class: 'flex gap-3 flex-wrap' }, feEl('span', { class: 'text-gray-500 w-36 shrink-0' }, 'Manifest SHA-256'), feEl('span', { class: 'text-gray-200 font-mono text-xs break-all' }, hash)),
      feEl('div', { class: 'flex gap-3 flex-wrap' }, feEl('span', { class: 'text-gray-500 w-36 shrink-0' }, 'Time-stamp'), tsLine)),
    stale ? feEl('p', { class: 'text-xs text-yellow-400 mt-2' }, 'Pins changed after this time-stamp. Timestamp again to cover them.') : null,
    status,
    feEl('div', { class: 'flex gap-2 flex-wrap mt-3' },
      tsEnabled ? stampBtn : feEl('span', { class: 'text-xs text-gray-500' }, 'Time-stamping is switched off on this server.'),
      feBtn('↓ Export .fecase', null, () => feExportCase(c)),
      feBtn('↓ Report PDF', null, () => feReportPdf(c)),
      feBtn('↓ Report Markdown', null, () => feDownloadText('falconeye-case-' + feCaseFileName(c.name) + '.md', feReportMarkdown(c), 'text/markdown'))),
    feEl('p', { class: 'text-[11px] text-gray-600 mt-2' }, 'Timestamping sends only the 64-character manifest hash to the server, which forwards it to the time-stamp authority. ' + ((FE_CONFIG && FE_CONFIG.caseTimestampPerDay) || 20) + ' time-stamps per day.'));
}

function feSummaryCard(c) {
  const s = c.summary;
  return feCard(null,
    feEl('div', { class: 'flex items-center justify-between gap-3 flex-wrap mb-2' },
      feEl('h3', { class: 'text-sm font-bold text-gray-300 uppercase tracking-wide' }, 'Summary draft (optional)'),
      feBtn('Send pins for a summary', FE_SMALL_BTN, async () => { if (!c.pins.length) return; await feRequestSummary(c); feRenderCaseTab(); })),
    feEl('p', { class: 'text-xs text-gray-500 mb-3' }, 'Sends the contents of all ' + c.pins.length + ' pins to this server, which passes them once to Claude Haiku 4.5 (Anthropic). Nothing is stored. 10 per day. Every sentence must cite a pin; a sentence whose citation or quoted values are not in the pins it cites is removed.'),
    s ? feEl('div', { class: 'text-sm text-gray-300 space-y-1 bg-gray-950 border border-gray-800 rounded p-3' },
      s.sentences.map(x => x.removed
        ? feEl('p', { class: 'text-gray-500 italic', title: x.reason || '' }, x.text)
        : feEl('p', null, x.text + ' ', x.cites.map(id => feEl('span', { class: 'text-amber-300' }, '[' + id + '] '))))) : null,
    s ? feEl('p', { class: 'text-[11px] text-yellow-400 mt-2' }, 'Citations and quoted values are checked against the pins, but the reasoning is not, so read every sentence against its pin.') : null,
    s && s.truncated && s.truncated.length ? feEl('p', { class: 'text-[11px] text-gray-500 mt-1' }, 'Only the first part of ' + s.truncated.join(', ') + ' was sent, to stay within the request size limit.') : null);
}

// app.js shows the starting tab before this file has loaded, so a page opened
// directly at #casefile renders the tab here once the code exists.
function feBoot() {
  try { feWirePinControls(); } catch (e) { /* never break the page */ }
  try {
    const t = document.getElementById('tab-casefile');
    if (t && !t.classList.contains('hidden')) initCaseFile();
  } catch (e) { /* ignore */ }
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', feBoot);
else feBoot();
