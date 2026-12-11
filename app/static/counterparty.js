// FalconEye Counterparty Check tab (v3.40.0). Loaded after app.js and casefile.js.
//
// Privacy: if the input is an email address, everything up to the last "@" is
// dropped here before the request is built. The server drops it again. The
// input field itself keeps what the user typed; nothing else does.
//
// Rendering uses feEl() from casefile.js only: no innerHTML anywhere in this
// file (tests/unit/test_casefile_dom_safety.py). No em dashes in this file.
'use strict';

const CP_VERDICT_COLOR = {
  'ESTABLISHED': 'green', 'CONSISTENT': 'green', 'NEW': 'yellow', 'NEW, NO PRESENCE': 'yellow',
  'RE-REGISTERED': 'red', 'IDENTITY CONFLICT': 'red', 'INCONCLUSIVE': 'gray', 'CONSUMER MAILBOX': 'blue',
};

const CP_CARDS = [
  ['registration', 'Registration'], ['archive', 'Archive history'], ['mail', 'Mail'],
  ['website', 'Website now'], ['identity', 'Identity strings'], ['collision', 'Identity collision'],
  ['sources', 'Sources'],
];

const CP_ID_LABELS = {
  legal_name: 'Legal name', phone: 'Phone', address: 'Street address', email: 'Email (site domain)',
  licence: 'Licence number (as published on the site, not checked with PCAB)',
};

let CP_LAST = null;
let CP_BUSY = false;

function cpDomainOnly(raw) {
  let s = String(raw || '').trim();
  const at = s.lastIndexOf('@');
  if (at !== -1) s = s.slice(at + 1);
  return s;
}

function initCounterparty() {
  const btn = document.getElementById('cp-btn');
  if (btn && !btn.__cpWired) {
    btn.__cpWired = true;
    feOn(btn, 'click', () => cpRun(false));
    const input = document.getElementById('cp-input');
    if (input) feOn(input, 'keydown', e => { if (e.key === 'Enter') { e.preventDefault(); cpRun(false); } });
  }
  const res = document.getElementById('cp-result');
  if (res && !res.firstChild && !CP_LAST) cpRenderEmpty(res);
}

function cpRenderEmpty(el) {
  feClear(el);
  const per = (typeof FE_CONFIG !== 'undefined' && FE_CONFIG.counterpartyPerDay) || 25;
  el.appendChild(feEl('div', { class: 'border border-dashed border-gray-800 rounded p-6 sm:p-8 text-center' },
    feEl('p', { class: 'text-sm text-gray-400' }, 'Paste the sender address from an invoice, a supplier\'s website, or a domain from a contract.'),
    feEl('div', { class: 'mt-4 grid grid-cols-1 sm:grid-cols-3 gap-3 text-left' },
      [['Registration', 'RDAP creation, events, registrar'], ['History', 'Wayback captures and snapshots'], ['Mail', 'MX provider, SPF, DMARC, Microsoft 365 tenant'],
       ['Website', 'status, redirects, parking, hosting'], ['Identity', 'legal name, phone, address, licence'], ['Collision', 'other domains publishing the same']]
        .map(([a, b]) => feEl('div', { class: 'bg-gray-900 border border-gray-800 rounded p-3' }, feEl('p', { class: 'text-xs text-amber-400 font-bold' }, a), feEl('p', { class: 'text-xs text-gray-500 mt-1' }, b)))),
    feEl('p', { class: 'text-xs text-gray-600 mt-4' }, per + ' checks per day. A domain checked in the last 24 hours opens from cache and does not count.')));
}

function cpRenderLoading(el, domain) {
  feClear(el);
  el.appendChild(feEl('div', { class: 'bg-gray-900 border-l-4 border-gray-700 rounded p-4' },
    feEl('div', { class: 'flex items-center gap-3 flex-wrap' }, feEl('span', { class: 'brand-badge text-sm px-3 py-1' }, domain), feEl('span', { class: 'text-gray-400 text-sm' }, 'Checking 6 signal groups. This usually takes 10 to 40 seconds.')),
    feEl('p', { class: 'text-xs text-gray-500 mt-2' }, 'Only the domain is used. Anything before an @ was dropped before the request was sent.'),
    feEl('div', { class: 'mt-3 grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs' },
      ['Registration', 'Archive history', 'Mail', 'Website now', 'Identity strings', 'Identity collision'].map(x =>
        feEl('div', { class: 'flex items-center gap-2' }, feEl('span', { class: 'w-2 h-2 rounded-full bg-amber-400 animate-pulse' }), feEl('span', { class: 'text-gray-400' }, x))))));
}

async function cpRun(refresh) {
  if (CP_BUSY) return;
  const input = document.getElementById('cp-input');
  const el = document.getElementById('cp-result');
  if (!input || !el) return;
  const domainOnly = cpDomainOnly(input.value);
  if (!domainOnly) { feClear(el); el.appendChild(feErrorBox('Nothing to check', 'Enter an email address, a domain or a URL.')); return; }
  CP_BUSY = true;
  el.classList.remove('hidden');
  cpRenderLoading(el, domainOnly.replace(/^[a-z]+:\/\//i, '').split('/')[0]);
  let res, data;
  try {
    res = await fetch('/api/counterparty/check', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                    body: JSON.stringify({ input: domainOnly, refresh: !!refresh }) });
    data = await res.json();
  } catch (e) { res = { ok: false, status: 0 }; data = { detail: 'The server did not answer. Try again in a minute.' }; }
  CP_BUSY = false;
  feClear(el);
  if (!res.ok) {
    const title = res.status === 429 ? 'Daily limit reached' : res.status === 400 ? 'Not a domain FalconEye can check' : res.status === 503 ? 'Not available' : 'The check failed';
    el.appendChild(feErrorBox(title, String((data && data.detail) || 'Unknown error.')));
    return;
  }
  CP_LAST = data;
  cpRender(el, data);
}

function cpScrollTo(card) {
  const t = document.getElementById('cp-card-' + card);
  if (t) t.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function cpCardShell(key, title, data, body, opts) {
  opts = opts || {};
  const ok = opts.ok !== false;
  const status = ok
    ? feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-gray-800 text-gray-400 border border-gray-700' }, data.cache_hit ? 'cached' : 'fresh')
    : feEl('span', { class: 'text-[10px] px-1.5 py-0.5 rounded bg-red-950 text-red-300 border border-red-800' }, 'no response');
  return feEl('div', { id: 'cp-card-' + key, class: 'bg-gray-900 border border-gray-800 rounded p-5 scroll-mt-4' },
    feEl('div', { class: 'flex items-start justify-between gap-3 flex-wrap mb-3' },
      feEl('div', { class: 'flex items-center gap-2 flex-wrap' }, feEl('h3', { class: 'text-sm font-bold text-gray-300 uppercase tracking-wide' }, title), status),
      feEl('div', { class: 'flex gap-2' },
        ok ? feBtn('\u{1F4CC} Pin to case', FE_SMALL_BTN, () => fePinTab('counterparty', title), 'Store this check, its sources and a SHA-256 in a case in this browser. No network request.') : null,
        feBtn('↻ Refresh', FE_SMALL_BTN, () => cpRun(true), 'Run the whole check again, bypassing the 24 hour cache. Counts against the daily limit.'))),
    body,
    opts.raw !== undefined ? feEl('details', { class: 'mt-3' }, feEl('summary', { class: 'text-xs text-gray-500 hover:text-amber-400' }, '▸ Raw evidence'),
      feEl('pre', { class: 'mt-2 text-[11px] leading-snug bg-gray-950 border border-gray-800 rounded p-3 overflow-x-auto text-gray-400 max-h-96' }, JSON.stringify(opts.raw, null, 2))) : null,
    opts.source ? feEl('p', { class: 'text-[11px] text-gray-600 mt-3' }, 'Source: ' + opts.source) : null);
}

function cpKv(k, v, cls) {
  return feEl('div', { class: 'flex flex-col sm:flex-row gap-1 sm:gap-3 py-1 border-b border-gray-800/50 last:border-0 text-sm' },
    feEl('span', { class: 'text-gray-500 sm:w-40 shrink-0' }, k), feEl('span', { class: (cls || 'text-gray-200') + ' break-all' }, v == null || v === '' ? '-' : v));
}

function cpDate(iso) { return iso ? String(iso).slice(0, 10) : '-'; }

function cpRender(el, d) {
  if (d.verdict === 'CONSUMER MAILBOX') {
    el.appendChild(feEl('div', { class: 'bg-gray-900 border-l-4 border-blue-500 rounded p-4' },
      feEl('div', { class: 'flex items-center gap-3 flex-wrap' }, feEl('span', { class: 'brand-badge text-sm px-3 py-1' }, d.domain), feEl('span', { class: 'text-blue-400 font-bold text-lg uppercase tracking-wide' }, 'Consumer mailbox')),
      feEl('p', { class: 'text-sm text-gray-300 mt-3' }, d.sentences[0].text),
      feEl('p', { class: 'text-xs text-gray-500 mt-2' }, d.note || '')));
    return;
  }
  const c = d.cards || {};
  const color = CP_VERDICT_COLOR[d.verdict] || 'gray';
  const failed = (d.sources || []).filter(s => !s.ok && s.key !== 'wayback_snapshots').map(s => s.label);
  const snapFail = (d.sources || []).some(s => !s.ok && s.key === 'wayback_snapshots');
  const checked = d.checked_at ? feBothTimes(d.checked_at) : '';
  el.appendChild(feEl('div', { id: 'cp-card-verdict', class: 'bg-gray-900 border-l-4 border-' + color + '-500 rounded p-4' },
    feEl('div', { class: 'flex items-center justify-between gap-3 flex-wrap' },
      feEl('div', { class: 'flex items-center gap-3 flex-wrap' }, feEl('span', { class: 'brand-badge text-sm px-3 py-1' }, d.domain), feEl('span', { class: 'text-' + color + '-400 font-bold text-lg uppercase tracking-wide' }, d.verdict)),
      feEl('div', { class: 'flex gap-2' }, feBtn('\u{1F4CC} Pin to case', FE_SMALL_BTN, () => fePinTab('counterparty', 'Verdict')), feBtn('↓ PDF', FE_SMALL_BTN, () => cpPdf(d)))),
    feEl('div', { class: 'mt-3 text-sm text-gray-300 space-y-1' },
      (d.sentences || []).map(s => feEl('p', null, s.text + ' ', s.card ? feOn(feEl('button', { type: 'button', class: 'verdict-link text-gray-400 hover:text-amber-400 underline underline-offset-2' }, '[' + cpCardTitle(s.card) + ']'), 'click', () => cpScrollTo(s.card)) : null))),
    feEl('div', { class: 'mt-3 flex flex-wrap gap-2 text-xs' },
      feEl('span', { class: 'px-1.5 py-0.5 rounded bg-gray-800 border border-gray-700 text-gray-400' }, d.responded + ' of ' + d.queried + ' sources responded' + (snapFail ? ' (archive snapshot failed)' : '')),
      failed.length ? feEl('span', { class: 'px-1.5 py-0.5 rounded bg-red-950 border border-red-800 text-red-300' }, 'no response: ' + failed.join(', ')) : null,
      feEl('span', { class: 'px-1.5 py-0.5 rounded bg-gray-800 border border-gray-700 text-gray-500' }, 'checked ' + checked)),
    feEl('p', { class: 'text-[11px] text-gray-600 mt-3' }, 'Describes how consistent the public record is. It is not a judgement that an organisation is trustworthy or not. Each sentence links to the card it comes from.')));

  // Registration
  const r = c.registration || {};
  el.appendChild(cpCardShell('registration', 'Registration', d, r.ok ? [
    cpKv('Created', r.created ? r.created.replace('T', ' ').replace('Z', ' UTC') + (d.age_days != null ? ' (' + d.age_days + ' days ago)' : '') : '-'),
    cpKv('Expires', r.expires ? r.expires.replace('T', ' ').replace('Z', ' UTC') : '-'),
    cpKv('Registrar', r.registrar || '-'),
    cpKv('Status', (r.status || []).join(', ') || '-'),
    cpKv('Events', (r.events || []).map(e => e.action + ' ' + cpDate(e.date)).join(', ') || '-'),
    feEl('p', { class: 'text-xs text-gray-500 mt-2' }, (r.transfer_events || []).length ? 'Transfer events are shown as recorded; on their own they do not change the verdict.' : 'No transfer event. A "last changed" event alone is not an ownership change.'),
    feEl('p', { class: 'text-xs text-gray-600 mt-1' }, 'Registrant contact details are not shown: this tab checks organisations, and a registrant record is often a person.'),
  ] : feEl('p', { class: 'text-sm text-gray-400' }, 'No answer from the registry RDAP server or the whois fallback.'),
  { ok: !!r.ok, raw: (d.raw || {}).rdap, source: 'RDAP via the IANA bootstrap (' + (r.source || 'rdap') + '), the Hunt RDAP client' }));

  // Archive
  const a = c.archive || {};
  const years = Object.keys(a.by_year || {}).sort();
  let bars = null;
  if (years.length) {
    const y0 = +years[0], y1 = +years[years.length - 1];
    const all = []; for (let y = y0; y <= y1; y++) all.push(y);
    bars = feEl('div', null,
      feEl('div', { class: 'mt-3 flex items-end gap-px h-10', title: 'Months with captures, per year' },
        all.map(y => feEl('div', { class: 'flex-1 bg-amber-400/70 rounded-sm', style: 'height:' + Math.max(4, Math.round(((a.by_year[String(y)] || 0) / 12) * 100)) + '%', title: y + ': ' + (a.by_year[String(y)] || 0) + ' of 12 months' }))),
      feEl('div', { class: 'flex justify-between text-[10px] text-gray-600 mt-1' }, feEl('span', null, String(y0)), feEl('span', null, 'months with captures, per year'), feEl('span', null, String(y1))));
  }
  const tt = a.title_test || { evidence: 'none' };
  const ttGap = ((tt.gap || {}).months) || 0;
  const ttText = tt.evidence === 'match' ? 'words shared beyond the domain name: ' + tt.shared.join(', ') + '. No sign of a change of owner.'
    : tt.evidence === 'break' ? 'no words shared beyond the domain name, across a ' + ttGap + ' month gap between them. This is evidence of a break.'
    : tt.evidence === 'not_run' ? 'not run (snapshot fetch failed: ' + (tt.failed || []).join(', ') + ').'
    : 'no evidence either way (' + (tt.reason || 'not enough data') + ').';
  const pre = a.pre_registration;
  const preText = !pre ? null : pre.kind === 'parked' ? 'only parking or for-sale pages'
    : pre.kind === 'different' ? 'a different site (title: ' + pre.title + ', ' + pre.date + ')'
    : pre.kind === 'untitled' ? 'pages that are not parking pages but carry no title'
    : pre.kind === 'fetch_failed' ? 'not known: the snapshot from before that date could not be fetched'
    : 'captures exist, but none could be read';
  el.appendChild(cpCardShell('archive', 'Archive history', d, a.ok ? [
    cpKv('First capture', a.first_capture || 'none'),
    cpKv('Latest capture', a.latest_capture || 'none'),
    cpKv('Months with captures', a.months_with_captures ? a.months_with_captures + ' of ' + a.months_span + ' months' : '0'),
    cpKv('Longest gap', (a.longest_gap || {}).months ? a.longest_gap.months + ' months (' + a.longest_gap.from + ' to ' + a.longest_gap.to + ')' : '-'),
    bars,
    (a.snapshots || []).length ? feEl('div', { class: 'mt-3 grid grid-cols-1 md:grid-cols-3 gap-2' }, a.snapshots.map(s =>
      feEl('div', { class: 'bg-gray-950 border border-gray-800 rounded px-3 py-2 min-w-0' },
        feEl('p', { class: 'text-[10px] text-gray-500 uppercase tracking-wide' }, s.role + ' snapshot, ' + s.date),
        s.ok ? [feEl('p', { class: 'text-xs text-gray-200 mt-1 break-words' }, 'title: ' + (s.title || '(none)')), feEl('p', { class: 'text-xs text-gray-400 break-words' }, 'og:site_name: ' + (s.og_site_name || '(none)')),
                s.parked ? feEl('p', { class: 'text-[10px] text-yellow-400 mt-1' }, 'parking or for-sale page: not compared') : null]
             : feEl('p', { class: 'text-xs ' + (s.fetch_failed ? 'text-red-400' : 'text-gray-500') + ' mt-1' }, s.fetch_failed ? 'snapshot fetch failed' : 'could not be read'),
        feEl('a', { href: s.replay_url, target: '_blank', rel: 'noopener noreferrer', class: 'text-[10px] text-amber-400 hover:underline' }, 'open in Wayback')))) : null,
    preText ? cpKv('Before registration', preText, pre.kind === 'different' ? 'text-yellow-400' : null) : null,
    feEl('p', { class: 'text-xs text-gray-400 mt-3' }, 'Title comparison, earliest against latest snapshot that is not a parking page' + ((tt.compared || []).length === 2 ? ' (' + tt.compared.join(' and ') + ')' : '') + ', with the domain\'s own words, the TLD and common words removed: ' + ttText),
    feEl('p', { class: 'text-[11px] text-gray-600 mt-1' }, 'Earliest words: ' + ((tt.earliest_tokens || []).join(', ') || 'none') + '. Latest words: ' + ((tt.latest_tokens || []).join(', ') || 'none') + '.'),
  ] : feEl('p', { class: 'text-sm text-gray-400' }, 'The Wayback CDX API did not answer, so archive history is unknown.'),
  { ok: !!a.ok, raw: { requests: a.requests, snapshots: a.snapshots, title_test: a.title_test, by_year: a.by_year }, source: 'Internet Archive Wayback CDX API (2 requests) and up to 3 snapshots' }));

  // Mail
  const m = c.mail || {};
  const dk = m.dkim || { checked: [], found: [] };
  const dkimText = dk.found && dk.found.length
    ? 'Checked common selectors (' + dk.checked.join(', ') + '): found ' + dk.found.join(', ') + '. Other selectors may also be in use.'
    : 'Checked common selectors (' + dk.checked.join(', ') + '): none found. DKIM may still be in use with another selector.';
  const tenant = m.tenant;
  el.appendChild(cpCardShell('mail', 'Mail', d, m.ok ? [
    cpKv('MX', (m.mx || []).map(x => x[1] + ' (pref ' + x[0] + ')').join(', ') || 'none published'),
    cpKv('Provider', m.provider === 'other' ? 'Other (not Microsoft 365 or Google Workspace)' : m.provider === 'none' ? 'None (no MX record)' : m.provider),
    tenant ? cpKv('Microsoft tenant ID', tenant.tenant_id ? tenant.tenant_id + (tenant.region ? ' (region ' + tenant.region + ')' : '') : (tenant.error_code ? 'none found (' + tenant.error_code + ')' : 'no answer'), tenant.tenant_id ? 'text-amber-300 font-mono' : null) : null,
    cpKv('SPF', m.spf || 'none published'),
    cpKv('DMARC', m.dmarc && m.dmarc.found ? m.dmarc.record + ' (policy ' + m.dmarc.policy + ')' : 'none published', m.dmarc && m.dmarc.found ? null : 'text-yellow-400'),
    cpKv('DKIM', dkimText),
    (m.markers || []).length ? feEl('div', { class: 'mt-3' }, feEl('p', { class: 'text-xs text-gray-500 uppercase tracking-wide mb-1' }, 'Markers in public DNS'),
      m.markers.map(mk => feEl('div', { class: 'mb-2' }, feEl('span', { class: 'text-xs bg-gray-800 px-2 py-1 rounded text-amber-300 break-all' }, mk.record), feEl('p', { class: 'text-xs text-gray-400 mt-1' }, mk.meaning)))) : null,
    tenant ? feEl('p', { class: 'text-xs text-gray-500 mt-2' }, 'Only the tenant ID is shown. Microsoft no longer offers an unauthenticated way to list the other domains in a tenant, so FalconEye does not try.') : null,
  ] : feEl('p', { class: 'text-sm text-gray-400' }, 'DNS did not answer.'),
  { ok: !!m.ok, raw: { dns: (d.raw || {}).dns, mail_auth: (d.raw || {}).mail_auth, oidc: (d.raw || {}).oidc }, source: 'public DNS; login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration when MX is Microsoft 365' }));

  // Website
  const w = c.website || {};
  const chain = (w.redirect_chain || []).map(h => h.url + ' → ' + h.status).join('  ');
  el.appendChild(cpCardShell('website', 'Website now', d, w.ok ? [
    !w.has_address ? feEl('p', { class: 'text-sm text-gray-400' }, 'The domain has no A or AAAA record, so there is no website to fetch.') : null,
    w.has_address ? cpKv('Final status', w.status ? w.status + ' at ' + (w.final_url || w.url) : (w.left_scope_to ? 'redirects to ' + w.left_scope_to + ' (another domain, not followed)' : (w.error || '-'))) : null,
    chain ? cpKv('Redirects', chain) : null,
    w.left_scope_to ? cpKv('Left the domain', w.left_scope_to + '. FalconEye never analyses a different registrable domain from this tab.', 'text-yellow-400') : null,
    w.has_address ? cpKv('Parked', w.parked ? 'yes, ' + (w.landing || 'parking page') : 'no', w.parked ? 'text-yellow-400' : 'text-green-400') : null,
    cpKv('Hosting IP', w.ip || '-'),
    cpKv('ASN', w.asn ? 'AS' + w.asn + (w.asn_holder ? ', ' + w.asn_holder : '') : '-'),
  ] : feEl('p', { class: 'text-sm text-gray-400' }, 'The website did not answer (' + (w.error || 'no response') + ').'),
  { ok: !!w.ok, raw: { redirect_chain: w.redirect_chain, final_url: w.final_url, status: w.status, error: w.error, ripestat: (d.raw || {}).network, pages_read: w.pages_read }, source: 'direct fetch locked to ' + d.domain + '; RIPEstat' }));

  // Identity strings
  const ids = (c.identity || {}).items || [];
  el.appendChild(cpCardShell('identity', 'Identity strings', d, ids.length ? feEl('div', { class: 'overflow-x-auto' }, feEl('table', { class: 'w-full text-sm' },
    feEl('thead', null, feEl('tr', { class: 'text-[10px] text-gray-500 uppercase tracking-wide text-left' }, feEl('th', { class: 'py-1 font-normal' }, 'Type'), feEl('th', { class: 'font-normal' }, 'Value'), feEl('th', { class: 'font-normal hidden sm:table-cell' }, 'Found on'))),
    feEl('tbody', null, ids.map(i => feEl('tr', { class: 'border-t border-gray-800/50 align-top' },
      feEl('td', { class: 'py-1 text-gray-500 pr-3 text-xs' }, CP_ID_LABELS[i.type] || i.type),
      feEl('td', { class: 'text-gray-200 break-words pr-3' }, i.value),
      feEl('td', { class: 'text-gray-500 text-xs hidden sm:table-cell break-all' }, i.source + ' (' + i.method + ')'))))))
    : feEl('p', { class: 'text-sm text-gray-400' }, 'No legal name, phone number, street address, licence number or site-domain email address found on the live site or the archived snapshots.'),
  { raw: ids, source: 'live site (home page and up to two contact pages) and the archived snapshots; regex and schema.org JSON-LD' }));

  // Collision
  const col = c.collision || {};
  el.appendChild(cpCardShell('collision', 'Identity collision', d, [
    !col.checked ? feEl('p', { class: 'text-sm text-gray-400' }, 'Not checked: no identity strings were found to compare.') : null,
    (col.collisions || []).map(x => feEl('div', { class: 'bg-red-950/40 border border-red-800 rounded p-3 mb-3' },
      feEl('p', { class: 'text-sm text-red-300 font-bold' }, x.domain + ' publishes ' + x.matched.length + ' of the same identifiers'),
      feEl('table', { class: 'w-full text-xs mt-2' }, feEl('tbody', null, x.matched.map(mm => feEl('tr', null,
        feEl('td', { class: 'text-gray-500 py-0.5 pr-3 align-top' }, CP_ID_LABELS[mm.type] || mm.type),
        feEl('td', { class: 'text-gray-200 break-words' }, mm.value))))))),
    col.checked && !(col.collisions || []).length ? feEl('p', { class: 'text-sm text-gray-300' }, 'No other domain checked publishes 2 or more of the same identifiers.') : null,
    col.checked ? cpKv('Related (1 match)', (col.related || []).length ? col.related.map(x => x.domain + ' (' + x.matched_labels.join(', ') + ')').join('; ') + '. Shown for reference; does not affect the verdict.' : 'none') : null,
    col.checked ? cpKv('Candidates', col.candidates_considered + ' similar domains considered (brand label "' + col.brand_label + '"), ' + col.resolving + ' registered and resolving, ' + col.fetched + ' had a page to read') : null,
    col.checked && col.wildcard_answers ? cpKv('Registry wildcards', col.wildcard_answers + ' candidates answered with the registry\'s wildcard address (unregistered names) and were dropped') : null,
    feEl('p', { class: 'text-xs text-gray-500 mt-2' }, col.rule || ''),
  ], { raw: { collisions: col.collisions, related: col.related }, source: 'Hunt permutation engine and brand-label variants (cap 50), a DNS lookup each, one page fetch for each that resolves' }));

  // Sources
  el.appendChild(cpCardShell('sources', 'Sources', d, [
    (d.sources || []).map(s => cpKv(s.label, s.ok ? 'responded' : 'no response', s.ok ? 'text-green-400' : 'text-red-400')),
    feEl('p', { class: 'text-xs text-gray-500 mt-2' }, d.responded + ' of ' + d.queried + ' sources responded. A verdict needs RDAP, DNS and at least 3 of the 4 signal groups (registration, archive, mail, website).'),
  ], { raw: d.sources }));
}

function cpCardTitle(key) {
  const f = CP_CARDS.find(x => x[0] === key);
  return f ? f[1] : key;
}

// ---- PDF ----

function cpPdf(d) {
  if (typeof fePdfReady !== 'function' || !fePdfReady()) { feToast('The PDF library did not load.', 'error'); return; }
  try {
    const st = fePdfNew();
    const c = d.cards || {};
    const stamp = feBothTimes(d.checked_at || feUtcIso());
    feBrandHeader(st, 'Counterparty Check, ' + d.domain, ['Checked ' + stamp, 'Describes consistency of the public record. Not a judgement of trustworthiness.']);
    const rgb = { green: FE_PDF.green, yellow: FE_PDF.amber, red: FE_PDF.red }[CP_VERDICT_COLOR[d.verdict]] || FE_PDF.muted;
    st.doc.setFillColor(rgb[0], rgb[1], rgb[2]); st.doc.rect(st.M, st.y, 1.8, 9, 'F');
    st.doc.setFont(FE_PDF.SANS, 'bold'); st.doc.setFontSize(15); st.doc.setTextColor(rgb[0], rgb[1], rgb[2]);
    st.doc.text(String(d.verdict), st.M + 4, st.y + 7); st.y += 11;
    for (const s of d.sentences || []) feText(st, s.text + (s.card ? ' [' + cpCardTitle(s.card) + ']' : ''), { size: 9.5, gapAfter: 0.5 });
    feText(st, d.responded + ' of ' + d.queried + ' sources responded' + ((d.sources || []).some(s => !s.ok && s.key === 'wayback_snapshots') ? ' (archive snapshot failed)' : '') + '.', { size: 8.5, color: FE_PDF.muted, gapAfter: 1 });
    const r = c.registration || {};
    feHeading(st, 'Registration');
    feKeyVal(st, 'Created', r.created || '-'); feKeyVal(st, 'Expires', r.expires || '-'); feKeyVal(st, 'Registrar', r.registrar || '-');
    feKeyVal(st, 'Status', (r.status || []).join(', ') || '-'); feKeyVal(st, 'Events', (r.events || []).map(e => e.action + ' ' + cpDate(e.date)).join(', ') || '-');
    const a = c.archive || {};
    feHeading(st, 'Archive history');
    if (a.ok) {
      feKeyVal(st, 'First capture', a.first_capture || 'none'); feKeyVal(st, 'Latest capture', a.latest_capture || 'none');
      feKeyVal(st, 'Months with captures', String(a.months_with_captures || 0)); feKeyVal(st, 'Longest gap', (a.longest_gap || {}).months ? a.longest_gap.months + ' months (' + a.longest_gap.from + ' to ' + a.longest_gap.to + ')' : '-');
      for (const s of a.snapshots || []) feKeyVal(st, s.role + ' ' + s.date, s.ok ? 'title: ' + (s.title || '(none)') + '; og:site_name: ' + (s.og_site_name || '(none)') + (s.parked ? '; parking or for-sale page, not compared' : '') : (s.fetch_failed ? 'snapshot fetch failed' : 'could not be read'));
      const pre = a.pre_registration;
      if (pre) feKeyVal(st, 'Before registration', pre.kind === 'parked' ? 'only parking or for-sale pages' : pre.kind === 'different' ? 'a different site (title: ' + pre.title + ', ' + pre.date + ')' : pre.kind === 'untitled' ? 'pages that are not parking pages but carry no title' : pre.kind === 'fetch_failed' ? 'not known: the snapshot from before that date could not be fetched' : 'captures exist, but none could be read');
      const tt = a.title_test || {};
      feKeyVal(st, 'Title comparison', (tt.evidence === 'none' ? 'no evidence either way' : tt.evidence === 'not_run' ? 'not run' : tt.evidence) + (tt.reason ? ' (' + tt.reason + ')' : ''));
    } else feText(st, 'The Wayback CDX API did not answer.', { size: 9.5 });
    const m = c.mail || {};
    feHeading(st, 'Mail');
    feKeyVal(st, 'MX', (m.mx || []).map(x => x[1]).join(', ') || 'none published'); feKeyVal(st, 'Provider', m.provider || '-');
    if (m.tenant) feKeyVal(st, 'Microsoft tenant ID', m.tenant.tenant_id || 'none found', { mono: true });
    feKeyVal(st, 'SPF', m.spf || 'none published'); feKeyVal(st, 'DMARC', m.dmarc && m.dmarc.found ? m.dmarc.record : 'none published');
    const dk = m.dkim || { checked: [], found: [] };
    feKeyVal(st, 'DKIM', dk.found && dk.found.length ? 'found ' + dk.found.join(', ') + ' (checked ' + dk.checked.join(', ') + '). Other selectors may also be in use.' : 'Checked common selectors (' + dk.checked.join(', ') + '): none found. DKIM may still be in use with another selector.');
    for (const mk of m.markers || []) feKeyVal(st, 'DNS marker', mk.record + '. ' + mk.meaning);
    const w = c.website || {};
    feHeading(st, 'Website now');
    feKeyVal(st, 'Status', w.status ? w.status + ' at ' + (w.final_url || w.url) : (w.left_scope_to ? 'redirects to ' + w.left_scope_to + ', not followed' : (w.error || (w.has_address ? '-' : 'no address'))));
    feKeyVal(st, 'Parked', w.parked ? 'yes' : 'no'); feKeyVal(st, 'Hosting', (w.ip || '-') + (w.asn ? ', AS' + w.asn + ' ' + (w.asn_holder || '') : ''));
    feHeading(st, 'Identity strings');
    const ids = (c.identity || {}).items || [];
    if (ids.length) feTable(st, [{ title: 'Type', kind: 'words' }, { title: 'Value', kind: 'words' }, { title: 'Found on', kind: 'words' }], ids.map(i => [CP_ID_LABELS[i.type] || i.type, i.value, i.source]));
    else feText(st, 'None found.', { size: 9.5 });
    const col = c.collision || {};
    feHeading(st, 'Identity collision');
    if (!col.checked) feText(st, 'Not checked: no identity strings to compare.', { size: 9.5 });
    for (const x of col.collisions || []) feKeyVal(st, x.domain, x.matched.map(mm => (CP_ID_LABELS[mm.type] || mm.type) + ': ' + mm.value).join('; '));
    if (col.checked && !(col.collisions || []).length) feText(st, 'No other domain checked publishes 2 or more of the same identifiers.', { size: 9.5 });
    if (col.rule) feText(st, col.rule, { size: 8.5, color: FE_PDF.muted });
    feHeading(st, 'Sources');
    for (const s of d.sources || []) feKeyVal(st, s.label, s.ok ? 'responded' : 'no response');
    feFooterAll(st, ['Generated by FalconEye ' + ((FE_CONFIG && FE_CONFIG.appVersion) || '') + ' · ' + feBothTimes(feUtcIso()), 'Counterparty Check of ' + d.domain + ', checked ' + (d.checked_at || '')]);
    st.doc.save('falconeye-counterparty-' + feSanitizeName(d.domain) + '-' + fePdfDate() + '.pdf');
  } catch (e) {
    console.error('Counterparty PDF failed:', e);
    feToast('Could not generate the PDF: ' + e.message, 'error');
  }
}

document.addEventListener('DOMContentLoaded', () => { try { initCounterparty(); } catch (e) { /* ignore */ } });
