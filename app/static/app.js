// ============================================================================
//  Navigation registry (v3.15.0), SINGLE source of truth for the sidebar,
//  the mobile drawer, the command palette, and the Home launcher grid. Every
//  one of those renders from this data, so reordering/regrouping tools (or
//  adding tool #19, Phone OSINT is already flagged as next) only means
//  editing this array once; the four nav surfaces cannot drift out of sync
//  with each other because none of them hand-maintains its own copy.
//
//  Grouping rationale (so a future edit can sanity-check against it): IDENTITY
//  resolves a person/account, INFRASTRUCTURE resolves infrastructure,
//  THREAT-INTEL is standing situational awareness rather than a per-target
//  lookup, ARTIFACTS analyzes an artifact the investigator already has in
//  hand, FINANCIAL is wallets/corporate, TOOLS is the research helper, and
//  the two ungrouped pages (News, Contact) are non-investigation pages,
//  placed last on purpose.
// ============================================================================

const NAV_GROUPS = [
  { key: 'identity', label: 'Identity', tabs: [
    { id: 'username', label: 'Username', desc: 'Find a username across 965 platforms',
      icon: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>' },
    { id: 'telegram', label: 'Telegram', desc: 'Resolve any Telegram user, bot, or channel',
      icon: '<path d="m22 2-11 11"/><path d="M22 2 15 22l-4-9-9-4 20-7z"/>' },
    { id: 'breach', label: 'Breach Check', desc: 'Email/password/domain exposure via HIBP',
      icon: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>' },
    { id: 'email', label: 'Email Header', desc: 'Auth checks, hop analysis, BEC detection',
      icon: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m2 7 10 6 10-6"/>' },
    { id: 'sockpuppet', label: 'Sock Puppet Generator', desc: 'Build a fictional research persona and dossier',
      icon: '<path d="M2 12s3-5 10-5 10 5 10 5"/><circle cx="8.5" cy="12" r="1.6"/><circle cx="15.5" cy="12" r="1.6"/>' },
  ]},
  { key: 'infrastructure', label: 'Infrastructure', tabs: [
    { id: 'domain', label: 'Domain', desc: 'RDAP, DNS, certificate transparency, ASN',
      icon: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>' },
    { id: 'ip', label: 'IP Reputation', desc: 'Multi-source reputation, consensus verdict',
      icon: '<rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 18h.01"/><path d="M10 18h.01"/>' },
    { id: 'url', label: 'URL Expander', desc: "Follow a short URL's full redirect chain",
      icon: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>' },
    { id: 'scanner', label: 'Phishing', desc: 'Fingerprint phishing kits, extract IOCs',
      icon: '<path d="M18 8a3 3 0 0 0-3-3h-2a3 3 0 0 0-3 3v9a3 3 0 0 1-3 3"/><path d="M18 8v9a3 3 0 0 0 6 0v-1"/>' },
    { id: 'routemap', label: 'Route Map', desc: 'Map the real network path to a target',
      icon: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="m8 8 3 3-3 3"/><path d="m16 16-3-3 3-3"/>' },
    { id: 'attacksurface', label: 'Attack Surface', desc: 'Map a domain you control (one-time report)',
      icon: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/>' },
    { id: 'hunt', label: 'Phishing Hunt', desc: 'Find domains impersonating a brand',
      icon: '<path d="m21 21-4.3-4.3"/><circle cx="11" cy="11" r="7"/><path d="M11 8v6M8 11h6"/>' },
  ]},
  { key: 'threat-intel', label: 'Threat Intel', tabs: [
    { id: 'ransomware', label: 'Ransomware Watch', desc: 'Global + PH/SEA ransomware victim tracking',
      icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>' },
  ]},
  { key: 'artifacts', label: 'Artifacts', tabs: [
    { id: 'qr', label: 'QR', desc: 'Decode QR codes from an image or data URI',
      icon: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="4" height="4"/>' },
    { id: 'image', label: 'Image', desc: 'Reverse image search (Google Lens, Yandex)',
      icon: '<rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/>' },
    { id: 'decoder', label: 'Script Decoder', desc: 'Deobfuscate PowerShell, JS, VBA, Base64',
      icon: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>' },
  ]},
  { key: 'financial', label: 'Financial', tabs: [
    { id: 'crypto', label: 'Crypto', desc: 'Trace Bitcoin, Ethereum, USDT TRC20 wallets',
      icon: '<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M16 12h.01"/><path d="M2 10h20"/>' },
    { id: 'prospect', label: 'Company', desc: 'Identity, news, hiring, ad transparency',
      icon: '<rect x="2" y="7" width="20" height="14" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>' },
    { id: 'counterparty', label: 'Counterparty Check', desc: 'Is the organisation behind a domain consistent?',
      icon: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="m16 11 2 2 4-4"/>' },
  ]},
  { key: 'tools', label: 'Tools', tabs: [
    { id: 'dorks', label: 'Dork Gen', desc: 'Google dork queries from plain language',
      icon: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>' },
    { id: 'casefile', label: 'Case File', desc: 'Pin results, hash, time-stamp and export a case',
      icon: '<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.7-.9L9.6 3.9A2 2 0 0 0 7.9 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/><path d="m9 13 2 2 4-4"/>' },
  ]},
];

// Operator settings, injected server-side by render_index() in app/main.py.
// Absent only if the page was opened straight off disk, so every read falls
// back to the public instance's values.
const FE_CONFIG = (typeof window !== 'undefined' && window.FALCONEYE_CONFIG) || {};
const CONTACT_ENABLED = FE_CONFIG.contactEnabled !== false;

const UNGROUPED_TABS = [
  // Contact drops out entirely when the operator disables it. This is the one
  // place it is declared, so removing it here removes it from the nav, the
  // command palette, the launcher grid and VALID_TABS at once, which is what
  // makes #contact fall back to home instead of showing an empty panel. The
  // panel itself is stripped from the HTML server-side, so the operator's
  // address is not in the page source either.
  ...(CONTACT_ENABLED ? [
    { id: 'contact', label: 'Contact', desc: 'Report a bug or suggest a feature',
      icon: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>' },
  ] : []),
];

const HOME_TAB = { id: 'home', label: 'Home', desc: 'Landing page and tool launcher',
  icon: '<path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>' };

// Flat index (home + every grouped/ungrouped tab), each tagged with its group
// label, this is what VALID_TABS, the command palette, and the launcher grid
// all derive from, so there is exactly one place a tab's metadata lives.
const ALL_NAV_ENTRIES = [
  { ...HOME_TAB, groupLabel: null },
  ...NAV_GROUPS.flatMap(g => g.tabs.map(t => ({ ...t, groupLabel: g.label }))),
  ...UNGROUPED_TABS.map(t => ({ ...t, groupLabel: null })),
];

function navIconSvg(paths, size) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${paths}</svg>`;
}

function sidebarItemHtml(tab) {
  return `<button type="button" class="tab-btn sidebar-item border-l-2 border-transparent text-gray-400 hover:text-white text-sm touch-manipulation" data-tab="${tab.id}" data-tooltip="${escapeAttr(tab.label)}">
    ${navIconSvg(tab.icon, 16)}<span class="nav-label truncate">${escapeHtml(tab.label)}</span>
  </button>`;
}

function drawerItemHtml(tab) {
  return `<button type="button" class="tab-btn drawer-item border-l-2 border-transparent text-gray-300 hover:bg-gray-900 touch-manipulation" data-tab="${tab.id}" data-search="${escapeAttr(tab.label.toLowerCase())}">
    ${navIconSvg(tab.icon, 18)}<span class="text-sm">${escapeHtml(tab.label)}</span>
  </button>`;
}

function renderSidebarNav() {
  const el = document.getElementById('sidebar-nav');
  if (!el) return;
  let html = sidebarItemHtml(HOME_TAB);
  NAV_GROUPS.forEach(g => {
    html += `<div class="nav-group-label sidebar-group-label text-[10px] text-gray-600 uppercase tracking-wider">${escapeHtml(g.label)}</div>`;
    html += g.tabs.map(sidebarItemHtml).join('');
  });
  html += '<div class="border-t border-gray-800 my-2"></div>';
  html += UNGROUPED_TABS.map(sidebarItemHtml).join('');
  el.innerHTML = html;
}

function renderDrawerNav() {
  const el = document.getElementById('drawer-nav');
  if (!el) return;
  let html = `<div data-group-wrap>${drawerItemHtml(HOME_TAB)}</div>`;
  NAV_GROUPS.forEach(g => {
    html += `<div data-group-wrap>
      <div class="nav-group-label drawer-group-label text-[10px] text-gray-600 uppercase tracking-wider">${escapeHtml(g.label)}</div>
      ${g.tabs.map(drawerItemHtml).join('')}
    </div>`;
  });
  html += `<div class="border-t border-gray-800 my-2"></div>`;
  html += `<div data-group-wrap>${UNGROUPED_TABS.map(drawerItemHtml).join('')}</div>`;
  el.innerHTML = html;
}

function renderHomeLauncherGrid() {
  const el = document.getElementById('home-launcher-grid');
  if (!el) return;
  const cards = ALL_NAV_ENTRIES.filter(t => t.id !== 'home').map(t => `
    <button type="button" class="launcher-card bg-gray-900 border border-gray-800 hover:border-amber-400 rounded p-4 text-left touch-manipulation" data-tab="${t.id}">
      <div class="flex items-center gap-2 mb-1.5 text-amber-400">${navIconSvg(t.icon, 16)}<span class="text-sm font-bold text-white">${escapeHtml(t.label)}</span></div>
      <p class="text-xs text-gray-500">${escapeHtml(t.desc)}</p>
    </button>`).join('');
  el.innerHTML = cards;
}

// Each render is isolated: an error thrown by one (a bad tab entry, an
// unexpected null container) must not stop the *rest* of this file from
// running, everything below this point (hash routing, the drawer/palette
// wiring) is a separate top-level statement in the same script, so one
// uncaught exception here would otherwise silently take all of it down too.
try { renderSidebarNav(); } catch (e) { console.error('renderSidebarNav failed:', e); }
try { renderDrawerNav(); } catch (e) { console.error('renderDrawerNav failed:', e); }
try { renderHomeLauncherGrid(); } catch (e) { console.error('renderHomeLauncherGrid failed:', e); }

// Launcher-grid cards navigate but never prefill/auto-run (unlike
// .example-card), delegated, mirrors the .example-card handler's idiom.
// Deliberately NOT given the .tab-btn class itself (which carries a
// `background: none` reset elsewhere) so the card's own bg-gray-900 renders.
document.body.addEventListener('click', (e) => {
  const card = e.target.closest('.launcher-card');
  if (!card) return;
  const tab = card.dataset.tab;
  if (!tab) return;
  const btn = document.querySelector(`.tab-btn[data-tab="${tab}"]`);
  if (btn) btn.click();
});

// ---- Hash-based tab routing ----
// Tab name <-> URL hash <-> visible tab content
// Browser back/forward buttons walk through the hash history natively.

const VALID_TABS = ALL_NAV_ENTRIES.map(t => t.id);
const DEFAULT_TAB = 'home';

// v3.18.0 Ransomware Watch sub-view routing. Declared here (not down with
// the rest of the ransomware code) because showTab(getTabFromHash()) at the
// bottom of this routing block runs before the script reaches line ~6000+ -
// a `var` declared down there is still undefined at that point (hoisting
// only lifts the name, not the assignment), which threw
// "Cannot read properties of undefined (reading 'includes')" on page load.
const RW_SUBVIEWS = ['overview', 'regional', 'feed', 'groups', 'watchlist'];
const RW_DEFAULT_SUBVIEW = 'overview';

// v3.19.0 tab-level time range selector. Same hoisting-safety reasoning as
// RW_SUBVIEWS above - declared here because getRwRangeFromHash() is reached
// synchronously from showTab() at the bottom of this routing block.
const RW_RANGES = ['30d', '90d', '12mo', 'ytd', 'all'];
const RW_DEFAULT_RANGE = '12mo';
const RW_RANGE_LABELS = { '30d': 'Last 30 days', '90d': 'Last 90 days', '12mo': 'Last 12 months', 'ytd': 'Year to date', 'all': 'All time' };

// Panel data cache (fetched once per load, re-rendered per range change
// without a refetch) - declared here, not down with the rest of the
// ransomware code, for the same hoisting reason as RW_SUBVIEWS/RW_RANGES
// above: rwApplyRange() reads this synchronously from the initial
// showTab(getTabFromHash()) call at the bottom of this file's routing
// block, which runs before a `var` declared later would have its
// assignment executed yet.
var _rwData = {};

function showTab(tabName) {
  if (!VALID_TABS.includes(tabName)) {
    tabName = DEFAULT_TAB;
  }

  document.querySelectorAll('.tab-content').forEach(el => {
    el.classList.add('hidden');
  });

  const targetContent = document.getElementById(`tab-${tabName}`);
  if (targetContent) {
    targetContent.classList.remove('hidden');
  }

  document.querySelectorAll('.tab-btn').forEach(btn => {
    if (btn.dataset.tab === tabName) {
      btn.classList.remove('border-transparent', 'text-gray-400');
      btn.classList.add('border-amber-400', 'text-amber-400');
    } else {
      btn.classList.remove('border-amber-400', 'text-amber-400');
      btn.classList.add('border-transparent', 'text-gray-400');
    }
  });

  // Scroll to top so a user who scrolled down on a long result doesn't land mid-page on the next tab
  window.scrollTo({ top: 0, behavior: 'instant' });

  if (tabName === 'breach') loadBreachRecent();
  if (tabName === 'routemap') initRouteMap();
  if (tabName === 'attacksurface') initAttackSurface();
  if (tabName === 'hunt') initPhishingHunt();
  if (tabName === 'sockpuppet') initSockpuppet();
  // v3.40.0 tabs live in their own files (casefile.js, counterparty.js).
  if (tabName === 'casefile' && typeof initCaseFile === 'function') initCaseFile();
  if (tabName === 'counterparty' && typeof initCounterparty === 'function') initCounterparty();
  if (tabName === 'ransomware') {
    showRwSubview(getRwSubviewFromHash());
    syncRwRangeSelect();
    rwApplyRange(getRwRangeFromHash()); // re-render from cache if already loaded; no-op before first load
    loadRansomwareTab();
  }

  // v3.15.0 nav: the drawer isn't persistent on screen like the sidebar, so
  // keep the current tool's name visible in the mobile bar; and dismiss the
  // drawer/palette on navigation (selecting a tab is the natural close action).
  const mobileName = document.getElementById('mobile-tool-name');
  if (mobileName) {
    const entry = ALL_NAV_ENTRIES.find(t => t.id === tabName);
    mobileName.textContent = entry ? entry.label : 'Home';
  }
  closeDrawer();
  closePalette();
}

function getTabFromHash() {
  const hash = window.location.hash.replace(/^#/, '').toLowerCase().trim();
  // Ransomware Watch uses a compound hash (#ransomware/feed) for sub-view
  // routing (v3.18.0) - only the part before '/' identifies the tab.
  const tabPart = hash.split('/')[0];
  return tabPart || DEFAULT_TAB;
}

// Tab button clicks: update the hash. The hashchange event handler renders the tab.
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', (e) => {
    e.preventDefault();
    const tabName = btn.dataset.tab;
    if (!tabName) return;

    if (getTabFromHash() !== tabName) {
      window.location.hash = `#${tabName}`;
      // hashchange listener below will call showTab()
    } else {
      showTab(tabName);
    }
  });
});

// Browser back/forward buttons fire hashchange. So does setting window.location.hash above.
window.addEventListener('hashchange', () => {
  showTab(getTabFromHash());
});

// Initial render on page load: read the hash or default to Home.
showTab(getTabFromHash());

// ============================================================================
//  Sidebar collapse toggle (v3.15.0)
// ============================================================================

function isSidebarCollapsed() {
  const override = document.documentElement.getAttribute('data-sidebar-collapsed');
  if (override === 'true') return true;
  if (override === 'false') return false;
  // No explicit override yet: CSS default is collapsed 1024-1279px, expanded >=1280px.
  return !window.matchMedia('(min-width: 1280px)').matches;
}

document.getElementById('sidebar-collapse-toggle')?.addEventListener('click', () => {
  const next = !isSidebarCollapsed();
  document.documentElement.setAttribute('data-sidebar-collapsed', String(next));
  document.cookie = 'fe_sidebar_collapsed=' + next + '; path=/; max-age=' + (365 * 24 * 3600) + '; SameSite=Lax';
  const toggle = document.getElementById('sidebar-collapse-toggle');
  if (toggle) toggle.setAttribute('title', next ? 'Expand sidebar' : 'Collapse sidebar');
});

document.getElementById('sidebar-search-btn')?.addEventListener('click', () => openPalette());

// Collapsed-rail tooltip: a single shared `position: fixed` element positioned
// by JS on hover, not a per-item CSS ::after. A ::after was tried first and
// rejected, #sidebar needs `overflow-y: auto` for independent scroll, and
// per the CSS overflow spec that silently forces overflow-x to `auto` too, so
// a ::after trying to escape via `left: 100%` got clipped at the sidebar's
// own edge. `position: fixed` escapes every scrolling ancestor instead. Only
// wired at all where hover is meaningful (a real pointer, not touch), gated
// on the (hover:hover)/(pointer:fine) media features, never on UA.
if (window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
  const navTooltip = document.getElementById('nav-tooltip');
  document.getElementById('sidebar-nav')?.addEventListener('mouseover', (e) => {
    const item = e.target.closest('.sidebar-item[data-tooltip]');
    if (!item || !navTooltip || !isSidebarCollapsed()) return;
    const rect = item.getBoundingClientRect();
    navTooltip.textContent = item.dataset.tooltip;
    navTooltip.style.left = (rect.right + 8) + 'px';
    navTooltip.style.top = (rect.top + rect.height / 2) + 'px';
    navTooltip.style.transform = 'translateY(-50%)';
    navTooltip.classList.remove('hidden');
  });
  document.getElementById('sidebar-nav')?.addEventListener('mouseout', (e) => {
    if (e.target.closest('.sidebar-item[data-tooltip]')) navTooltip?.classList.add('hidden');
  });
}

// ============================================================================
//  Mobile bottom-sheet drawer (v3.15.0)
//  Focus-trapped while open; focus returns to the trigger button on close.
// ============================================================================

function focusableIn(container) {
  return Array.from(container.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'))
    .filter(el => !el.disabled && el.offsetParent !== null);
}

function trapFocusKeydown(container, e) {
  if (e.key !== 'Tab') return;
  const focusables = focusableIn(container);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

function openDrawer() {
  const drawer = document.getElementById('mobile-drawer');
  const backdrop = document.getElementById('drawer-backdrop');
  const trigger = document.getElementById('drawer-trigger');
  if (!drawer || drawer.dataset.open === 'true') return;
  drawer.dataset.open = 'true';
  drawer.classList.remove('hidden');
  drawer.setAttribute('aria-hidden', 'false');
  void drawer.offsetHeight; // force reflow so the slide-up transition actually plays
  drawer.classList.remove('translate-y-full');
  backdrop?.classList.remove('hidden');
  trigger?.setAttribute('aria-expanded', 'true');
  const search = document.getElementById('drawer-search');
  if (search) { search.value = ''; renderDrawerFilter(''); }
  setTimeout(() => search?.focus(), 50);
}

function closeDrawer() {
  const drawer = document.getElementById('mobile-drawer');
  const backdrop = document.getElementById('drawer-backdrop');
  const trigger = document.getElementById('drawer-trigger');
  if (!drawer || drawer.dataset.open !== 'true') return;
  drawer.dataset.open = 'false';
  drawer.classList.add('translate-y-full');
  drawer.setAttribute('aria-hidden', 'true');
  backdrop?.classList.add('hidden');
  trigger?.setAttribute('aria-expanded', 'false');
  // Wait for the slide-out transition (duration-200) before removing it from
  // layout/the a11y tree, removing `hidden` immediately would make it vanish
  // instead of sliding away, and leaving it un-hidden the whole time would let
  // a keyboard user tab into off-screen content.
  setTimeout(() => { if (drawer.dataset.open !== 'true') drawer.classList.add('hidden'); }, 220);
  // The drawer has exactly one entry point (this trigger button), so, unlike
  // the command palette, which can open from several places, focus always
  // returns here rather than to a captured "last focus" (which is fragile:
  // programmatic vs. real-user clicks don't move DOM focus identically).
  trigger?.focus();
}

function renderDrawerFilter(query) {
  const q = query.trim().toLowerCase();
  document.querySelectorAll('#drawer-nav [data-group-wrap]').forEach(wrap => {
    let anyVisible = false;
    wrap.querySelectorAll('.drawer-item').forEach(item => {
      const match = !q || (item.dataset.search || '').includes(q);
      item.classList.toggle('hidden', !match);
      if (match) anyVisible = true;
    });
    const label = wrap.querySelector('.drawer-group-label');
    if (label) label.classList.toggle('hidden', !anyVisible);
    wrap.classList.toggle('hidden', !anyVisible);
  });
}

document.getElementById('drawer-trigger')?.addEventListener('click', openDrawer);
document.getElementById('drawer-close')?.addEventListener('click', closeDrawer);
document.getElementById('drawer-backdrop')?.addEventListener('click', closeDrawer);
document.getElementById('drawer-search')?.addEventListener('input', (e) => renderDrawerFilter(e.target.value));
document.getElementById('mobile-drawer')?.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { e.preventDefault(); closeDrawer(); return; }
  trapFocusKeydown(document.getElementById('mobile-drawer'), e);
});

// ============================================================================
//  Command palette (v3.15.0), Cmd+K (Mac) / Ctrl+K (elsewhere). Keyboard-only
//  by design: the daily-driver path for anyone who already knows the tool.
// ============================================================================

let paletteLastFocus = null;
let paletteActiveIndex = 0;
let paletteMatches = [];

function paletteResultHtml(entry, active) {
  const sub = entry.groupLabel ? `<span class="text-gray-600"> · ${escapeHtml(entry.groupLabel)}</span>` : '';
  return `<button type="button" class="palette-item text-gray-200 hover:bg-gray-800" data-tab="${entry.id}" data-active="${active}">
    ${navIconSvg(entry.icon, 15)}<span class="text-sm">${escapeHtml(entry.label)}${sub}</span>
  </button>`;
}

function renderPaletteResults(query) {
  const q = query.trim().toLowerCase();
  paletteMatches = !q ? ALL_NAV_ENTRIES : ALL_NAV_ENTRIES.filter(t =>
    t.label.toLowerCase().includes(q) || (t.desc || '').toLowerCase().includes(q) || (t.groupLabel || '').toLowerCase().includes(q));
  paletteActiveIndex = 0;
  const el = document.getElementById('palette-results');
  if (!el) return;
  el.innerHTML = paletteMatches.length
    ? paletteMatches.map((t, i) => paletteResultHtml(t, i === 0)).join('')
    : '<p class="text-xs text-gray-500 px-4 py-3">No matching tool.</p>';
}

function paletteSetActive(index) {
  const items = document.querySelectorAll('#palette-results .palette-item');
  if (!items.length) return;
  paletteActiveIndex = (index + items.length) % items.length;
  items.forEach((el, i) => el.setAttribute('data-active', String(i === paletteActiveIndex)));
  items[paletteActiveIndex].scrollIntoView({ block: 'nearest' });
}

function paletteActivate(index) {
  const tab = paletteMatches[index]?.id;
  if (!tab) return;
  const btn = document.querySelector(`.tab-btn[data-tab="${tab}"]`);
  if (btn) btn.click();
  closePalette();
}

function openPalette() {
  const palette = document.getElementById('cmd-palette');
  const backdrop = document.getElementById('palette-backdrop');
  if (!palette || palette.dataset.open === 'true') return;
  paletteLastFocus = document.activeElement;
  palette.dataset.open = 'true';
  palette.classList.remove('hidden');
  backdrop?.classList.remove('hidden');
  const input = document.getElementById('palette-input');
  if (input) input.value = '';
  renderPaletteResults('');
  setTimeout(() => input?.focus(), 20);
}

function closePalette() {
  const palette = document.getElementById('cmd-palette');
  const backdrop = document.getElementById('palette-backdrop');
  if (!palette || palette.dataset.open !== 'true') return;
  palette.dataset.open = 'false';
  palette.classList.add('hidden');
  backdrop?.classList.add('hidden');
  paletteLastFocus?.focus();
}

document.getElementById('palette-backdrop')?.addEventListener('click', closePalette);
document.getElementById('palette-input')?.addEventListener('input', (e) => renderPaletteResults(e.target.value));
document.getElementById('palette-results')?.addEventListener('click', (e) => {
  const item = e.target.closest('.palette-item');
  if (!item) return;
  const idx = Array.from(document.querySelectorAll('#palette-results .palette-item')).indexOf(item);
  paletteActivate(idx);
});
document.getElementById('cmd-palette')?.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { e.preventDefault(); closePalette(); }
  else if (e.key === 'ArrowDown') { e.preventDefault(); paletteSetActive(paletteActiveIndex + 1); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); paletteSetActive(paletteActiveIndex - 1); }
  else if (e.key === 'Enter') { e.preventDefault(); paletteActivate(paletteActiveIndex); }
  else { trapFocusKeydown(document.getElementById('cmd-palette'), e); }
});

// Global shortcut: Cmd+K (Mac) / Ctrl+K (elsewhere). Keyboard-only, no touch
// affordance by design, matches how power users expect it in other tools.
document.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    const palette = document.getElementById('cmd-palette');
    if (palette?.dataset.open === 'true') closePalette();
    else openPalette();
  }
});

// ---- PHT timezone formatter ----
function fmtPHT(utcString) {
  if (!utcString) return '';
  try {
    let d;
    if (typeof utcString === 'number') {
      d = new Date(utcString);
    } else {
      const s = String(utcString);
      d = new Date(s.includes('T') || s.includes('Z') ? s : s.replace(' ', 'T') + 'Z');
    }
    if (isNaN(d)) return String(utcString).slice(0, 16);
    return d.toLocaleString('en-PH', {
      timeZone: 'Asia/Manila',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).replace(',', '');
  } catch {
    return String(utcString).slice(0, 16);
  }
}

// ---- Crypto Workbench ----
document.getElementById('crypto-btn').addEventListener('click', runCryptoLookup);
document.getElementById('crypto-address').addEventListener('keydown', e => {
  if (e.key === 'Enter') runCryptoLookup();
});

async function runCryptoLookup() {
  const address = document.getElementById('crypto-address').value.trim();
  const resultEl = document.getElementById('crypto-result');
  const summaryEl = document.getElementById('crypto-summary');
  const timelineEl = document.getElementById('crypto-timeline');
  const graphEl = document.getElementById('crypto-graph');

  if (!address) return;

  summaryEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Fetching blockchain data...</p>';
  timelineEl.innerHTML = '';
  graphEl.innerHTML = '';
  resultEl.classList.remove('hidden');

  try {
    const res = await fetch(`/api/crypto/lookup/${encodeURIComponent(address)}`);
    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      summaryEl.innerHTML = `<p class="text-red-400 text-sm">Unexpected response from server (HTTP ${res.status}). If this persists, the API may be rate-limited.</p>`;
      return;
    }
    const data = await res.json();

    if (!res.ok) {
      summaryEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${data.detail}</p>`;
      return;
    }

    renderCryptoSummary(summaryEl, data);
    renderTimeline(timelineEl, data);
    renderGraph(graphEl, data, address);

  } catch (e) {
    summaryEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${e.message}</p>`;
  }
}

function renderCryptoSummary(el, data) {
  const chain = data.chain;
  let balanceStr = '';
  if (chain === 'BTC') balanceStr = `${data.balance_btc} BTC`;
  else if (chain === 'ETH') balanceStr = `${data.balance_eth} ETH`;
  else if (chain === 'USDT-TRC20') balanceStr = `${data.usdt_balance} USDT`;

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center gap-3 mb-4">
        <span class="brand-badge text-sm px-3 py-1">${chain}</span>
        <span class="text-xs text-gray-400 break-all">${data.address}</span>
      </div>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Balance</p>
          <p class="text-amber-400 font-bold">${balanceStr}</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Transactions</p>
          <p class="text-white font-bold">${data.tx_count}</p>
        </div>
        ${data.received_btc !== undefined ? `
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Total Received</p>
          <p class="text-green-400 font-bold">${data.received_btc} BTC</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Total Sent</p>
          <p class="text-red-400 font-bold">${data.spent_btc} BTC</p>
        </div>` : ''}
        ${data.first_seen ? `
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">First Seen (PHT)</p>
          <p class="text-gray-300 text-xs">${fmtPHT(data.first_seen)}</p>
        </div>` : ''}
      </div>
    </div>`;
}

function renderTimeline(el, data) {
  const txs = data.transactions || [];
  if (txs.length === 0) {
    el.innerHTML = '<p class="text-gray-500 text-sm">No transactions found.</p>';
    return;
  }

  el.innerHTML = txs.map(tx => {
    const isIn = tx.is_received;
    const dirClass = isIn ? 'tx-in' : 'tx-out';
    const dirLabel = isIn
      ? '<span class="text-green-400 font-bold">IN</span>'
      : '<span class="text-red-400 font-bold">OUT</span>';

    let amountStr = '';
    if (tx.balance_change !== undefined) {
      amountStr = `${(tx.balance_change / 1e8).toFixed(8)} BTC`;
    } else if (tx.value_eth !== undefined) {
      amountStr = `${tx.value_eth} ETH`;
    } else if (tx.amount_usdt !== undefined) {
      amountStr = `${tx.amount_usdt} USDT`;
    }

    const timeStr = fmtPHT(tx.time);

    const counterparty = tx.from || tx.sender || tx.recipient || '';
    const shortCounterparty = counterparty ? counterparty.slice(0, 16) + '...' : '';

    return `
      <div class="tx-row ${dirClass}">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            ${dirLabel}
            <span class="text-amber-300 font-bold">${amountStr}</span>
            ${shortCounterparty ? `<span class="text-gray-500 text-xs">${isIn ? 'from' : 'to'} ${shortCounterparty}</span>` : ''}
          </div>
          <span class="text-gray-600 text-xs">${timeStr}</span>
        </div>
        <p class="text-gray-600 text-xs mt-1 truncate">${tx.hash || ''}</p>
      </div>`;
  }).join('');
}

function renderGraph(container, data, targetAddress) {
  const txs = data.transactions || [];
  if (txs.length === 0) {
    container.innerHTML = '<p class="text-gray-500 text-sm p-4">No transactions to graph.</p>';
    return;
  }

  const nodeMap = new Map();
  const links = [];

  const addNode = (id, type) => {
    if (!nodeMap.has(id)) {
      nodeMap.set(id, { id, type, short: id.slice(0, 8) + '...' });
    }
  };

  addNode(targetAddress, 'target');

  txs.slice(0, 30).forEach(tx => {
    const counterparty = tx.from || tx.sender || tx.to || tx.recipient;
    if (!counterparty || counterparty === targetAddress) return;
    addNode(counterparty, 'counterparty');
    links.push({
      source: tx.is_received ? counterparty : targetAddress,
      target: tx.is_received ? targetAddress : counterparty,
      amount: tx.balance_change || tx.value_eth || tx.amount_usdt || 0,
    });
  });

  const nodes = Array.from(nodeMap.values());
  const width = container.clientWidth || 800;
  const height = 400;

  container.innerHTML = '';
  const svg = d3.select(container)
    .append('svg')
    .attr('viewBox', `0 0 ${width} ${height}`);

  const simulation = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(links).id(d => d.id).distance(100))
    .force('charge', d3.forceManyBody().strength(-300))
    .force('center', d3.forceCenter(width / 2, height / 2))
    .force('collision', d3.forceCollide(30));

  svg.append('defs').append('marker')
    .attr('id', 'arrow')
    .attr('viewBox', '0 -5 10 10')
    .attr('refX', 20)
    .attr('refY', 0)
    .attr('markerWidth', 6)
    .attr('markerHeight', 6)
    .attr('orient', 'auto')
    .append('path')
    .attr('d', 'M0,-5L10,0L0,5')
    .attr('fill', '#4b5563');

  const link = svg.append('g')
    .selectAll('line')
    .data(links)
    .join('line')
    .attr('class', 'link')
    .attr('marker-end', 'url(#arrow)');

  const node = svg.append('g')
    .selectAll('g')
    .data(nodes)
    .join('g')
    .attr('class', d => `node ${d.type}`)
    .call(d3.drag()
      .on('start', (event, d) => { if (!event.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on('drag', (event, d) => { d.fx = event.x; d.fy = event.y; })
      .on('end', (event, d) => { if (!event.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; })
    );

  node.append('circle')
    .attr('r', d => d.type === 'target' ? 14 : 8)
    .attr('fill', d => d.type === 'target' ? '#fbbf24' : d.type === 'exchange' ? '#60a5fa' : '#374151');

  node.append('text')
    .attr('x', 0)
    .attr('y', d => d.type === 'target' ? 26 : 20)
    .attr('text-anchor', 'middle')
    .text(d => d.short);

  node.append('title').text(d => d.id);

  simulation.on('tick', () => {
    link
      .attr('x1', d => d.source.x)
      .attr('y1', d => d.source.y)
      .attr('x2', d => d.target.x)
      .attr('y2', d => d.target.y);
    node.attr('transform', d => `translate(${d.x},${d.y})`);
  });
}

// ---- Phishing Scanner ----
document.getElementById('scan-btn').addEventListener('click', async () => {
  const url = document.getElementById('scan-url').value.trim();
  const html = document.getElementById('scan-html').value.trim();
  const deepEl = document.getElementById('scan-deep');
  const resultEl = document.getElementById('scan-result');

  if (!url && !html) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Provide a URL or HTML source.</p>';
    resultEl.classList.remove('hidden');
    return;
  }

  // Same form, same button: the toggle upgrades this run to the full pipeline.
  if (deepEl && deepEl.checked) {
    return runKitReport(url, html, resultEl);
  }

  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Scanning...</p>';
  resultEl.classList.remove('hidden');

  try {
    const res = await fetch('/api/scanner/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url || null, raw_html: html || null }),
    });

    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${data.detail}</p>`;
      return;
    }

    const liveLabel = data.is_live
      ? '<span class="text-green-400 font-bold">LIVE</span>'
      : '<span class="text-gray-500">OFFLINE / TIMED OUT</span>';

    const indicatorsHtml = data.indicators.length > 0
      ? data.indicators.map(i => `
          <div class="indicator-hit">
            <span class="text-amber-400 font-bold">[HIT]</span> ${i.description}
            <br/><span class="text-gray-500 text-xs">Pattern: ${i.pattern}</span>
          </div>`).join('')
      : '<p class="text-green-400 text-sm">No known indicators matched.</p>';

    resultEl.innerHTML = `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <div class="flex items-center justify-between mb-4">
          <div class="flex items-center gap-3">
            <span class="brand-badge">${data.target_brand}</span>
            <span class="text-xs text-gray-400 break-all">${data.url || 'Raw HTML'}</span>
          </div>
          ${liveLabel}
        </div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-3">Indicators: ${data.indicators_matched} matched</p>
        ${indicatorsHtml}
        ${data.telegram_bot_id ? `<p class="text-sm mt-3">Telegram Bot Token: <span class="text-red-400 font-bold">${data.telegram_bot_id}</span></p>` : ''}
        ${data.fetch_error ? `<p class="text-yellow-500 text-xs mt-3">${data.fetch_error}</p>` : ''}
      </div>`;
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${e.message}</p>`;
  }
});

// ---- Deep Kit Report ----
// Every value rendered below is attacker-controlled: kit source, decoded
// strings, response headers, RDAP and CT fields. All of it goes through
// escapeHtml / escapeAttr. Never interpolate a raw value here.

const KIT_VERDICT_CLASS = {
  'STRONG MATCH': 'bg-red-500/15 text-red-300 border-red-500/40',
  'PARTIAL': 'bg-amber-400/15 text-amber-300 border-amber-400/40',
  'WEAK': 'bg-gray-700/40 text-gray-300 border-gray-600',
  'NO MATCH': 'bg-green-500/10 text-green-400 border-green-500/30',
};

function kitBadge(verdict, pct, label) {
  const v = String(verdict || 'NO MATCH');
  const cls = KIT_VERDICT_CLASS[v] || KIT_VERDICT_CLASS['NO MATCH'];
  const pctText = (pct === null || pct === undefined) ? '' : ` ${escapeHtml(String(pct))}%`;
  return `<span class="inline-flex items-center gap-2 border px-3 py-1 rounded text-xs font-bold tracking-wide ${cls}">
    <span class="opacity-70 font-normal">${escapeHtml(label)}</span>${escapeHtml(v)}${pctText}</span>`;
}

// A null score is N/A, never 0%. "Nothing ran" and "everything ran and found
// nothing" are different findings, and a 0% badge reads as a clean bill of
// health for a host that was never actually examined.
function kitNaBadge(label, reason) {
  return `<span class="inline-flex items-center gap-2 border px-3 py-1 rounded text-xs font-bold tracking-wide border-gray-700 text-gray-400 bg-gray-900" title="${escapeAttr(reason || '')}">
    <span class="opacity-70 font-normal">${escapeHtml(label)}</span>N/A</span>`;
}

function kitRedirectChain(chain, finalUrl) {
  if (!chain || !chain.length) return '';
  const rows = chain.map(h => `<div class="flex gap-3 py-1 text-xs font-mono border-b border-gray-800/40">
      <span class="text-gray-600 w-10 shrink-0">${escapeHtml(String(h.hop))}</span>
      <span class="text-amber-300 w-16 shrink-0">${escapeHtml(String(h.status || ''))}</span>
      <span class="text-gray-300 grow break-all">${escapeHtml(String(h.url || ''))}</span>
      <span class="text-gray-500 shrink-0">${escapeHtml(String(h.server || ''))}</span>
    </div>`).join('');
  const dest = finalUrl
    ? `<div class="flex gap-3 py-1 text-xs font-mono">
         <span class="text-gray-600 w-10 shrink-0">end</span>
         <span class="text-gray-600 w-16 shrink-0"></span>
         <span class="text-red-300 grow break-all">${escapeHtml(String(finalUrl))}</span>
       </div>` : '';
  return `<div>${rows}${dest}</div>`;
}

function kitProfiles(page) {
  const profiles = page && page.profiles;
  if (!profiles) return '';
  const order = ['bare', 'browser'];
  const rows = order.filter(k => profiles[k]).map(k => {
    const p = profiles[k];
    return `<div class="py-1 text-xs border-b border-gray-800/40">
      <div class="flex gap-3">
        <span class="text-gray-500 w-20 shrink-0 uppercase tracking-wide">${escapeHtml(k)}</span>
        <span class="${p.scope_left ? 'text-red-400' : 'text-gray-200'} grow break-all font-mono">${escapeHtml(String(p.final_host || p.error || 'no response'))}</span>
        <span class="text-gray-600 shrink-0 font-mono">${p.status === null || p.status === undefined ? '' : escapeHtml(String(p.status))}</span>
        <span class="text-gray-600 shrink-0 font-mono">${p.size_bytes === null || p.size_bytes === undefined ? '' : escapeHtml(String(p.size_bytes)) + 'B'}</span>
      </div>
      <div class="font-mono text-gray-600 break-all">${escapeHtml(String(p.sha256 || '').slice(0, 32))}</div>
    </div>`;
  }).join('');
  const tell = page.profile_divergence
    ? `<p class="text-xs text-red-300 mt-2">The two profiles were served different responses. This target changes what it serves based on what the request looks like, which is cloaking.</p>`
    : `<p class="text-xs text-gray-600 mt-2">Both profiles were served the same response.</p>`;
  const used = page.profile_used
    ? `<p class="text-xs text-gray-500 mt-1">Analysis below ran on the <span class="text-amber-300">${escapeHtml(String(page.profile_used))}</span> profile.</p>` : '';
  return `<div>${rows}${tell}${used}</div>`;
}

function kitNotRun(reason) {
  return `<p class="text-xs text-gray-600 italic">${escapeHtml(String(reason || 'not run'))}</p>`;
}

function kitSection(title, body, subtitle) {
  if (!body) return '';
  const sub = subtitle ? `<span class="text-gray-600 normal-case tracking-normal"> ${escapeHtml(subtitle)}</span>` : '';
  return `<div class="mt-6">
    <p class="text-xs text-amber-400/80 uppercase tracking-wider mb-2 border-b border-gray-800 pb-1">${escapeHtml(title)}${sub}</p>
    ${body}</div>`;
}

function kitRow(label, value, valueClass) {
  if (value === null || value === undefined || value === '') return '';
  return `<div class="flex gap-3 py-1 text-sm border-b border-gray-800/40">
    <span class="text-gray-500 shrink-0 w-40">${escapeHtml(label)}</span>
    <span class="${valueClass || 'text-gray-200'} break-all font-mono text-xs">${escapeHtml(String(value))}</span>
  </div>`;
}

function kitStatusClass(status) {
  if (status === 204 || status === 200) return 'text-green-400';
  if (status === 404) return 'text-gray-500';
  if (status === null || status === undefined) return 'text-gray-600';
  return 'text-amber-300';
}

function kitSignals(score) {
  if (!score || !Array.isArray(score.signals)) return '';
  const rows = score.signals.map(s => {
    const hit = !!s.hit;
    return `<div class="flex items-center gap-2 py-0.5 font-mono text-xs">
      <span class="${hit ? 'text-amber-400' : 'text-gray-600'} w-12 shrink-0">${hit ? '[HIT]' : '[miss]'}</span>
      <span class="${hit ? 'text-gray-200' : 'text-gray-500'} w-56 shrink-0 break-all">${escapeHtml(String(s.name || ''))}</span>
      <span class="text-gray-600 w-10 shrink-0">w=${escapeHtml(String(s.weight))}</span>
      <span class="text-gray-500 break-all">${escapeHtml(String(s.detail || ''))}</span>
    </div>`;
  }).join('');
  const note = score.note
    ? `<p class="text-xs text-gray-600 mt-2 italic">note: ${escapeHtml(String(score.note))}</p>` : '';
  return `<div class="bg-gray-950/60 border border-gray-800 rounded p-3">
    <p class="text-xs text-gray-500 mb-2">${escapeHtml(String(score.points))}/${escapeHtml(String(score.possible))} points
      &middot; every signal shown, hits and misses</p>
    ${rows}${note}</div>`;
}

function kitTimeline(rows) {
  if (!rows || !rows.length) return '';
  const body = rows.map(r => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
      <span class="text-amber-300/80 font-mono shrink-0 w-40">${escapeHtml(String(r.time || ''))}</span>
      <span class="text-gray-200 grow break-all">${escapeHtml(String(r.event || ''))}</span>
      <span class="text-gray-600 shrink-0 uppercase tracking-wide">${escapeHtml(String(r.source || ''))}</span>
    </div>`).join('');
  return `<div>${body}<p class="text-xs text-gray-600 mt-2 italic">Every row carries the lookup it came from. Nothing here is inferred.</p></div>`;
}

function kitProbe(probe) {
  if (!probe) return '';
  const order = ['root', 'campaign', 'ws', 'console', 'console_polling'];
  const rows = order.filter(k => probe[k]).map(k => {
    const p = probe[k];
    return `<div class="flex gap-3 py-1 text-xs font-mono border-b border-gray-800/40">
      <span class="text-gray-300 w-64 shrink-0 break-all">${escapeHtml(String(p.path || k))}</span>
      <span class="${kitStatusClass(p.status)}">${p.status === null || p.status === undefined ? 'no response' : escapeHtml(String(p.status))}</span>
    </div>`;
  }).join('');
  const tell = probe.path_scoped
    ? `<p class="text-xs text-red-300 mt-2">Relay is real and scoped to the campaign path: the handshake answers at the campaign path while the web root does not.</p>`
    : `<p class="text-xs text-gray-600 mt-2">No path-scoped relay: the campaign path did not answer the socket handshake differently from the root.</p>`;
  return `<div>${rows}${tell}
    <p class="text-xs text-gray-600 mt-1 italic">Status codes only. No socket was opened and no frames were sent.</p></div>`;
}

function kitPivots(report) {
  const a = report.analysis || {};
  const pivots = Array.isArray(a.pivots) ? a.pivots : [];
  const host = (report.target && report.target.host) || '';
  const buttons = [];

  pivots.forEach(p => {
    const value = String(p.value || '');
    if (!value) return;
    if (p.kind === 'telegram_token' || p.kind === 'telegram_chat') {
      buttons.push(`<button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-1 rounded transition"
        onclick="pushToTab('telegram','telegram-input','telegram-btn',${escapeAttr(JSON.stringify(value))})">
        &#8594; Telegram: ${escapeHtml(value.slice(0, 24))}</button>`);
    } else {
      buttons.push(`<button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-1 rounded transition"
        onclick="pivotToCrypto(${escapeAttr(JSON.stringify(value))})">
        &#8594; Crypto: ${escapeHtml(value.slice(0, 24))}</button>`);
    }
  });

  // target.host is the SUBMITTED host, never the redirect destination. Domain
  // Intel is offered on that and on nothing else: a pivot button pointed at an
  // impersonated brand turns one wrong report into a second lookup against an
  // uninvolved company.
  if (host) {
    buttons.push(`<button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-1 rounded transition"
      onclick="pushToTab('domain','domain-input','domain-btn',${escapeAttr(JSON.stringify(host))})">
      &#8594; Domain Intel: ${escapeHtml(host)}</button>`);
  }

  if (!buttons.length) return '';
  return `<div class="flex flex-wrap gap-2">${buttons.join('')}</div>`;
}

// Rendered outside the copyable block on purpose. See build_content_references.
function kitContentReferences(refs) {
  if (!refs || !refs.length) return '';
  const rows = refs.map(r => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
      <span class="text-gray-200 grow break-all font-mono">${escapeHtml(String(r.url || ''))}</span>
      <span class="text-amber-300 shrink-0">${escapeHtml(String(r.brand || ''))}</span>
    </div>`).join('');
  return `<div>${rows}
    <p class="text-xs text-gray-500 mt-2 italic">Hosts the kit's own content points at, outside the submitted domain.
      Evidence of what the kit is imitating. These are NOT indicators for those hosts, they are excluded from
      "copy all indicators", and nothing was looked up or probed against them.</p></div>`;
}

function kitIndicators(indicators) {
  if (!indicators || !indicators.length) return '';
  const rows = indicators.map(i => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
      <span class="text-gray-500 shrink-0 w-32 uppercase tracking-wide">${escapeHtml(String(i.type || ''))}</span>
      <span class="text-gray-200 grow break-all font-mono">${escapeHtml(String(i.value || ''))}</span>
      <span class="text-gray-600 shrink-0 text-right">${escapeHtml(String(i.note || ''))}</span>
    </div>`).join('');
  const plain = indicators
    .map(i => `${i.type}\t${i.value}${i.note ? '\t' + i.note : ''}`)
    .join('\n');
  return `<div>
    <div class="flex justify-end mb-2">
      <button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-3 py-1 rounded transition"
              data-copy="${escapeAttr(plain)}" onclick="spCopy(this)">copy all indicators</button>
    </div>
    ${rows}</div>`;
}

function renderKitOutOfScope(el, data) {
  const target = data.target || {};
  const dest = data.redirect_destination || {};
  const reason = data.not_run_reason || 'not run';

  const badges = [
    kitNaBadge('bundle', reason),
    kitNaBadge('host', reason),
    (data.score && data.score.redirect)
      ? kitBadge(data.score.redirect.verdict, data.score.redirect.score_pct, 'redirect')
      : '',
  ].join(' ');

  const notes = (data.notes || []).length
    ? `<div class="mt-3 space-y-1">${data.notes.map(n =>
        `<p class="text-xs text-amber-300/80">${escapeHtml(String(n))}</p>`).join('')}</div>`
    : '';

  // The destination is rendered here, outside the copyable indicator block and
  // labelled, so it cannot be pasted into a case file as an indicator of the
  // thing being investigated.
  const destBody =
    kitRow('Host', dest.host, 'text-red-300') +
    kitRow('Registrable domain', dest.registrable_domain, 'text-red-300') +
    kitRow('URL', dest.url) +
    (dest.brand && dest.brand.brand
      ? kitRow('Brand', `${dest.brand.brand} (${dest.brand.confidence} confidence)`, 'text-amber-300') : '') +
    `<p class="text-xs text-gray-500 mt-2 italic">This host is where the fetch was sent. It is not an indicator of the
      submitted target and it is excluded from the indicator block above. Nothing was looked up, probed or scored
      against it.</p>`;

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-start justify-between gap-4 flex-wrap">
        <div class="min-w-0">
          <p class="text-xs text-gray-500 uppercase tracking-wide">Deep kit report &middot; ${escapeHtml(String(data.verdict || 'OUT OF SCOPE REDIRECT'))}</p>
          <p class="text-sm text-gray-200 break-all font-mono mt-1">${escapeHtml(String(target.url || ''))}</p>
          <p class="text-xs text-gray-600 font-mono">submitted host ${escapeHtml(String(target.host || ''))}</p>
        </div>
        <div class="flex gap-2 flex-wrap">${badges}</div>
      </div>
      ${notes}
      ${data.next_step ? `<div class="mt-4 border border-amber-500/50 bg-amber-500/5 rounded p-4">
        <p class="text-sm text-amber-300 font-bold">${escapeHtml(String(data.next_step.headline || ''))}</p>
        <p class="text-xs text-gray-300 mt-2">${escapeHtml(String(data.next_step.detail || ''))}</p>
        <p class="text-xs text-gray-500 mt-2 italic">The collector is in the "Target unreachable or cloaked?" panel under the scan form.</p>
      </div>` : ''}
      ${kitSection('Redirect chain', kitRedirectChain(target.redirect_chain, target.final_url),
                   'the headline finding: the fetch did not stay on the submitted domain')}
      ${kitSection('Redirect destination (not an indicator)', destBody)}
      ${kitSection('Request profiles', kitProfiles(data.page || {}))}
      ${kitSection('Signature score, redirect behaviour', kitSignals((data.score || {}).redirect))}
      ${kitSection('Registration timeline', kitNotRun(reason))}
      ${kitSection('Socket and relay probe', kitNotRun(reason))}
      ${kitSection('Bundles and decode', kitNotRun(reason))}
      ${kitSection('Enrichment', kitNotRun(reason))}
      ${kitSection('Pivots', kitPivots(data))}
      ${kitSection('Indicators', kitIndicators(data.indicators))}
    </div>`;
}

function renderKitReport(el, data) {
  if (data && data.out_of_scope) return renderKitOutOfScope(el, data);
  const a = data.analysis || {};
  const score = data.score || {};
  const page = data.page;
  const enrich = data.enrichment;
  const target = data.target || {};

  const badges = [
    score.bundle
      ? kitBadge(score.bundle.verdict, score.bundle.score_pct, 'bundle')
      : kitNaBadge('bundle', 'no bundle was analyzed'),
    score.host
      ? kitBadge(score.host.verdict, score.host.score_pct, 'host')
      : kitNaBadge('host', 'the live host was not scored'),
  ].join(' ');

  const notes = (data.notes || []).length
    ? `<div class="mt-3 space-y-1">${data.notes.map(n =>
        `<p class="text-xs text-amber-300/80">${escapeHtml(String(n))}</p>`).join('')}</div>`
    : '';

  const llm = data.llm
    ? kitSection('Analyst summary', `<div class="bg-gray-950/60 border border-gray-800 rounded p-3">
        <p class="text-sm text-gray-200">${escapeHtml(String(data.llm.summary || ''))}</p>
        <p class="text-xs text-gray-500 mt-2">confidence: ${escapeHtml(String(data.llm.confidence || ''))}</p>
        ${data.llm.next_steps ? `<p class="text-xs text-gray-400 mt-1">Next: ${escapeHtml(String(data.llm.next_steps))}</p>` : ''}
      </div>`, '(generated, verify against the sections below)')
    : '';

  // --- Page / first contact ---
  const pageBody = page
    ? kitRow('HTTP status', page.status) +
      kitRow('Server', page.server) +
      kitRow('Content-Type', page.content_type) +
      kitRow('Session cookie', page.session_cookie, 'text-amber-300') +
      kitRow('Body size', page.size_bytes === null || page.size_bytes === undefined ? '' : page.size_bytes + ' bytes') +
      kitRow('Rendering', page.spa ? 'client-rendered SPA' : 'server-rendered', page.spa ? 'text-amber-300' : 'text-gray-200') +
      (page.spa_reason ? `<p class="text-xs text-gray-600 mt-2 italic">${escapeHtml(String(page.spa_reason))}</p>` : '')
    : '<p class="text-xs text-gray-600 italic">Offline mode: the page was never fetched.</p>';

  const profilesBody = page ? kitProfiles(page) : '';
  const redirectBody = (target.redirect_chain && target.redirect_chain.length)
    ? kitRedirectChain(target.redirect_chain, target.final_url) : '';

  // --- Decode header ---
  const decoder = a.decoder || {};
  const decodeBody =
    kitRow('Decode score', a.decode_score) +
    kitRow('Table entries', a.table_entries) +
    kitRow('Decoder functions', (decoder.functions || []).join(', ')) +
    kitRow('String arrays', decoder.string_arrays_found) +
    kitRow('Alphabet', decoder.alphabet) +
    (a.error ? `<p class="text-xs text-red-400 mt-2">${escapeHtml(String(a.error))}</p>` : '');

  // --- Crypto ---
  const pairs = (a.crypto || {}).pairs || [];
  const cryptoBody = pairs.length
    ? pairs.map(p => `<div class="indicator-hit">
        <span class="text-amber-400 font-bold uppercase">${escapeHtml(String(p.role || 'unlabelled'))}</span>
        <span class="text-gray-500">${escapeHtml(String(p.mode || ''))} ${escapeHtml(String(p.padding || ''))}</span>
        <div class="font-mono text-xs mt-1 text-gray-200 break-all">key ${escapeHtml(String(p.key || ''))}</div>
        <div class="font-mono text-xs text-gray-200 break-all">iv&nbsp; ${escapeHtml(String(p.iv || ''))}</div>
      </div>`).join('') +
      ((a.crypto || {}).md5_storage
        ? `<p class="text-xs text-amber-300 mt-2">Storage keys are MD5-hashed before writing: localStorage.setItem(MD5(name), AES(value)).</p>` : '') +
      (a.storage_keys || []).map(k => `<div class="font-mono text-xs text-gray-300 mt-1 break-all">
          ${escapeHtml(String(k.name))} &rarr; MD5 ${escapeHtml(String(k.md5))}</div>`).join('')
    : '<p class="text-xs text-gray-600 italic">No hardcoded key material recovered.</p>';

  // --- What the kit does. Signature-free, so it is populated even for a kit
  // nothing in the registry recognises. Rendered first because it is the
  // question an analyst opening a brand new kit actually has. ---
  const caps = a.capabilities || [];
  const capClass = { high: 'text-red-400', medium: 'text-amber-300', low: 'text-gray-400' };
  const capsBody = caps.length
    ? caps.map(c => `<div class="py-1 border-b border-gray-800/40">
        <div class="flex gap-3 items-baseline">
          <span class="${capClass[c.confidence] || 'text-gray-400'} text-xs uppercase tracking-wide w-16 shrink-0">${escapeHtml(String(c.confidence || ''))}</span>
          <span class="text-gray-100 text-sm grow">${escapeHtml(String(c.description || ''))}</span>
        </div>
        <div class="font-mono text-xs text-gray-600 break-all ml-16">${escapeHtml((c.evidence || []).join(', '))}</div>
      </div>`).join('') +
      `<p class="text-xs text-gray-500 mt-2 italic">Derived from the kit's own vocabulary, not from a signature match, so this is populated even for a family nothing recognises. Every line carries the terms that fired it.</p>`
    : '';

  // --- Exfil and endpoints: where the victim's data goes ---
  const exfil = a.exfil_endpoints || [];
  const otherEps = (a.endpoints || []).filter(e => !e.exfil);
  const srcRoutes = a.source_routes || [];
  const blockFlags = a.block_flags || [];
  const exfilBody =
    (exfil.length
      ? exfil.map(e => `<div class="indicator-hit">
          <span class="text-red-400 font-bold">[EXFIL]</span>
          <span class="font-mono text-gray-100">${escapeHtml((e.verbs || []).join('/'))} ${escapeHtml(String(e.path || ''))}</span>
        </div>`).join('')
      : '') +
    (otherEps.length
      ? otherEps.map(e => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
          <span class="text-gray-500 w-20 shrink-0 font-mono">${escapeHtml((e.verbs || []).join('/'))}</span>
          <span class="text-gray-200 grow break-all font-mono">${escapeHtml(String(e.path || ''))}</span>
        </div>`).join('')
      : '') +
    (blockFlags.length
      ? `<p class="text-xs text-amber-300 mt-2">Server-controlled block flag: <span class="font-mono">${escapeHtml(blockFlags.join(', '))}</span>. The kit asks its own backend whether to show the page, so the operator can blank it for anyone they do not want looking.</p>`
      : '') +
    (exfil.length
      ? `<p class="text-xs text-gray-500 mt-2 italic">Paths are reported as found. Nothing here was fetched or submitted to.</p>`
      : '');

  const srcRoutesBody = srcRoutes.length
    ? `<div class="flex flex-wrap gap-2">${srcRoutes.slice(0, 24).map(r =>
        `<span class="font-mono text-xs bg-gray-800 text-gray-200 px-2 py-1 rounded">${escapeHtml(String(r.path))}</span>`).join('')}</div>
       <p class="text-xs text-gray-600 mt-2 italic">Client-side routes recovered from source rather than a decoded string table, so they are present even on an unobfuscated build.</p>`
    : '';

  // --- Socket ---
  const sock = a.socket || {};
  const socketBody =
    kitRow('Present', sock.present ? 'yes' : 'no') +
    kitRow('Path', sock.path) +
    kitRow('Transports', (sock.transports || []).join(', ')) +
    kitRow('Channels', (sock.channels || []).join(', '), 'text-amber-300') +
    (data.socket_probe
      ? `<div class="mt-3">${kitProbe(data.socket_probe)}</div>`
      : '<p class="text-xs text-gray-600 mt-2 italic">Offline mode: the live relay was never probed.</p>');

  // --- Routes ---
  const routes = a.hash_routes || [];
  const routesBody = routes.length
    ? `<div class="flex flex-wrap gap-2">${routes.map(r =>
        `<span class="font-mono text-xs bg-gray-800 text-gray-200 px-2 py-1 rounded">#${escapeHtml(String(r))}</span>`).join('')}</div>
       <p class="text-xs text-gray-600 mt-2 italic">Client-side hash routes, not server paths. A detection rule written against these as URL paths matches nothing.</p>`
    : '';

  // --- Locales / identity ---
  const fields = a.identity_fields || [];
  const localeBody = fields.length
    ? `<p class="text-sm text-gray-300 mb-2">Locales in this build: <span class="text-amber-300 font-bold">${escapeHtml((a.locales || []).join(', '))}</span></p>` +
      fields.map(f => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
        <span class="text-gray-500 w-12 shrink-0">${escapeHtml(String(f.locale || ''))}</span>
        <span class="text-gray-200 grow">${escapeHtml(String(f.field || ''))}</span>
        <span class="text-gray-600 font-mono break-all">${escapeHtml(String(f.value || '').slice(0, 60))}</span>
      </div>`).join('')
    : '';

  // --- Anti-analysis ---
  const anti = a.anti_analysis || {};
  const antiBody = anti.count
    ? kitRow('Detection strings', anti.count) +
      kitRow('Frameworks named', (anti.frameworks || []).join(', '), 'text-amber-300') +
      kitRow('Verdict tiers', (anti.verdict_tiers || []).join(', ')) +
      ((anti.samples || []).length
        ? `<div class="mt-2 space-y-1">${anti.samples.map(s =>
            `<div class="font-mono text-xs text-gray-500 break-all">${escapeHtml(String(s))}</div>`).join('')}</div>` : '')
    : '';

  // --- CJK ---
  const cjk = a.cjk_strings || [];
  const cjkBody = cjk.length
    ? cjk.map(c => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
        <span class="text-gray-100 w-40 shrink-0">${escapeHtml(String(c.cjk || ''))}</span>
        <span class="text-gray-400">${escapeHtml(String(c.gloss || ''))}</span>
      </div>`).join('') +
      `<p class="text-xs text-gray-600 mt-2 italic">Developer debug strings, never shown to a victim.</p>`
    : '';

  // --- Not found ---
  const nf = a.not_found || [];
  const nfBody = nf.length
    ? nf.map(n => `<div class="flex gap-3 py-1 text-xs border-b border-gray-800/40">
        <span class="text-gray-500 w-28 shrink-0">${escapeHtml(String(n.category || ''))}</span>
        <span class="text-gray-600 break-all">${escapeHtml((n.labels || []).join(', '))}</span>
      </div>`).join('') +
      `<p class="text-xs text-gray-600 mt-2 italic">Meaningful only because the source was resolved first. A miss on raw obfuscated source would mean nothing.</p>`
    : '';

  // --- Bundles ---
  const bundles = data.bundles || [];
  const bundleBody = bundles.length
    ? bundles.map(b => `<div class="py-1 text-xs border-b border-gray-800/40">
        <div class="flex gap-3">
          <span class="text-gray-200 w-40 shrink-0 break-all">${escapeHtml(String(b.name || ''))}</span>
          <span class="text-gray-600">${escapeHtml(String(b.role || ''))}</span>
        </div>
        <div class="font-mono text-gray-500 break-all">${escapeHtml(String(b.sha256 || ''))}</div>
        ${b.error ? `<div class="text-red-400">${escapeHtml(String(b.error))}</div>` : ''}
      </div>`).join('')
    : '';

  // --- Enrichment ---
  let enrichBody = '';
  if (enrich) {
    const ct = enrich.ct || {};
    const us = enrich.urlscan || {};
    const rdap = enrich.rdap || {};
    enrichBody =
      kitRow('Registrar', rdap.registrar) +
      kitRow('RDAP status', (rdap.status || []).join(', ')) +
      kitRow('Nameservers', (rdap.nameservers || []).join(', ')) +
      kitRow('Abuse contact', rdap.abuse_contact) +
      kitRow('CT source', ct.source) +
      kitRow('CT certificates', ct.cert_count) +
      kitRow('CT subdomains', ct.subdomain_count) +
      (ct.single_hostname && ct.found
        ? `<p class="text-xs text-gray-500 py-1">Single hostname on the certificate: nothing to pivot on in CT.</p>` : '') +
      (ct.error ? kitRow('CT error', ct.error, 'text-amber-300') : '') +
      kitRow('urlscan verdict', us.verdict || (us.found ? 'no verdict' : 'no scan found'),
             us.malicious ? 'text-red-400' : 'text-gray-200') +
      kitRow('urlscan seen', us.submitted_at) +
      (enrich.cloudflare
        ? `<p class="text-xs text-amber-300 py-1">${escapeHtml(String(enrich.cloudflare.description || ''))}</p>` : '') +
      ((enrich.ph_bank_indicators || []).length
        ? enrich.ph_bank_indicators.map(i => `<div class="indicator-hit">
            <span class="text-amber-400 font-bold">[HIT]</span> ${escapeHtml(String(i.description || ''))}
          </div>`).join('')
        : '');
  }

  const modeLabel = data.mode === 'offline'
    ? 'OFFLINE (pasted bundle)' : 'LIVE';

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-start justify-between gap-4 flex-wrap">
        <div class="min-w-0">
          <p class="text-xs text-gray-500 uppercase tracking-wide">Deep kit report &middot; ${escapeHtml(modeLabel)}</p>
          <p class="text-sm text-gray-200 break-all font-mono mt-1">${escapeHtml(String(target.url || 'pasted bundle'))}</p>
          ${target.campaign_path ? `<p class="text-xs text-gray-600 font-mono">campaign path ${escapeHtml(String(target.campaign_path))}</p>` : ''}
        </div>
        <div class="flex gap-2 flex-wrap">${badges}</div>
      </div>
      ${notes}
      ${llm}
      ${kitSection('Registration timeline', kitTimeline(data.timeline))}
      ${kitSection('Page, first contact', pageBody)}
      ${kitSection('Request profiles', profilesBody)}
      ${kitSection('Redirect chain', redirectBody, 'same-domain redirects, informational')}
      ${kitSection('Decode', decodeBody)}
      ${kitSection('Crypto', cryptoBody)}
      ${kitSection('What this kit does', capsBody, 'derived from the kit itself, no signature required')}
      ${kitSection('Exfiltration and kit endpoints', exfilBody, 'where the victim data goes')}
      ${kitSection('Victim views, from source', srcRoutesBody)}
      ${kitSection('Socket and transport', socketBody)}
      ${kitSection('Victim views', routesBody)}
      ${kitSection('Locales and identity fields', localeBody)}
      ${kitSection('Anti-analysis', antiBody)}
      ${kitSection('CJK debug strings', cjkBody)}
      ${kitSection('Bundles', bundleBody)}
      ${kitSection('Signature score, bundle', kitSignals(score.bundle))}
      ${score.host ? kitSection('Signature score, live host', kitSignals(score.host)) : ''}
      ${kitSection('Not found', nfBody)}
      ${kitSection('Enrichment', enrichBody)}
      ${kitSection('Pivots', kitPivots(data))}
      ${kitSection('References to other hosts (not indicators)', kitContentReferences(data.content_references))}
      ${kitSection('Indicators', kitIndicators(data.indicators))}
    </div>`;
}

// Loading a collector file is the transfer that cannot silently fail. The
// clipboard can be blocked by the browser without telling anyone, which is
// exactly how the first version of this appeared to do nothing at all.
function wireCollectorFileInput() {
  const input = document.getElementById('scan-collect-file');
  const status = document.getElementById('scan-collect-status');
  if (!input || input.dataset.wired) return;
  input.dataset.wired = '1';
  input.addEventListener('change', () => {
    const file = input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onerror = () => { if (status) status.textContent = 'Could not read that file.'; };
    reader.onload = () => {
      const text = String(reader.result || '');
      let parsed = null;
      try { parsed = JSON.parse(text); } catch (e) { parsed = null; }
      if (!parsed || !parsed.falconeye_collector) {
        if (status) status.textContent = 'That is not a collector file.';
        return;
      }
      const box = document.getElementById('scan-html');
      const urlBox = document.getElementById('scan-url');
      const deep = document.getElementById('scan-deep');
      if (box) box.value = text;
      if (urlBox && !urlBox.value.trim() && parsed.url) urlBox.value = parsed.url;
      if (deep) deep.checked = true;
      const n = (parsed.bundles || []).length;
      if (status) {
        status.textContent = `Loaded ${text.length.toLocaleString()} bytes, ${n} bundle${n === 1 ? '' : 's'}. Deep kit report ticked. Press Run Scan.`;
      }
    };
    reader.readAsText(file);
  });
}

document.addEventListener('DOMContentLoaded', wireCollectorFileInput);
if (document.readyState !== 'loading') wireCollectorFileInput();

async function runKitReport(url, html, resultEl) {
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Running deep kit report: fetching, deobfuscating bundles, probing the relay path, pulling RDAP / CT / urlscan...</p>';
  resultEl.classList.remove('hidden');
  try {
    const res = await fetch('/api/scanner/kit-report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url || null, raw_html: html || null }),
    });
    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${escapeHtml(String(data.detail || 'request failed'))}</p>`;
      return;
    }
    renderKitReport(resultEl, data);
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

// ---- URL Expander ----
function urlStatusClass(status) {
  if (status >= 200 && status < 300) return 'text-green-400';
  if (status >= 300 && status < 400) return 'text-amber-400';
  if (status >= 400) return 'text-red-400';
  return 'text-gray-500';
}

document.getElementById('url-btn').addEventListener('click', runUrlExpand);
document.getElementById('url-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runUrlExpand();
});

async function runUrlExpand() {
  const url = document.getElementById('url-input').value.trim();
  const resultEl = document.getElementById('url-result');
  if (!url) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Enter a URL to expand.</p>';
    resultEl.classList.remove('hidden');
    return;
  }
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Following redirects...</p>';
  resultEl.classList.remove('hidden');
  try {
    const res = await fetch('/api/url/expand', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${escapeHtml(String(data.detail || 'request failed'))}</p>`;
      return;
    }
    renderUrlExpand(resultEl, data);
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

function renderUrlExpand(el, data) {
  const s = data.signals || {};
  const pills = [
    `<span class="inline-block text-xs bg-gray-800 px-2 py-1 rounded text-gray-300">shortener depth: ${Number(s.shortener_chain_depth) || 0}</span>`,
    `<span class="inline-block text-xs bg-gray-800 px-2 py-1 rounded text-gray-300">TLD switches: ${Number(s.tld_switches) || 0}</span>`,
    s.final_tld ? `<span class="inline-block text-xs bg-gray-800 px-2 py-1 rounded text-gray-300">final TLD: .${escapeHtml(s.final_tld)}</span>` : '',
    s.final_is_punycode ? `<span class="inline-block text-xs bg-red-900 px-2 py-1 rounded text-red-300">&#9888; punycode hostname</span>` : '',
    s.suspicious_ports ? `<span class="inline-block text-xs bg-red-900 px-2 py-1 rounded text-red-300">&#9888; non-standard port</span>` : '',
  ].filter(Boolean).join(' ');

  const blockedBanner = data.blocked_at_hop
    ? `<div class="bg-red-950 border border-red-800 rounded p-4 text-sm text-red-300">
         &#9940; Chain blocked at hop ${data.blocked_at_hop}: ${escapeHtml(String(data.blocked_reason || 'unsafe target'))}
       </div>`
    : '';

  const hopsHtml = (data.chain || []).map(hop => {
    const statusCls = urlStatusClass(hop.status);
    const tls = hop.tls
      ? `<div class="text-xs text-gray-500 mt-1">TLS issuer: ${escapeHtml(String(hop.tls.issuer || 'unknown'))}${hop.tls.valid_to ? ' &middot; valid to ' + escapeHtml(String(hop.tls.valid_to)) : ''}</div>`
      : '';
    const loc = hop.location
      ? `<div class="text-xs text-amber-300 mt-1 break-all">&#8594; ${escapeHtml(String(hop.location))}</div>`
      : '';
    const err = hop.error
      ? `<div class="text-xs text-red-400 mt-1">${escapeHtml(String(hop.error))}</div>`
      : '';
    const statusLabel = hop.status ? hop.status : '-';
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-3">
        <div class="flex items-center gap-3">
          <span class="text-xs text-gray-500 font-mono">#${hop.hop}</span>
          <span class="text-sm font-bold ${statusCls}">${statusLabel}</span>
          <span class="text-xs text-gray-400 break-all font-mono" title="${escapeAttr(String(hop.url || ''))}">${escapeHtml(String(hop.url || ''))}</span>
          <span class="text-xs text-gray-600 ml-auto whitespace-nowrap">${Number(hop.elapsed_ms) || 0} ms</span>
        </div>
        ${hop.server ? `<div class="text-xs text-gray-500 mt-1">server: ${escapeHtml(String(hop.server))}</div>` : ''}
        ${tls}${loc}${err}
      </div>`;
  }).join('');

  const shot = data.screenshot || {};
  const shotHtml = shot.available && shot.data_uri
    ? `<img src="${escapeAttr(shot.data_uri)}" alt="Final page screenshot" class="max-w-full rounded border border-gray-800" />`
    : `<p class="text-xs text-gray-500">${escapeHtml(String(shot.reason || 'Screenshot unavailable'))}</p>`;

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="grid gap-2 mb-4">
        <div class="text-xs text-gray-500 uppercase tracking-wide">Original</div>
        <div class="text-sm text-gray-300 break-all font-mono">${escapeHtml(String(data.original || ''))}</div>
        <div class="text-xs text-gray-500 uppercase tracking-wide mt-2">Final landing URL</div>
        <div class="text-sm text-amber-300 break-all font-mono">${escapeHtml(String(data.final || ''))}</div>
      </div>
      <div class="flex items-center gap-3 flex-wrap">
        <span class="text-xs text-gray-400">${Number(data.hop_count) || 0} hop(s)</span>
        <button id="url-pivot-btn" class="bg-amber-400 text-gray-950 font-bold px-4 py-1.5 rounded text-xs hover:bg-amber-300 transition">Push to Phishing Scanner &#8594;</button>
      </div>
    </div>
    ${pills ? `<div class="flex flex-wrap gap-2">${pills}</div>` : ''}
    ${blockedBanner}
    <div class="space-y-2">${hopsHtml}</div>
    <div class="bg-gray-900 border border-gray-800 rounded p-4">
      <div class="text-xs text-gray-500 uppercase tracking-wide mb-2">Final page screenshot</div>
      ${shotHtml}
    </div>`;

  const pivot = document.getElementById('url-pivot-btn');
  if (pivot && data.final) {
    pivot.addEventListener('click', () => pushToTab('scanner', 'scan-url', 'scan-btn', data.final));
  }
}

// ---- QR Analyzer ----
let qrSelectedFile = null;

const qrDrop = document.getElementById('qr-drop');
const qrFileInput = document.getElementById('qr-file');
qrDrop.addEventListener('click', () => qrFileInput.click());
qrDrop.addEventListener('dragover', e => { e.preventDefault(); qrDrop.classList.add('border-amber-400'); });
qrDrop.addEventListener('dragleave', () => qrDrop.classList.remove('border-amber-400'));
qrDrop.addEventListener('drop', e => {
  e.preventDefault();
  qrDrop.classList.remove('border-amber-400');
  if (e.dataTransfer.files && e.dataTransfer.files[0]) qrSetFile(e.dataTransfer.files[0]);
});
qrFileInput.addEventListener('change', () => {
  if (qrFileInput.files && qrFileInput.files[0]) qrSetFile(qrFileInput.files[0]);
});

function qrSetFile(file) {
  qrSelectedFile = file;
  document.getElementById('qr-datauri').value = '';
  document.getElementById('qr-filename').textContent = `Selected: ${file.name} (${Math.round(file.size / 1024)} KB)`;
}

document.getElementById('qr-btn').addEventListener('click', runQrDecode);
document.getElementById('qr-sample').addEventListener('click', async () => {
  const resultEl = document.getElementById('qr-result');
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Loading sample...</p>';
  resultEl.classList.remove('hidden');
  try {
    const blob = await (await fetch('/static/samples/qr-example.png')).blob();
    await qrDecodeBlob(blob);
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Could not load sample: ${escapeHtml(e.message)}</p>`;
  }
});

async function runQrDecode() {
  const dataUri = document.getElementById('qr-datauri').value.trim();
  const resultEl = document.getElementById('qr-result');
  if (!qrSelectedFile && !dataUri) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Choose an image or paste a data URI.</p>';
    resultEl.classList.remove('hidden');
    return;
  }
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Decoding...</p>';
  resultEl.classList.remove('hidden');
  try {
    let res;
    if (qrSelectedFile) {
      const fd = new FormData();
      fd.append('image', qrSelectedFile);
      res = await fetch('/api/qr/decode', { method: 'POST', body: fd });
    } else {
      res = await fetch('/api/qr/decode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ data_uri: dataUri }),
      });
    }
    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${escapeHtml(String(data.detail || 'request failed'))}</p>`;
      return;
    }
    renderQr(resultEl, data);
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

async function qrDecodeBlob(blob) {
  const resultEl = document.getElementById('qr-result');
  const fd = new FormData();
  fd.append('image', blob, 'qr-example.png');
  const res = await fetch('/api/qr/decode', { method: 'POST', body: fd });
  const data = await res.json();
  if (!res.ok) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${escapeHtml(String(data.detail || 'request failed'))}</p>`;
    return;
  }
  renderQr(resultEl, data);
}

function renderQr(el, data) {
  if (!data.count) {
    el.innerHTML = `<div class="bg-red-950 border border-red-800 rounded p-4 text-sm text-red-300">${escapeHtml(String(data.error || 'No QR code detected.'))}</div>`;
    return;
  }
  const cards = (data.codes || []).map(code => {
    const badge = `<span class="inline-block text-xs bg-gray-800 px-2 py-1 rounded text-amber-300 uppercase tracking-wide">${escapeHtml(String(code.kind))}</span>`;
    const pivot = code.is_url
      ? `<button class="qr-pivot-btn bg-amber-400 text-gray-950 font-bold px-4 py-1.5 rounded text-xs hover:bg-amber-300 transition mt-3" data-url="${escapeAttr(String(code.data))}">Push to URL Expander &#8594;</button>`
      : '';
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-4">
        <div class="flex items-center gap-3 mb-2">
          <span class="text-xs text-gray-500 font-mono">#${code.index}</span>
          ${badge}
        </div>
        <div class="text-sm text-gray-200 break-all font-mono">${escapeHtml(String(code.data))}</div>
        ${pivot}
      </div>`;
  }).join('');
  el.innerHTML = `<p class="text-xs text-gray-500 uppercase tracking-wide">${data.count} code(s) decoded</p>${cards}`;

  el.querySelectorAll('.qr-pivot-btn').forEach(btn => {
    btn.addEventListener('click', () => pushToTab('url', 'url-input', 'url-btn', btn.dataset.url));
  });
}

// Switch to target tab, prefill its input, and trigger its lookup button.
function pushToTab(tabName, inputId, triggerId, value) {
  showTab(tabName);
  if (window.location.hash !== `#${tabName}`) window.location.hash = tabName;
  const input = document.getElementById(inputId);
  if (input) input.value = value;
  const trigger = document.getElementById(triggerId);
  if (trigger) trigger.click();
}

// ---- Domain Intelligence ----

document.getElementById('domain-btn').addEventListener('click', runDomainLookup);
document.getElementById('domain-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runDomainLookup();
});

async function runDomainLookup() {
  const raw = document.getElementById('domain-input').value.trim();
  const resultEl = document.getElementById('domain-result');

  if (!raw) return;

  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Querying RDAP, DNS, certificate transparency, and ASN sources...</p>';
  resultEl.classList.remove('hidden');

  try {
    const res = await fetch(`/api/domain/lookup/${encodeURIComponent(raw)}${_takeRefreshFlag() ? '?refresh=1' : ''}`);
    const data = await res.json();

    if (!res.ok) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${data.detail}</p>`;
      return;
    }

    renderDomainResult(resultEl, data);
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${e.message}</p>`;
  }
}

function renderDomainResult(el, data) {
  const cacheBadge = data.cache_hit
    ? '<span class="text-xs text-gray-500">cached</span>'
    : '<span class="text-xs text-green-400">fresh</span>';

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between">
        <div>
          <span class="brand-badge text-sm px-3 py-1">${data.domain}</span>
          ${data.rdap?.events?.registration ? `<span class="ml-3 text-xs text-gray-400">Registered ${fmtPHT(data.rdap.events.registration)}</span>` : ''}
        </div>
        <div class="flex items-center gap-3">
          ${cacheBadge}
          <button class="fe-refresh-btn text-xs text-gray-500 hover:text-amber-400 transition border border-gray-700 hover:border-amber-400 rounded px-2 py-1" data-refresh-kind="domain" title="Re-query the domain sources, bypassing the 6 hour cache (Hudson Rock results are cached separately for 4 hours)">&#8635; Refresh</button>
        </div>
      </div>
    </div>
    ${renderRdapCard(data.rdap, data.whois_text)}
    ${renderDnsCard(data.dns)}
    ${renderNetworkCard(data.network)}
    ${renderCtCard(data.ct)}
    ${renderSubdomainsCard(data.ct)}
    ${renderHudsonRockDomainCard(data.hudsonrock)}
  `;
}

// --- Hudson Rock infostealer exposure (v3.33.0) ---
//
// The server has already reduced the upstream response to families, dates and
// counts (app/hudsonrock/client.py). Nothing here reaches for a field outside
// that set, and nothing here should ever be extended to: credential material,
// password strength stats, stealer log URLs and file paths are all stripped at
// the client, deliberately, so that a template change cannot leak them.
//
// A null value means the source is disabled, over its per-IP cap, or upstream
// failed. All three render as nothing at all, which is the point.

function hudsonRockAttribution() {
  return `<p class="text-xs text-gray-600 mt-3">Data: <a href="https://www.hudsonrock.com" target="_blank" rel="noopener noreferrer" class="text-amber-400 hover:text-amber-300 underline">Hudson Rock</a></p>`;
}

function hudsonRockFamilyChips(families) {
  const entries = Object.entries(families || {});
  if (!entries.length) return '';
  return `
      <div class="mb-3">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Stealer Families</p>
        <div class="flex flex-wrap gap-2">
          ${entries.map(([name, count]) => `<span class="text-xs bg-gray-800 px-2 py-1 rounded text-amber-300">${escapeHtml(name)} <span class="text-gray-500">${escapeHtml(String(count))}</span></span>`).join('')}
        </div>
      </div>`;
}

function hudsonRockShell(inner) {
  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Infostealer Exposure</h3>
      ${inner}
      ${hudsonRockAttribution()}
    </div>`;
}

function renderHudsonRockDomainCard(hr) {
  if (!hr) return '';

  if (!hr.found) {
    return hudsonRockShell(
      `<p class="text-sm text-gray-400">No infostealer-compromised machines are associated with this domain.</p>`
    );
  }

  const counts = [
    ['Total', hr.total],
    ['Employees', hr.employees],
    ['Users', hr.users],
    ['Third parties', hr.third_parties],
  ].filter(([, v]) => typeof v === 'number' && v > 0);

  return hudsonRockShell(`
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3">
        ${counts.map(([label, value]) => `
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">${escapeHtml(label)}</p>
          <p class="text-lg font-bold text-amber-300">${escapeHtml(String(value))}</p>
        </div>`).join('')}
      </div>
      ${hudsonRockFamilyChips(hr.stealer_families)}
      ${hr.last_employee_compromised ? `
      <div class="mb-2">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Last Employee Compromise</p>
        <p class="text-sm text-white">${escapeHtml(fmtPHT(hr.last_employee_compromised))}</p>
      </div>` : ''}
      ${hr.last_user_compromised ? `
      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Last User Compromise</p>
        <p class="text-sm text-white">${escapeHtml(fmtPHT(hr.last_user_compromised))}</p>
      </div>` : ''}`);
}

// Registered-service enumeration (v3.34.0). Two fields per row and nothing else:
// the service label the server asked for, and yes or no. The holehe modules also
// return partially masked recovery emails and phone numbers, which the server
// strips at the boundary and which must never appear here either.
//
// A service that could not answer is not in the list at all, so the count says
// how many of the allowlist replied. "Not registered" is only ever shown for a
// service that actually said so.
function renderHoleheCard(h) {
  if (!h || !(h.services || []).length) return '';
  const rows = (h.services || []).map(s => `
      <div class="flex items-center justify-between gap-3 py-1 border-b border-gray-800/50 last:border-0">
        <span class="text-sm text-gray-300">${escapeHtml(String(s.service || ''))}</span>
        <span class="text-xs font-bold ${s.registered ? 'text-amber-300' : 'text-gray-500'}">${s.registered ? 'REGISTERED' : 'no account'}</span>
      </div>`).join('');
  const checked = Number(h.checked || 0), total = Number(h.total || 0);
  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Registered Services</h3>
      <p class="text-xs text-gray-500 mb-3">
        ${escapeHtml(String(checked))} of ${escapeHtml(String(total))} checked services answered.
        A service that did not answer is not listed; an absent service is not evidence of no account.
      </p>
      ${rows}
      <p class="text-xs text-gray-600 mt-3">Checked with <a href="https://github.com/megadose/holehe" target="_blank" rel="noopener noreferrer" class="text-amber-400 hover:text-amber-300 underline">holehe</a> from this instance's own address.</p>
    </div>`;
}

function renderHudsonRockEmailCard(hr) {
  if (!hr) return '';

  if (!hr.found) {
    return hudsonRockShell(
      `<p class="text-sm text-gray-400">This sender address does not appear in infostealer logs.</p>`
    );
  }

  const services = [
    ['Corporate services', hr.total_corporate_services],
    ['User services', hr.total_user_services],
  ].filter(([, v]) => typeof v === 'number' && v > 0);

  return hudsonRockShell(`
      <p class="text-sm text-red-300 font-bold mb-3">The sender address appears in ${escapeHtml(String(hr.total))} infostealer log${hr.total === 1 ? '' : 's'}.</p>
      ${hudsonRockFamilyChips(hr.stealer_families)}
      ${services.length ? `
      <div class="grid grid-cols-2 gap-3 mb-3">
        ${services.map(([label, value]) => `
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">${escapeHtml(label)}</p>
          <p class="text-lg font-bold text-amber-300">${escapeHtml(String(value))}</p>
        </div>`).join('')}
      </div>` : ''}
      ${hr.first_compromised ? `
      <div class="mb-2">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">First Compromise</p>
        <p class="text-sm text-white">${escapeHtml(fmtPHT(hr.first_compromised))}</p>
      </div>` : ''}
      ${hr.last_compromised ? `
      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Last Compromise</p>
        <p class="text-sm text-white">${escapeHtml(fmtPHT(hr.last_compromised))}</p>
      </div>` : ''}`);
}

function renderRdapCard(rdap, whoisText) {
  if (!rdap || rdap.error === 'not_found') {
    if (whoisText) {
      return `
        <div class="bg-gray-900 border border-gray-800 rounded p-5">
          <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Registration (WHOIS fallback)</h3>
          <p class="text-xs text-amber-400 mb-3">RDAP unavailable for this TLD. Falling back to legacy WHOIS.</p>
          <pre class="text-xs text-gray-400 bg-gray-950 p-3 rounded overflow-x-auto max-h-64 whitespace-pre-wrap">${whoisText.replace(/</g, '&lt;')}</pre>
        </div>`;
    }
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Registration</h3>
        <p class="text-sm text-gray-500">Domain not found or no registration data available.</p>
      </div>`;
  }

  const events = rdap.events || {};
  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Registration (RDAP)</h3>
      <div class="grid grid-cols-2 md:grid-cols-3 gap-4 mb-4">
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Registered</p>
          <p class="text-amber-300 text-sm">${fmtPHT(events.registration)}</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Expires</p>
          <p class="text-amber-300 text-sm">${fmtPHT(events.expiration)}</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Last Changed</p>
          <p class="text-gray-400 text-sm">${fmtPHT(events['last changed'] || events['last update of RDAP database'])}</p>
        </div>
      </div>

      ${rdap.registrar ? `
      <div class="mb-3">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Registrar</p>
        <p class="text-sm text-white">${escapeHtml(rdap.registrar.name || rdap.registrar.handle || 'Unknown')}</p>
        ${rdap.registrar.email ? `<p class="text-xs text-gray-400">${escapeHtml(rdap.registrar.email)}</p>` : ''}
      </div>` : ''}

      ${rdap.registrant ? `
      <div class="mb-3">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Registrant</p>
        <p class="text-sm text-white">${escapeHtml(rdap.registrant.name || rdap.registrant.handle || 'Redacted (GDPR)')}</p>
        ${rdap.registrant.email ? `<p class="text-xs text-gray-400">${escapeHtml(rdap.registrant.email)}</p>` : ''}
      </div>` : ''}

      ${rdap.abuse_contact ? `
      <div class="mb-3">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Abuse Contact</p>
        <p class="text-sm text-white">${escapeHtml(rdap.abuse_contact.email || rdap.abuse_contact.name || 'Not listed')}</p>
      </div>` : ''}

      ${rdap.nameservers && rdap.nameservers.length ? `
      <div class="mb-3">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Nameservers</p>
        <div class="flex flex-wrap gap-2">
          ${rdap.nameservers.map(ns => `<span class="text-xs bg-gray-800 px-2 py-1 rounded text-gray-300">${escapeHtml(ns)}</span>`).join('')}
        </div>
      </div>` : ''}

      ${rdap.status && rdap.status.length ? `
      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">EPP Status</p>
        <div class="flex flex-wrap gap-2">
          ${rdap.status.map(s => `<span class="text-xs bg-gray-800 px-2 py-1 rounded text-amber-300">${escapeHtml(s)}</span>`).join('')}
        </div>
      </div>` : ''}
    </div>`;
}

function renderDnsCard(dns) {
  if (!dns) return '';

  const sections = [];
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA', 'SOA'];
  for (const t of types) {
    const records = dns[t] || [];
    if (records.length === 0) continue;
    sections.push(`
      <div class="mb-3">
        <p class="text-xs text-amber-400 font-bold uppercase tracking-wide mb-1">${t} Records</p>
        ${records.map(r => `<p class="text-xs text-gray-300 font-mono break-all">${r}</p>`).join('')}
      </div>`);
  }

  // Reverse DNS
  const ptrEntries = Object.entries(dns.ptr_records || {});
  if (ptrEntries.length > 0) {
    sections.push(`
      <div class="mb-3">
        <p class="text-xs text-amber-400 font-bold uppercase tracking-wide mb-1">Reverse DNS</p>
        ${ptrEntries.map(([ip, ptrs]) => `
          <p class="text-xs text-gray-300 font-mono">
            <span class="text-gray-500">${ip}</span> → ${ptrs.length ? ptrs.join(', ') : '<span class="text-gray-600">no PTR</span>'}
          </p>`).join('')}
      </div>`);
  }

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">DNS Records</h3>
      ${sections.length ? sections.join('') : '<p class="text-sm text-gray-500">No DNS records returned.</p>'}
    </div>`;
}

function renderNetworkCard(network) {
  if (!network || !network.ips || network.ips.length === 0) return '';

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Network Attribution</h3>
      ${network.ips.map(n => `
        <div class="mb-3 pb-3 border-b border-gray-800 last:border-0 last:pb-0">
          <div class="flex items-center gap-3 mb-2">
            <span class="text-amber-300 font-mono text-sm">${n.ip}</span>
            ${n.prefix ? `<span class="text-xs text-gray-500">${n.prefix}</span>` : ''}
          </div>
          <p class="text-xs text-gray-400">
            <span class="text-gray-500">ASN:</span> AS${n.asn || '?'}
            ${n.asn_holder ? `<span class="text-gray-500 ml-3">Holder:</span> ${n.asn_holder}` : ''}
          </p>
        </div>`).join('')}
    </div>`;
}

function renderCtCard(ct) {
  if (!ct) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Certificate Transparency</h3>
        <p class="text-sm text-gray-500">No data returned.</p>
      </div>`;
  }

  let sourceBadge = '';
  if (ct.source === 'crt.sh') {
    sourceBadge = '<span class="text-xs text-gray-500">via crt.sh</span>';
  } else if (ct.source === 'certspotter') {
    sourceBadge = '<span class="text-xs text-blue-400">via Certspotter (crt.sh fallback)</span>';
  }

  if (ct.error) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Certificate Transparency</h3>
        <div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-3">
          <p class="text-sm text-yellow-400 font-bold mb-1">CT sources unavailable</p>
          <p class="text-xs text-gray-400">${ct.error}</p>
        </div>
      </div>`;
  }

  if (!ct.certificates || ct.certificates.length === 0) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide">Certificate Transparency</h3>
          ${sourceBadge}
        </div>
        <p class="text-sm text-gray-500">No certificates found in CT logs for this domain.</p>
      </div>`;
  }

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide">Certificate Transparency Timeline</h3>
        ${sourceBadge}
      </div>
      <p class="text-xs text-gray-500 mb-3">${ct.certificates.length} certificate${ct.certificates.length !== 1 ? 's' : ''} found in CT logs (showing latest 25)</p>
      <div class="space-y-2">
        ${ct.certificates.slice(0, 25).map(c => `
          <div class="bg-gray-950 rounded p-3 border border-gray-800">
            <div class="flex items-center justify-between mb-1">
              <p class="text-xs text-amber-300 font-mono">${c.common_name || '(no CN)'}</p>
              <p class="text-xs text-gray-500">${fmtPHT(c.not_before)}</p>
            </div>
            <p class="text-xs text-gray-500 mb-1">Issuer: ${c.issuer && c.issuer.length > 80 ? c.issuer.slice(0, 80) + '...' : (c.issuer || 'Unknown')}</p>
            ${c.sans && c.sans.length > 1 ? `<p class="text-xs text-gray-400">SANs: ${c.sans.slice(0, 10).join(', ')}${c.sans.length > 10 ? ' ...' : ''}</p>` : ''}
          </div>`).join('')}
      </div>
    </div>`;
}

function renderSubdomainsCard(ct) {
  if (!ct || ct.error || !ct.subdomains || ct.subdomains.length === 0) return '';

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Subdomains (from CT logs)</h3>
      <p class="text-xs text-gray-500 mb-3">${ct.subdomains.length} unique subdomain${ct.subdomains.length !== 1 ? 's' : ''} observed</p>
      <div class="flex flex-wrap gap-2">
        ${ct.subdomains.slice(0, 100).map(s => `<span class="text-xs bg-gray-800 px-2 py-1 rounded text-gray-300 font-mono">${s}</span>`).join('')}
      </div>
    </div>`;
}


// ---- Telegram Intelligence ----

document.getElementById('telegram-btn').addEventListener('click', runTelegramLookup);
document.getElementById('telegram-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runTelegramLookup();
});

const TG_TYPE_BADGE = {
  user:    {label: 'User',    cls: 'bg-gray-800 text-gray-300 border-gray-700',
            icon: '<circle cx="12" cy="7" r="4"/><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/>'},
  bot:     {label: 'Bot',     cls: 'bg-purple-900/30 text-purple-300 border-purple-900',
            icon: '<rect x="3" y="11" width="18" height="10" rx="2"/><circle cx="12" cy="5" r="2"/><path d="M12 7v4"/><path d="M8 16h.01"/><path d="M16 16h.01"/>'},
  channel: {label: 'Channel', cls: 'bg-orange-900/20 text-orange-300 border-orange-900',
            icon: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>'},
  group:   {label: 'Group',   cls: 'bg-green-900/20 text-green-400 border-green-700',
            icon: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>'},
  unknown: {label: 'Unknown', cls: 'bg-gray-800/50 text-gray-500 border-gray-700',
            icon: '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 2-3 4"/><path d="M12 17h.01"/>'},
};

const TG_TIER_LABEL = {scrape: 'via t.me scrape', bot_api: 'via Bot API', mtproto: 'via MTProto'};

function tgTierTag(source) {
  if (!source) return '';
  return `<span class="text-[9px] text-gray-600 border border-gray-700 rounded px-1 ml-1.5 align-middle uppercase tracking-wide" title="${escapeAttr(TG_TIER_LABEL[source] || source)}">${escapeHtml(source.replace('_api', ''))}</span>`;
}

function normalizeTelegramInput(raw) {
  raw = raw.trim();
  if (raw.startsWith('@')) raw = raw.slice(1);
  const m = raw.match(/t\.me\/(?:s\/)?([a-zA-Z0-9_]{4,32})/i);
  if (m) return m[1];
  return raw.split('/')[0].split('?')[0].split('#')[0];
}

async function runTelegramLookup() {
  const raw = document.getElementById('telegram-input').value.trim();
  const resultEl = document.getElementById('telegram-result');

  if (!raw) return;

  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Resolving entity across scrape / Bot API / MTProto…</p>';
  resultEl.classList.remove('hidden');

  try {
    const res = await fetch('/api/telegram/lookup', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({query: raw}),
    });
    const data = await res.json();

    if (!res.ok) {
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">Lookup failed</p>
        <p class="text-xs text-gray-400">${escapeHtml(data.detail || ('HTTP ' + res.status))}</p>
      </div>`;
      return;
    }

    renderTelegramResult(resultEl, data);
  } catch (e) {
    const msg = e instanceof SyntaxError
      ? 'Lookup timed out or failed, try again.'
      : `Request failed: ${escapeHtml(e.message)}`;
    resultEl.innerHTML = `<p class="text-red-400 text-sm">${msg}</p>`;
  }
}

function renderTelegramResult(el, data) {
  const cacheBadge = data.cache_hit
    ? '<span class="text-xs text-gray-500">cached</span>'
    : '<span class="text-xs text-green-400">fresh</span>';

  el.innerHTML = `
    ${renderTelegramHeader(data, cacheBadge)}
    ${renderTelegramTierStrip(data.tiers)}
    ${renderTelegramMessages(data.messages)}
    ${renderTelegramIocs(data.iocs, data.identifier)}
  `;

  el.querySelectorAll('.tg-username-pivot').forEach(b =>
    b.addEventListener('click', () => pivotToUsernameEnum(b.dataset.handle)));
  el.querySelectorAll('.tg-telegram-pivot').forEach(b =>
    b.addEventListener('click', () => pivotToTelegram(b.dataset.handle)));
}

function renderTelegramHeader(data, cacheBadge) {
  const h = data.header || {};
  const val = (f) => (h[f] && h[f].value != null) ? h[f].value : null;
  const src = (f) => (h[f] && h[f].value != null) ? h[f].source : null;

  const photoUrl = val('photo_url');
  const safePhotoUrl = photoUrl && /^https:\/\//i.test(photoUrl) ? photoUrl : null;
  const displayName = val('display_name') || h.handle;
  const photoHtml = safePhotoUrl
    ? `<img src="${escapeAttr(safePhotoUrl)}" class="w-16 h-16 rounded-full border border-gray-700 flex-shrink-0" alt="" onerror="this.style.display='none'" />`
    : `<div class="w-16 h-16 rounded-full bg-gray-800 flex items-center justify-center text-amber-400 font-bold text-2xl flex-shrink-0">${escapeHtml((displayName || '?').charAt(0).toUpperCase())}</div>`;

  const typeBadge = TG_TYPE_BADGE[h.entity_type] || TG_TYPE_BADGE.unknown;
  const badgeHtml = `<span class="inline-flex items-center gap-1.5 text-xs font-bold px-2 py-1 rounded border ${typeBadge.cls}">
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${typeBadge.icon}</svg>
    ${typeBadge.label}
  </span>`;

  const flags = [];
  if (val('verified')) flags.push('<span class="inline-flex items-center gap-1 text-xs font-bold px-2 py-1 rounded bg-green-900/20 text-green-400 border border-green-700"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>Verified</span>');
  if (val('scam')) flags.push('<span class="text-xs font-bold px-2 py-1 rounded bg-red-900/40 text-red-300 border border-red-700 animate-pulse">⚠ SCAM</span>');
  if (val('fake')) flags.push('<span class="text-xs font-bold px-2 py-1 rounded bg-red-900/40 text-red-300 border border-red-700 animate-pulse">⚠ FAKE</span>');
  if (val('premium')) flags.push('<span class="text-xs font-bold px-2 py-1 rounded bg-amber-900/20 text-amber-300 border border-amber-700">★ Premium</span>');

  const memberCount = val('member_count');
  const memberLabel = h.entity_type === 'group' ? 'members' : 'subscribers';

  const metaLines = [];
  if (memberCount != null) metaLines.push(`<span class="text-gray-300 font-bold">${Number(memberCount).toLocaleString()}</span> ${memberLabel}${tgTierTag(src('member_count'))}`);
  if (val('dc_location')) metaLines.push(`<span class="text-gray-400">DC:</span> ${escapeHtml(val('dc_location'))}${tgTierTag(src('dc_location'))}`);
  if (val('account_era_estimate')) metaLines.push(`<span class="text-gray-400">Est. account era:</span> ${escapeHtml(val('account_era_estimate'))}${tgTierTag(src('account_era_estimate'))}`);

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-start justify-between mb-3 gap-3 flex-wrap">
        <div class="flex items-start gap-4 min-w-0">
          ${photoHtml}
          <div class="min-w-0">
            <div class="flex items-center gap-2 flex-wrap mb-1">
              <h3 class="text-base font-bold text-white truncate">${escapeHtml(displayName)}</h3>
              ${badgeHtml}
            </div>
            <p class="text-xs text-amber-400 mb-2">
              <a href="${escapeAttr(h.canonical_url)}" target="_blank" rel="noopener noreferrer" class="hover:text-amber-300">${escapeHtml(h.handle)} ↗</a>
            </p>
            ${flags.length ? `<div class="flex flex-wrap gap-2 mb-2">${flags.join('')}</div>` : ''}
            ${val('bio') ? `<p class="text-xs text-gray-400 max-w-2xl">${escapeHtml(val('bio'))}${tgTierTag(src('bio'))}</p>` : ''}
          </div>
        </div>
        <div class="flex items-center gap-2 flex-shrink-0">
          <button class="tg-username-pivot text-xs bg-gray-800 hover:bg-gray-700 text-amber-300 px-3 py-1.5 rounded transition" data-handle="${escapeAttr(data.identifier)}">→ Username Enum</button>
          ${cacheBadge}
        </div>
      </div>
      ${metaLines.length ? `<div class="flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-400 mt-3 pt-3 border-t border-gray-800">${metaLines.join('')}</div>` : ''}
    </div>`;
}

function renderTelegramTierStrip(tiers) {
  if (!tiers) return '';
  const labels = {tier1: 'Scrape (free)', tier2: 'Bot API', tier3: 'MTProto'};
  const stateText = (t) => {
    if (t.ok) return {txt: 'ok', cls: 'text-green-400'};
    const map = {
      no_creds: 'not configured', not_applicable: 'not applicable to this entity type',
      not_authenticated: 'session not authenticated', unresolved: 'no public page',
      not_found: 'not found', flood_wait: 'rate limited by Telegram', error: t.error || 'error',
    };
    return {txt: map[t.state] || t.state, cls: t.state === 'error' || t.state === 'flood_wait' ? 'text-yellow-400' : 'text-gray-500'};
  };
  return `<div class="flex flex-wrap gap-x-5 gap-y-1 text-xs px-1">
    ${Object.entries(labels).map(([key, label]) => {
      const t = tiers[key];
      if (!t) return '';
      const s = stateText(t);
      return `<span class="text-gray-600">${label}: <span class="${s.cls}">${escapeHtml(s.txt)}</span></span>`;
    }).join('')}
  </div>`;
}

function renderTelegramMessages(messages) {
  if (!messages || messages.length === 0) return '';

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Recent Messages (${messages.length})</h3>
      <div class="space-y-3">
        ${messages.slice().reverse().map(m => `
          <div class="bg-gray-950 rounded p-3 border border-gray-800">
            <div class="flex items-center justify-between mb-2">
              <div class="flex items-center gap-2">
                <span class="text-xs text-gray-500">${fmtPHT(m.timestamp)}</span>
                ${m.views ? `<span class="text-xs text-gray-600">${escapeHtml(m.views)} views</span>` : ''}
                ${m.forwarded_from ? `<span class="text-xs text-blue-400">⤴ ${escapeHtml(m.forwarded_from)}</span>` : ''}
              </div>
              ${m.link ? `<a href="${escapeAttr(m.link)}" target="_blank" rel="noopener noreferrer" class="text-xs text-amber-400 hover:text-amber-300">view ↗</a>` : ''}
            </div>
            ${m.body ? `<p class="text-sm text-gray-200 whitespace-pre-wrap break-words">${escapeHtml(m.body).slice(0, 800)}${m.body.length > 800 ? '...' : ''}</p>` : ''}
          </div>`).join('')}
      </div>
    </div>`;
}

function renderTelegramIocs(iocs, ownIdentifier) {
  if (!iocs) return '';

  const sections = [
    {key: "telegram_handles", label: "Other Telegram Handles", color: "amber-300", kind: "handle"},
    {key: "urls", label: "URLs", color: "gray-300", kind: "url"},
    {key: "crypto_btc", label: "Bitcoin Addresses", color: "yellow-400", kind: "crypto"},
    {key: "crypto_eth", label: "Ethereum Addresses", color: "blue-400", kind: "crypto"},
    {key: "crypto_trc20", label: "TRON / USDT TRC20", color: "green-400", kind: "crypto"},
    {key: "emails", label: "Email Addresses", color: "purple-400", kind: "plain"},
    {key: "phones_ph", label: "PH Phone Numbers", color: "amber-300", kind: "plain"},
    {key: "phones_intl", label: "International Phones", color: "gray-300", kind: "plain"},
    {key: "brands", label: "Brands Mentioned", color: "amber-300", kind: "plain"},
  ];

  const renderedSections = sections
    .filter(s => iocs[s.key] && iocs[s.key].length > 0)
    .map(s => {
      const items = iocs[s.key].slice(0, 50);
      const itemsHtml = items.map(item => {
        const escaped = escapeHtml(item);
        if (s.kind === "crypto") {
          return `<span class="inline-flex items-center gap-1 bg-gray-800 px-2 py-1 rounded text-xs font-mono">
            <span class="text-gray-200 break-all">${escaped}</span>
            <button onclick="pivotToCrypto('${item.replace(/'/g, "\\'")}')" class="text-amber-400 hover:text-amber-300 text-xs font-bold">↗</button>
          </span>`;
        }
        if (s.kind === "url") {
          return `<span class="inline-flex items-center gap-1 bg-gray-800 px-2 py-1 rounded text-xs font-mono">
            <span class="text-gray-200 break-all">${escaped}</span>
            <button onclick="pivotToUrlExpander('${item.replace(/'/g, "\\'")}')" class="text-amber-400 hover:text-amber-300 text-xs font-bold">↗</button>
          </span>`;
        }
        if (s.kind === "handle") {
          return `<span class="inline-flex items-center gap-1 bg-gray-800 px-2 py-1 rounded text-xs font-mono">
            <span class="text-gray-200">@${escaped}</span>
            <button class="tg-telegram-pivot text-amber-400 hover:text-amber-300 text-xs font-bold" data-handle="${escapeAttr(item)}" title="Look up on this tab">↗</button>
            <button class="tg-username-pivot text-blue-400 hover:text-blue-300 text-xs font-bold" data-handle="${escapeAttr(item)}" title="Run Username Enumeration">☰</button>
          </span>`;
        }
        return `<span class="bg-gray-800 px-2 py-1 rounded text-xs font-mono text-gray-200 break-all">${escaped}</span>`;
      }).join('');

      return `
        <div class="mb-4">
          <p class="text-xs text-${s.color} font-bold uppercase tracking-wide mb-2">${s.label} (${iocs[s.key].length})</p>
          <div class="flex flex-wrap gap-2">${itemsHtml}</div>
        </div>`;
    });

  if (renderedSections.length === 0) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">IOCs</h3>
        <p class="text-sm text-gray-500">No IOCs extracted from the bio or visible messages.</p>
      </div>`;
  }

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-4 uppercase tracking-wide">Extracted IOCs</h3>
      ${renderedSections.join('')}
    </div>`;
}

function pivotToUsernameEnum(handle) {
  document.getElementById('username-input').value = handle;
  document.querySelector('[data-tab="username"]').click();
  document.getElementById('username-btn').click();
}

function pivotToUrlExpander(url) {
  document.getElementById('url-input').value = url;
  document.querySelector('[data-tab="url"]').click();
  document.getElementById('url-btn').click();
}

function pivotToTelegram(handle) {
  document.getElementById('telegram-input').value = handle;
  document.getElementById('telegram-btn').click();
}

function escapeHtml(s) {
  if (!s) return '';
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function pivotToCrypto(address) {
  document.getElementById('crypto-address').value = address;
  document.querySelector('[data-tab="crypto"]').click();
  document.getElementById('crypto-btn').click();
}

function pivotToScanner(url) {
  document.getElementById('scan-url').value = url;
  document.querySelector('[data-tab="scanner"]').click();
  document.getElementById('scan-btn').click();
}

// ---- Sample button handler ----
// Pre-fills target input with sample value, then triggers the lookup button

document.querySelectorAll('.sample-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const sample = btn.dataset.sample;
    const targetId = btn.dataset.target;
    const triggerId = btn.dataset.trigger;
    const targetEl = document.getElementById(targetId);
    const triggerEl = document.getElementById(triggerId);
    if (targetEl) {
      targetEl.value = sample;
      targetEl.focus();
    }
    if (triggerEl) {
      // Slight delay so the input update visually registers before the click
      setTimeout(() => triggerEl.click(), 100);
    }
  });
});

// ---- Landing extras collapse on first investigation ----
// Hides the hero cards, threat pulse, examples grid, and news strip
// once the user runs their first crypto lookup.


// ---- IP Reputation ----

document.getElementById('ip-btn').addEventListener('click', runIpLookup);
document.getElementById('ip-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runIpLookup();
});

// Set by the Refresh control immediately before it re-triggers a lookup, and
// consumed once. A refresh goes through the same endpoint and therefore the
// same per-IP limiter as any other lookup, so it costs a lookup. That is
// deliberate: it is what stops Refresh being a free way to spend the upstream
// source quotas.
let _feRefreshOnce = false;

function _takeRefreshFlag() {
  const r = _feRefreshOnce;
  _feRefreshOnce = false;
  return r;
}

async function runIpLookup() {
  const raw = document.getElementById('ip-input').value.trim();
  const resultEl = document.getElementById('ip-result');

  if (!raw) return;

  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Querying Shodan InternetDB, GreyNoise, RIPEstat, URLhaus, and reverse DNS...</p>';
  resultEl.classList.remove('hidden');

  try {
    const res = await fetch(`/api/ip/lookup/${encodeURIComponent(raw)}${_takeRefreshFlag() ? '?refresh=1' : ''}`);
    const data = await res.json();

    if (!res.ok) {
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">Lookup failed</p>
        <p class="text-xs text-gray-400">${data.detail}</p>
      </div>`;
      return;
    }

    renderIpResult(resultEl, data);

    // Abuse report card is an enhancement, never let it regress the IP result.
    try {
      const ipAbuse = document.createElement('div');
      ipAbuse.className = 'mt-4';
      resultEl.appendChild(ipAbuse);
      renderAbuseReportCard(ipAbuse, {
        target: data.ip,
        targetType: 'ip',
        label: 'Hosting provider (RDAP abuse-c)',
        defaultCategory: abusePickIpCategory(data),
        evidence: abuseBuildIpEvidence(data),
      });
    } catch (abuseErr) {
      console.error('abuse card render failed (IP tab):', abuseErr);
    }
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${e.message}</p>`;
  }
}

function renderIpResult(el, data) {
  const cacheBadge = data.cache_hit
    ? '<span class="text-xs text-gray-500">cached</span>'
    : '<span class="text-xs text-green-400">fresh</span>';

  el.innerHTML = `
    <div class="flex justify-end mb-3">
      <button class="ip-download-pdf inline-flex items-center gap-1.5 bg-gray-800 text-amber-300 border border-gray-700 hover:bg-gray-700 hover:text-amber-200 font-semibold px-3 py-1.5 rounded text-xs transition" title="Download this report as a PDF">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>
        Download Report
      </button>
    </div>
    ${renderReputationVerdict(data.reputation)}
    ${renderIpSummary(data, cacheBadge)}
    ${renderAsnIntel(data.asn_intel)}
    ${renderIpClassification(data.greynoise)}
    ${renderReputationPorts(data.reputation, data.shodan, data.cve_details)}
    ${renderReputationSources(data.reputation)}
    ${renderIpUrlhaus(data.urlhaus)}
  `;
  const dlBtn = el.querySelector('.ip-download-pdf');
  if (dlBtn) dlBtn.addEventListener('click', () => downloadIpReportPdf(data));
  wireAsnIntel(el, data.asn_intel);
}

// ---- v3.20.0 ASN intelligence: identity + announced prefixes come with the
// lookup; peers/upstreams ("routing relationships") are expand-to-load, see
// wireAsnIntel below. Source is RIPEstat only - see app/ip_sources/asn_intel.py
// for why (BGPview, the originally-briefed source, shut down 2025-11-26).
function renderAsnIntel(asn) {
  if (!asn) return '';
  if (!asn.available) {
    return `<div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4">
      <h3 class="text-sm font-bold text-gray-300 mb-1 uppercase tracking-wide">ASN Intelligence</h3>
      <p class="text-xs text-gray-500">Unavailable, RIPEstat ASN lookup failed or the IP has no announced ASN.</p>
    </div>`;
  }

  const p = asn.prefixes || {list: [], count: 0, truncated: false};
  const orgLabel = [asn.name, asn.description].filter(Boolean).join(', ') || `AS${asn.asn}`;
  const truncNote = p.truncated
    ? `<p class="text-xs text-amber-400/80 mt-2">Showing the first ${p.list.length.toLocaleString()} of ${p.count.toLocaleString()} prefixes, list capped for display.</p>`
    : '';

  return `
    <details class="bg-gray-900 border border-gray-800 rounded mb-4">
      <summary class="cursor-pointer px-5 py-3 text-sm font-bold text-gray-300 hover:text-amber-400 transition select-none">
        ASN Intelligence, AS${asn.asn} ${escapeHtml(orgLabel)}
      </summary>
      <div class="px-5 pb-5">
        <p class="text-sm text-gray-300 mb-4">${escapeHtml(asn.summary)}</p>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
          <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">ASN</p><p class="text-amber-300 text-sm">AS${asn.asn}</p></div>
          ${asn.name ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Name</p><p class="text-gray-200 text-sm">${escapeHtml(asn.name)}</p></div>` : ''}
          ${asn.description ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Org</p><p class="text-gray-200 text-sm">${escapeHtml(asn.description)}</p></div>` : ''}
          ${asn.covering_prefix ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Covering Prefix</p><p class="text-gray-200 text-sm font-mono">${escapeHtml(asn.covering_prefix)}</p></div>` : ''}
        </div>

        <div class="border-t border-gray-800 pt-4">
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Announced Prefixes (${p.count.toLocaleString()})</p>
          <div id="asn-prefix-list" class="font-mono text-xs text-gray-300 space-y-0.5 max-h-64 overflow-y-auto"></div>
          <button id="asn-prefix-showmore" class="hidden mt-2 text-xs text-amber-400 hover:text-amber-300"></button>
          ${truncNote}
        </div>

        <div class="border-t border-gray-800 pt-4 mt-4">
          <details id="asn-routing-details">
            <summary class="cursor-pointer text-xs text-amber-400 hover:text-amber-300 select-none">Load routing relationships (upstreams / peers) &#8594;</summary>
            <div id="asn-routing-body" class="mt-3"></div>
          </details>
        </div>
      </div>
    </details>`;
}

function wireAsnIntel(el, asn) {
  if (!asn || !asn.available) return;

  const listEl = el.querySelector('#asn-prefix-list');
  const moreBtn = el.querySelector('#asn-prefix-showmore');
  if (listEl && moreBtn) {
    const prefixes = (asn.prefixes && asn.prefixes.list) || [];
    rwSetupShowMore(moreBtn, prefixes, (rows) => {
      listEl.innerHTML = rows.length
        ? rows.map(pfx => `<div>${escapeHtml(pfx)}</div>`).join('')
        : '<p class="text-gray-500">No prefixes returned.</p>';
    }, 15);
  }

  const routingDetails = el.querySelector('#asn-routing-details');
  if (routingDetails) {
    routingDetails.addEventListener('toggle', function onToggle() {
      if (!this.open) return;
      this.removeEventListener('toggle', onToggle);
      loadAsnRouting(asn.asn, el.querySelector('#asn-routing-body'));
    });
  }
}

async function loadAsnRouting(asnNum, bodyEl) {
  if (!bodyEl) return;
  bodyEl.innerHTML = '<p class="text-gray-400 text-xs animate-pulse">Loading routing relationships…</p>';
  try {
    const res = await fetch(`/api/ip/asn/${encodeURIComponent(asnNum)}/routing`);
    const data = await res.json();
    if (!res.ok || !data.available) {
      bodyEl.innerHTML = '<p class="text-xs text-gray-500">Routing data unavailable.</p>';
      return;
    }
    bodyEl.innerHTML = renderAsnRouting(data);
  } catch (e) {
    bodyEl.innerHTML = `<p class="text-xs text-red-400">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

function renderAsnRouting(data) {
  const fmtBucket = (bucket) => (bucket.shown || []).map(n =>
    `<div class="flex items-center justify-between gap-3 py-1 border-b border-gray-800/50 last:border-0">
      <span class="text-gray-200 truncate">${n.name ? escapeHtml(n.name) + ' ' : ''}<span class="text-gray-500 font-mono text-xs">AS${n.asn}</span></span>
      <span class="text-gray-600 text-xs flex-shrink-0">power ${n.power != null ? n.power : '?'}</span>
    </div>`).join('') || '<p class="text-gray-500 text-xs">None observed.</p>';

  return `
    <p class="text-xs text-gray-500 mb-3">${escapeHtml(data.caveat || '')}</p>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Upstream-side (${data.upstream_side.total.toLocaleString()})</p>
        ${fmtBucket(data.upstream_side)}
      </div>
      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Downstream-side (${data.downstream_side.total.toLocaleString()})</p>
        ${fmtBucket(data.downstream_side)}
      </div>
    </div>
    ${data.uncertain_count ? `<p class="text-xs text-gray-600 mt-3">${data.uncertain_count.toLocaleString()} additional relationships RIPE could not confidently classify.</p>` : ''}
  `;
}

// ---- v3.9.0 multi-source reputation rendering ----
function renderReputationVerdict(rep) {
  if (!rep || !rep.verdict) return '';
  const vd = rep.verdict;
  const v = vd.verdict || 'CLEAN';
  // INCOMPLETE is not a judgement about the IP, it is a statement about our
  // coverage, so it renders gray rather than green: the absence of a flag from
  // a source that was never asked is not a clean result.
  const color = {MALICIOUS: 'red', SUSPICIOUS: 'amber', CLEAN: 'green', INCOMPLETE: 'gray'}[v] || 'gray';
  const unavailable = vd.sources_unavailable || [];

  // Always state coverage, whatever the verdict. An operator reading CLEAN needs
  // to know it means "all four answered and none flagged it", not "nothing came back".
  const coverage = vd.coverage_note
    ? `<p class="text-xs text-gray-500 mt-2">${escapeHtml(vd.coverage_note)}</p>`
    : '';

  // What the address is, when it is published infrastructure (v3.34.1). An abuse
  // report against a public resolver or a CDN edge is about one client or one
  // tenant, not about an address millions of people use on purpose, so the
  // verdict is capped at SUSPICIOUS and the card says so with the vendor page it
  // was read from. Shown even when nothing was capped, because "this is Quad9"
  // is context an operator wants before reading anything else on the card.
  const infra = vd.infrastructure ? `
      <div class="mt-2 text-xs ${vd.infrastructure.capped ? 'text-amber-300' : 'text-gray-400'}">
        <span class="uppercase tracking-wide text-gray-500">Widely-used infrastructure:</span>
        ${escapeHtml(vd.infrastructure.label)} <span class="text-gray-500">(${escapeHtml(vd.infrastructure.kind)})</span>
        ${vd.infrastructure.capped ? ' &middot; verdict capped at SUSPICIOUS' : ''}
        <a href="${escapeAttr(vd.infrastructure.source)}" target="_blank" rel="noopener noreferrer" class="ml-1 text-gray-600 hover:text-amber-400 underline">published list</a>
      </div>` : '';

  const missing = unavailable.length ? `
      <div class="mt-2 text-xs text-gray-400">
        <span class="text-gray-500 uppercase tracking-wide">Not consulted:</span>
        ${unavailable.map(u => `<span class="ml-1 px-1.5 py-0.5 rounded bg-gray-800 border border-gray-700">${escapeHtml(u.label || u.source)} <span class="text-gray-500">${escapeHtml(u.state || '')}</span></span>`).join('')}
      </div>` : '';

  // Every nonzero signal, whatever the verdict. The reported case was an
  // AbuseIPDB score of 24% over 8 reports rendering as a bare CLEAN, because
  // the only route a score had to the card was the threshold reasoning string
  // and 24 sits under the cutoff of 25. The cutoff is unchanged; the evidence
  // is now always shown, so the threshold decides the colour and not whether
  // the operator gets to see the number.
  const signals = (vd.signals || []).length ? `
      <div class="mt-3 flex flex-wrap gap-3">
        ${vd.signals.map(sig => `
        <div class="bg-gray-950 border border-gray-800 rounded px-3 py-2">
          <p class="text-[10px] text-gray-500 uppercase tracking-wide">${escapeHtml(sig.source)} ${escapeHtml(sig.label)}</p>
          <p class="text-sm font-bold text-amber-300">${escapeHtml(sig.value)}</p>
          ${sig.detail ? `<p class="text-[10px] text-gray-500 mt-0.5">${escapeHtml(sig.detail)}</p>` : ''}
        </div>`).join('')}
      </div>` : '';

  return `
    <div class="bg-gray-900 border-l-4 border-${color}-500 rounded p-4 mb-4">
      <div class="flex items-center justify-between gap-3 flex-wrap">
        <div class="flex items-center gap-3 flex-wrap">
          <span class="text-${color}-400 font-bold text-lg uppercase tracking-wide">${escapeHtml(v)}</span>
          <span class="text-sm text-gray-300">${escapeHtml(vd.reasoning || '')}</span>
        </div>
        ${rep._target ? `<button class="fe-refresh-btn text-xs text-gray-500 hover:text-amber-400 transition border border-gray-700 hover:border-amber-400 rounded px-2 py-1" data-refresh-kind="ip" data-refresh-target="${escapeAttr(rep._target)}" title="Re-query the reputation sources, bypassing the 6 hour cache (ASN routing data has its own 24 hour cache)">&#8635; Refresh</button>` : ''}
      </div>
      ${signals}
      ${coverage}
      ${infra}
      ${missing}
      ${renderGeoConsensus(rep.geo)}
    </div>`;
}

// Shown before any lookup runs when the instance has no reputation credentials
// at all. Without it the tab returns a verdict computed from nothing and never
// says why, which is exactly how a misleading CLEAN reaches an operator.
function renderReputationSourceNotice() {
  const cfg = (FE_CONFIG && FE_CONFIG.ipReputation) || null;
  if (!cfg) return '';
  if (cfg.none_configured) {
    return `
      <div class="bg-amber-950 border border-amber-800 rounded p-3 mb-4 text-xs text-amber-200">
        <strong class="text-amber-300">No reputation sources are configured on this instance.</strong>
        All ${escapeHtml(String(cfg.total))} of ${escapeHtml(cfg.labels || '')}
        need an API key, so a lookup cannot return a reputation verdict. Set the keys listed under
        "IP Reputation" in <code class="text-amber-300">.env.example</code> and restart.
      </div>`;
  }
  if (cfg.configured < cfg.total) {
    const names = (cfg.missing || []).map(m => `${m.label} (${m.env})`).join(', ');
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-3 mb-4 text-xs text-gray-400">
        ${escapeHtml(String(cfg.configured))} of ${escapeHtml(String(cfg.total))} reputation sources are configured.
        Verdicts will be marked INCOMPLETE. Missing: ${escapeHtml(names)}. See <code class="text-gray-300">.env.example</code>.
      </div>`;
  }
  return '';
}

function renderGeoConsensus(geo) {
  if (!geo || !geo.countries || !Object.keys(geo.countries).length) return '';
  const entries = Object.entries(geo.countries);
  if (geo.agreement) {
    return `<p class="text-xs text-gray-400 mt-2">Geolocation: ${escapeHtml(entries[0][0])} (${escapeHtml(entries[0][1].join(', '))})</p>`;
  }
  const parts = entries.map(([c, srcs]) => `${escapeHtml(c)} (${srcs.map(escapeHtml).join(', ')})`).join('; ');
  const caveat = geo.is_hosting_asn ? ' <span class="text-gray-500">- hosting/VPS ASN, geolocation is often unreliable</span>' : '';
  return `<p class="text-xs text-amber-400/90 mt-2">⚠ Geo disputed: ${parts}${caveat}</p>`;
}

function renderReputationPorts(rep, shodan, cveDetails) {
  const pd = (rep && rep.ports) || {};
  const ports = pd.ports || [];
  const srcBadge = (s) => `<span class="text-[10px] px-1 py-0.5 rounded bg-gray-800 text-gray-400 border border-gray-700">${s === 'shodan' ? 'Shodan' : 'Censys'}</span>`;
  let portsHtml;
  if (ports.length) {
    portsHtml = ports.map(p => `<div class="flex items-center gap-2 py-1 border-b border-gray-800/50 last:border-0">
      <span class="text-amber-300 font-mono text-sm w-14">${p.port}</span>
      <span class="text-gray-300 text-sm flex-1">${escapeHtml(p.service || '')}</span>
      <span class="flex gap-1">${(p.sources || []).map(srcBadge).join('')}</span></div>`).join('');
  } else {
    const consulted = (pd.consulted || []).join(' + ') || 'no port sources available';
    portsHtml = `<p class="text-sm text-gray-400">No open ports observed (checked ${escapeHtml(consulted)}).</p>`;
  }
  let cveHtml = '';
  const vulns = (shodan && shodan.vulns) || [];
  if (vulns.length) {
    cveHtml = `<div class="mt-3 pt-3 border-t border-gray-800"><p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Vulnerabilities (Shodan)</p>` +
      vulns.slice(0, 15).map(c => {
        const det = (cveDetails || {})[c] || {};
        return `<span class="inline-block text-xs font-mono text-red-400 mr-3 mb-1">${escapeHtml(c)}${det.cvss ? ' (' + det.cvss + ')' : ''}${det.kev ? ' KEV' : ''}</span>`;
      }).join('') + `</div>`;
  }
  return `<div class="bg-gray-900 border border-gray-800 rounded p-5">
    <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Open Ports & Services</h3>
    ${portsHtml}${cveHtml}${censysNote((rep && rep.sources) ? rep.sources.censys : null)}</div>`;
}

function _repCard(title, src, renderer) {
  src = src || {state: 'error', ok: false, error: 'unavailable', data: {}};
  let body;
  if (src.state === 'no_key') body = '<p class="text-xs text-gray-500">No API key configured.</p>';
  else if (src.state === 'quota') body = `<p class="text-xs text-yellow-400">Quota reached: ${escapeHtml(src.error || '')}</p>`;
  else if (src.state === 'error') body = `<p class="text-xs text-red-400">Error: ${escapeHtml(src.error || 'unknown')}</p>`;
  else body = renderer(src.data || {}, src.state);
  return `<div class="bg-gray-900 border border-gray-800 rounded p-4">
    <h4 class="text-xs font-bold text-amber-300 uppercase tracking-wide mb-2">${title}</h4>${body}</div>`;
}

// The four sources the verdict is computed over. Censys is not here: it votes on
// nothing, so a sub-card of its own next to the voters said otherwise. It
// appears as one grey line under the ports it contributes, see censysNote().
function renderReputationSources(rep) {
  if (!rep || !rep.sources) return '';
  const s = rep.sources;
  return `<div class="grid grid-cols-1 md:grid-cols-2 gap-3">
    ${_repCard('AbuseIPDB', s.abuseipdb, _repAbuseIpdb)}
    ${_repCard('VirusTotal', s.virustotal, _repVirusTotal)}
    ${_repCard('AlienVault OTX', s.otx, _repOtx)}
    ${_repCard('ThreatFox', s.threatfox, _repThreatFox)}
  </div>`;
}

// Censys, in one grey line on the ports card.
//
// Running out of the monthly credit allowance is an expected state of the free
// tier (100 credits a month, one per host lookup), not a fault, so it reads as a
// note and not as the red error the generic sub-card used to show. Being absent,
// unconfigured or switched off says nothing at all: silence is correct, because
// nothing was asked.
function censysNote(src) {
  if (!src) return '';
  const grey = (txt) => `<p class="text-xs text-gray-500 mt-2">${escapeHtml(txt)}</p>`;
  if (src.state === 'no_credits') return grey('Censys: monthly credits exhausted');
  if (src.state === 'quota') return grey('Censys: rate limit reached, try again shortly');
  if (src.state === 'error') return grey('Censys: unavailable for this lookup');
  if (src.state === 'no_key' || src.state === 'disabled') return '';
  const d = src.data || {};
  const bits = [];
  const n = (d.ports || []).length;
  bits.push(n === 1 ? '1 service observed' : `${n} services observed`);
  if (d.os) bits.push(`OS ${d.os}`);
  if (d.asn) bits.push(`AS${d.asn}${d.asn_name ? ' ' + d.asn_name : ''}`);
  return grey('Censys: ' + bits.join(', '));
}

function _repAbuseIpdb(d) {
  const conf = (d.confidence != null) ? d.confidence : 0;
  const color = conf >= 75 ? 'red' : conf >= 25 ? 'amber' : 'green';
  const cats = (d.categories || []).map(c => `<span class="text-[10px] px-1.5 py-0.5 rounded bg-gray-800 text-gray-400">${escapeHtml(c)}</span>`).join(' ');
  return `<div class="flex items-center gap-2 mb-2"><div class="flex-1 bg-gray-800 rounded h-2 overflow-hidden"><div class="bg-${color}-500 h-2" style="width:${conf}%"></div></div><span class="text-sm text-${color}-400 font-bold">${conf}%</span></div>
    <p class="text-xs text-gray-400">${d.total_reports || 0} reports from ${d.distinct_users || 0} reporters${d.last_reported ? ', last ' + escapeHtml(String(d.last_reported).slice(0, 10)) : ''}.</p>
    ${d.usage_type ? `<p class="text-xs text-gray-500">Usage: ${escapeHtml(d.usage_type)}</p>` : ''}
    ${cats ? `<div class="flex flex-wrap gap-1 mt-2">${cats}</div>` : ''}`;
}

function _repVirusTotal(d) {
  const mal = d.malicious || 0, tot = d.total_engines || 0;
  const color = mal >= 3 ? 'red' : mal >= 1 ? 'amber' : 'green';
  return `<p class="text-sm"><span class="text-${color}-400 font-bold">${mal}/${tot}</span> <span class="text-gray-400">vendors flagged malicious</span>${d.suspicious ? ` (${d.suspicious} suspicious)` : ''}.</p>
    ${(d.flagged_vendors || []).length ? `<p class="text-xs text-gray-500 mt-1">${(d.flagged_vendors || []).slice(0, 10).map(escapeHtml).join(', ')}</p>` : ''}
    ${d.as_owner ? `<p class="text-xs text-gray-500 mt-1">AS owner: ${escapeHtml(d.as_owner)}</p>` : ''}`;
}

function _repOtx(d) {
  const pc = d.pulse_count || 0;
  return `<p class="text-sm text-gray-300">${pc} community pulse${pc === 1 ? '' : 's'}.</p>
    ${(d.pulse_names || []).length ? `<ul class="text-xs text-gray-500 mt-1 list-disc list-inside">${(d.pulse_names || []).slice(0, 4).map(n => `<li>${escapeHtml(n)}</li>`).join('')}</ul>` : ''}
    ${(d.malware_families || []).length ? `<p class="text-xs text-gray-400 mt-1">Malware: ${(d.malware_families || []).map(escapeHtml).join(', ')}</p>` : ''}`;
}

function _repThreatFox(d) {
  if (!d.matched) return '<p class="text-xs text-green-400">No IOC match in ThreatFox.</p>';
  return (d.iocs || []).slice(0, 5).map(i => `<p class="text-xs text-red-400">${escapeHtml(i.malware || 'malware')} (${escapeHtml(i.threat_type || '')}, conf ${i.confidence != null ? i.confidence + '%' : '?'})</p>`).join('');
}

function renderIpSummary(data, cacheBadge) {
  const rs = data.ripestat || {};
  const ptr = data.reverse_dns || [];
  const ptrStr = ptr.length ? ptr.join(', ') : '<span class="text-gray-600">no PTR</span>';
  const _geo = (data.reputation && data.reputation.geo) || {};
  const locStr = (_geo.countries && !_geo.agreement)
    ? 'Location disputed (' + escapeHtml(Object.keys(_geo.countries).join('/')) + ')'
    : [rs.city, rs.country].filter(Boolean).join(', ');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between mb-4">
        <div class="flex items-center gap-3">
          <span class="brand-badge text-sm px-3 py-1">${data.ip}</span>
          ${locStr ? `<span class="text-xs text-gray-400">${locStr}</span>` : ''}
        </div>
        ${cacheBadge}
      </div>
      <div class="grid grid-cols-2 md:grid-cols-3 gap-4 mb-3">
        ${rs.asn ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">ASN</p><p class="text-amber-300 text-sm">AS${rs.asn}</p></div>` : ''}
        ${rs.asn_holder ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Network</p><p class="text-gray-200 text-sm">${rs.asn_holder}</p></div>` : ''}
        ${rs.prefix ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Prefix</p><p class="text-gray-200 text-sm font-mono">${rs.prefix}</p></div>` : ''}
      </div>
      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Reverse DNS</p>
        <p class="text-xs text-gray-300 font-mono break-all">${ptrStr}</p>
      </div>
    </div>`;
}

function renderIpClassification(gn) {
  if (!gn || (gn.message === undefined && !gn.classification)) return '';

  if (gn.message && gn.message.includes("not observed")) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-2 uppercase tracking-wide">GreyNoise Classification</h3>
        <p class="text-sm text-gray-400">Not observed scanning the internet or in the RIOT (known-benign) dataset.</p>
      </div>`;
  }

  const classification = gn.classification || 'unknown';
  const classColor = {
    'malicious': 'text-red-400 bg-red-900/30 border-red-700/50',
    'benign': 'text-green-400 bg-green-900/30 border-green-700/50',
    'unknown': 'text-gray-400 bg-gray-800 border-gray-700',
  }[classification] || 'text-gray-400 bg-gray-800';

  const tags = [];
  if (gn.noise) tags.push('Scanning the internet');
  if (gn.riot) tags.push('Known benign service (RIOT)');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">GreyNoise Classification</h3>
      <div class="flex items-center gap-3 mb-2">
        <span class="${classColor} border px-3 py-1 rounded text-xs font-bold uppercase">${classification}</span>
        ${gn.name && gn.name !== 'unknown' ? `<span class="text-sm text-gray-200">${escapeHtml(gn.name)}</span>` : ''}
      </div>
      ${tags.length ? `<p class="text-xs text-gray-400 mt-2">${tags.join(' · ')}</p>` : ''}
      ${gn.last_seen ? `<p class="text-xs text-gray-500 mt-1">Last seen: ${gn.last_seen}</p>` : ''}
      ${gn.link ? `<a href="${gn.link}" target="_blank" rel="noopener noreferrer" class="text-xs text-amber-400 hover:text-amber-300 mt-2 inline-block">View in GreyNoise ↗</a>` : ''}
    </div>`;
}

function renderIpPorts(shodan, cveDetails) {
  if (!shodan || shodan.empty) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-2 uppercase tracking-wide">Open Ports & Services (Shodan)</h3>
        <p class="text-sm text-gray-500">IP not in Shodan InternetDB or no open ports observed.</p>
      </div>`;
  }

  const ports = shodan.ports || [];
  const cpes = shodan.cpes || [];
  const hostnames = shodan.hostnames || [];
  const tags = shodan.tags || [];
  const vulns = shodan.vulns || [];

  const cveHtml = vulns.length ? `
    <div class="mt-3">
      <p class="text-xs text-red-400 font-bold uppercase tracking-wide mb-2">Known Vulnerabilities (${vulns.length})</p>
      <div class="space-y-2">
        ${vulns.slice(0, 10).map(cve => {
          const detail = (cveDetails && cveDetails[cve]) || {};
          const cvssBadge = detail.cvss ? `<span class="text-xs bg-red-900/40 text-red-300 px-2 py-0.5 rounded">CVSS ${detail.cvss}</span>` : '';
          const epssBadge = detail.epss ? `<span class="text-xs bg-orange-900/40 text-orange-300 px-2 py-0.5 rounded">EPSS ${(detail.epss * 100).toFixed(2)}%</span>` : '';
          const kevBadge = detail.kev ? `<span class="text-xs bg-purple-900/40 text-purple-300 px-2 py-0.5 rounded">CISA KEV</span>` : '';
          return `
            <div class="bg-gray-950 rounded p-2 border border-gray-800">
              <div class="flex items-center gap-2 flex-wrap mb-1">
                <a href="https://nvd.nist.gov/vuln/detail/${cve}" target="_blank" rel="noopener" class="text-amber-300 font-mono text-xs font-bold">${cve} ↗</a>
                ${cvssBadge} ${epssBadge} ${kevBadge}
              </div>
              ${detail.summary ? `<p class="text-xs text-gray-400">${detail.summary}</p>` : ''}
            </div>`;
        }).join('')}
        ${vulns.length > 10 ? `<p class="text-xs text-gray-500">... and ${vulns.length - 10} more</p>` : ''}
      </div>
    </div>` : '';

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Open Ports & Services (Shodan InternetDB)</h3>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-3">
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Ports</p>
          <div class="flex flex-wrap gap-1">
            ${ports.length ? ports.map(p => `<span class="text-xs bg-gray-800 text-amber-300 px-2 py-0.5 rounded font-mono">${p}</span>`).join('') : '<span class="text-xs text-gray-600">none</span>'}
          </div>
        </div>
        ${tags.length ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Tags</p><div class="flex flex-wrap gap-1">${tags.map(t => `<span class="text-xs bg-gray-800 text-gray-300 px-2 py-0.5 rounded">${t}</span>`).join('')}</div></div>` : ''}
      </div>
      ${hostnames.length ? `<div class="mb-2"><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Hostnames</p><div class="flex flex-wrap gap-1">${hostnames.slice(0, 10).map(h => `<span class="text-xs bg-gray-800 text-gray-300 px-2 py-0.5 rounded font-mono">${h}</span>`).join('')}</div></div>` : ''}
      ${cpes.length ? `<div class="mb-2"><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Software (CPEs)</p><div class="flex flex-wrap gap-1">${cpes.slice(0, 10).map(c => `<span class="text-xs bg-gray-800 text-gray-400 px-2 py-0.5 rounded font-mono">${c}</span>`).join('')}</div></div>` : ''}
      ${cveHtml}
    </div>`;
}

function renderIpUrlhaus(uh) {
  if (!uh || uh.query_status !== "ok") {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-2 uppercase tracking-wide">URLhaus History</h3>
        <p class="text-sm text-gray-500">No URLhaus records for this host.</p>
      </div>`;
  }

  const urls = uh.urls || [];
  const blacklists = uh.blacklists || {};
  const firstseen = uh.firstseen;
  const urlCount = uh.url_count || urls.length;

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide">URLhaus History</h3>
        ${uh.urlhaus_reference ? `<a href="${escapeAttr(uh.urlhaus_reference)}" target="_blank" rel="noopener" class="text-xs text-amber-400 hover:text-amber-300">View on URLhaus ↗</a>` : ''}
      </div>
      <div class="grid grid-cols-2 md:grid-cols-3 gap-3 mb-3">
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Total Malicious URLs</p>
          <p class="text-red-400 font-bold">${urlCount}</p>
        </div>
        ${firstseen ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">First Seen</p><p class="text-amber-300 text-sm">${fmtPHT(firstseen)}</p></div>` : ''}
      </div>
      ${Object.keys(blacklists).length ? `<div class="mb-3"><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Blacklist Status</p><div class="flex flex-wrap gap-2">${Object.entries(blacklists).map(([k, v]) => `<span class="text-xs bg-red-900/20 border border-red-700/30 px-2 py-1 rounded text-red-300">${k}: ${v}</span>`).join('')}</div></div>` : ''}
      ${urls.length ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Recent URLs (${Math.min(urls.length, 15)} of ${urls.length})</p><div class="space-y-1">${urls.slice(0, 15).map(u => `<div class="bg-gray-950 border border-gray-800 rounded p-2 flex items-center justify-between gap-2"><span class="text-xs text-amber-300 font-mono break-all flex-1">${escapeHtml(u.url)}</span><span class="text-xs ${u.url_status === 'online' ? 'text-green-400' : 'text-gray-500'} font-bold">${(u.url_status || 'unknown').toUpperCase()}</span></div>`).join('')}</div></div>` : ''}
    </div>`;
}

// ---- Inline hash reputation (URLhaus payload + MalwareBazaar) ----
// Replaces the former Sandbox tab: the hash-reputation capability moved inline
// into Email Header and Script Decoder. Reuses renderUrlhausPayload /
// renderMalwarebazaar below. The backend /api/sandbox/lookup endpoint is
// unchanged, now called only with hashes from those two flows.

async function checkHashReputation(hash, containerId) {
  const el = document.getElementById(containerId);
  if (!el) return;
  el.innerHTML = '<p class="text-gray-400 text-xs animate-pulse">Checking URLhaus / MalwareBazaar…</p>';
  try {
    const res = await fetch(`/api/sandbox/lookup?indicator=${encodeURIComponent(hash)}`);
    const data = await res.json();
    if (!res.ok) {
      el.innerHTML = `<p class="text-red-400 text-xs">Lookup failed: ${escapeHtml(data.detail || 'error')}</p>`;
      return;
    }
    const body = renderUrlhausPayload(data.urlhaus_payload) + renderMalwarebazaar(data.malwarebazaar);
    el.innerHTML = body.trim()
      ? `<div class="space-y-3 mt-2">${body}</div>`
      : '<p class="text-xs text-gray-500 mt-2">Hash not found in URLhaus or MalwareBazaar.</p>';
  } catch (e) {
    el.innerHTML = `<p class="text-red-400 text-xs">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

function renderUrlhausPayload(uh) {
  if (!uh || uh.query_status !== "ok") return '';

  const urls = uh.urls || [];

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide">URLhaus Hash Match</h3>
        ${uh.urlhaus_download ? `<a href="${escapeAttr(uh.urlhaus_download)}" target="_blank" rel="noopener" class="text-xs text-amber-400 hover:text-amber-300">Sample on URLhaus ↗</a>` : ''}
      </div>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3">
        <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">File Type</p><p class="text-amber-300 text-sm">${uh.file_type || 'unknown'}</p></div>
        <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">File Size</p><p class="text-gray-200 text-sm">${uh.file_size || '?'} bytes</p></div>
        <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Signature</p><p class="text-red-300 text-sm">${uh.signature || 'none'}</p></div>
        ${uh.firstseen ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">First Seen</p><p class="text-gray-300 text-xs">${fmtPHT(uh.firstseen)}</p></div>` : ''}
      </div>
      ${urls.length ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Distribution URLs (${urls.length})</p><div class="space-y-1">${urls.slice(0, 10).map(u => `<div class="bg-gray-950 border border-gray-800 rounded p-2 flex items-center justify-between gap-2"><span class="text-xs text-amber-300 font-mono break-all flex-1">${escapeHtml(u.url)}</span><span class="text-xs ${u.url_status === 'online' ? 'text-green-400' : 'text-gray-500'} font-bold">${(u.url_status || 'unknown').toUpperCase()}</span></div>`).join('')}</div></div>` : ''}
    </div>`;
}

function renderMalwarebazaar(mb) {
  if (!mb || mb.query_status !== "ok") {
    if (mb && mb.query_status === "hash_not_found") {
      return `
        <div class="bg-gray-900 border border-gray-800 rounded p-5">
          <h3 class="text-sm font-bold text-gray-300 mb-2 uppercase tracking-wide">MalwareBazaar</h3>
          <p class="text-sm text-gray-500">Hash not present in MalwareBazaar.</p>
        </div>`;
    }
    return '';
  }

  const data = (mb.data && mb.data[0]) || {};
  const tags = data.tags || [];
  const yara = data.yara_rules || [];
  const intel = data.intelligence || {};

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide">MalwareBazaar Match</h3>
        ${data.sha256_hash ? `<a href="https://bazaar.abuse.ch/sample/${data.sha256_hash}/" target="_blank" rel="noopener" class="text-xs text-amber-400 hover:text-amber-300">View on MalwareBazaar ↗</a>` : ''}
      </div>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3">
        <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">File Name</p><p class="text-gray-200 text-sm break-all">${data.file_name || 'unknown'}</p></div>
        <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">File Type</p><p class="text-amber-300 text-sm">${data.file_type || 'unknown'}</p></div>
        <div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Signature</p><p class="text-red-300 text-sm">${data.signature || 'none'}</p></div>
        ${data.first_seen ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">First Seen</p><p class="text-gray-300 text-xs">${fmtPHT(data.first_seen)}</p></div>` : ''}
      </div>
      ${tags.length ? `<div class="mb-3"><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Tags</p><div class="flex flex-wrap gap-1">${tags.map(t => `<span class="text-xs bg-gray-800 text-amber-300 px-2 py-0.5 rounded">${t}</span>`).join('')}</div></div>` : ''}
      ${yara.length ? `<div class="mb-3"><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">YARA Rule Hits</p><div class="flex flex-wrap gap-1">${yara.slice(0, 10).map(y => `<span class="text-xs bg-red-900/20 border border-red-700/30 px-2 py-1 rounded text-red-300 font-mono">${y.rule_name || y}</span>`).join('')}</div></div>` : ''}
      ${intel.downloads ? `<p class="text-xs text-gray-500">Downloaded ${intel.downloads} times · ${intel.uploads || 0} unique uploaders</p>` : ''}
    </div>`;
}

// ---- PH Threat Pulse widget ----

async function loadThreatPulse() {
  const contentEl = document.getElementById('threat-pulse-content');
  const statusEl = document.getElementById('threat-pulse-status');
  if (!contentEl) return;

  try {
    const res = await fetch('/api/threat-pulse');
    if (!res.ok) {
      console.error('loadThreatPulse: HTTP', res.status);
      contentEl.innerHTML = `<p class="text-xs text-red-400">Failed to load threat pulse (HTTP ${res.status}).</p>`;
      return;
    }
    const data = await res.json();

    if (data.error) {
      contentEl.innerHTML = `<p class="text-xs text-yellow-500">${data.error}</p>`;
      statusEl.textContent = '';
      return;
    }

    const fetchedAt = data.fetched_at ? fmtPHT(data.fetched_at) : 'just now';
    const staleNote = data.stale ? ' · stale cache (URLhaus unreachable)' : '';
    statusEl.textContent = `updated ${fetchedAt}${staleNote}`;

    const brandsHtml = data.top_brands && data.top_brands.length > 0
      ? data.top_brands.slice(0, 6).map(([brand, count]) => `
          <span class="inline-flex items-center gap-1 bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs">
            <span class="text-gray-400">${brand}:</span>
            <span class="text-amber-300 font-bold">${count}</span>
          </span>`).join('')
      : '<span class="text-xs text-gray-600">no brand patterns matched in feed</span>';

    const latestHtml = data.latest && data.latest.length > 0
      ? data.latest.slice(0, 3).map(item => `
          <div class="bg-gray-950 border border-gray-800 rounded p-2 flex items-center justify-between gap-3">
            <div class="flex-1 min-w-0">
              <div class="flex items-center gap-2 mb-1">
                <span class="text-xs bg-gray-800 text-amber-300 px-1.5 py-0.5 rounded">${escapeHtml(item.brand)}</span>
                <span class="text-xs ${item.url_status === 'online' ? 'text-green-400' : 'text-gray-500'} font-bold">${escapeHtml((item.url_status || 'unknown').toUpperCase())}</span>
                <span class="text-xs text-gray-600">${item.dateadded ? escapeHtml(item.dateadded.split(' ')[0]) : ''}</span>
              </div>
              <p class="text-xs text-gray-300 font-mono truncate">${escapeHtml(item.url)}</p>
            </div>
            <button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 font-bold px-3 py-1 rounded transition whitespace-nowrap"
                    onclick="pivotThreatPulseToScanner('${item.url.replace(/'/g, "\\'")}')">
              Scan
            </button>
          </div>`).join('')
      : '<p class="text-xs text-gray-600">No recent PH-targeting URLs in feed.</p>';

    contentEl.innerHTML = `
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Last 24h</p>
          <p class="text-amber-300 font-bold text-2xl">${data.count_24h}</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Last 7d</p>
          <p class="text-amber-300 font-bold text-2xl">${data.count_7d}</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Currently Live</p>
          <p class="text-red-400 font-bold text-2xl">${data.live_count}</p>
        </div>
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Total Tracked</p>
          <p class="text-gray-200 font-bold text-2xl">${data.total_tracked}</p>
        </div>
      </div>

      <div class="mb-4">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Top Impersonated Brands</p>
        <div class="flex flex-wrap gap-2">${brandsHtml}</div>
      </div>

      <div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Latest URLs</p>
        <div class="space-y-2">${latestHtml}</div>
      </div>
    `;
  } catch (e) {
    contentEl.innerHTML = `<p class="text-xs text-red-400">Failed to load threat pulse: ${e.message}</p>`;
  }
}

function pivotThreatPulseToScanner(url) {
  document.getElementById('scan-url').value = url;
  document.querySelector('[data-tab="scanner"]').click();
  document.getElementById('scan-btn').click();
}

// ---- Example cards (delegated handler, works regardless of DOM ready timing) ----

document.body.addEventListener('click', (e) => {
  const card = e.target.closest('.example-card');
  if (!card) return;

  const tab = card.dataset.tab;
  const targetId = card.dataset.target;
  const triggerId = card.dataset.trigger;
  const value = card.dataset.value;

  if (!tab || !targetId || !triggerId || !value) {
    console.warn('example-card missing required data attributes:', card);
    return;
  }

  const tabBtn = document.querySelector(`[data-tab="${tab}"]`);
  if (tabBtn) {
    tabBtn.click();
  } else {
    console.warn('example-card: tab button not found for tab', tab);
    return;
  }

  setTimeout(() => {
    const targetEl = document.getElementById(targetId);
    const triggerEl = document.getElementById(triggerId);
    if (!targetEl) {
      console.warn('example-card: target input not found:', targetId);
      return;
    }
    if (!triggerEl) {
      console.warn('example-card: trigger button not found:', triggerId);
      return;
    }
    targetEl.value = value;
    triggerEl.click();
  }, 200);
});

// ---- Landing news strip ----

async function loadLandingNews() {
  const el = document.getElementById('landing-news');
  if (!el) return;

  try {
    const res = await fetch('/api/news/global_cyber');
    if (!res.ok) {
      console.error('loadLandingNews: HTTP', res.status);
      el.innerHTML = `<p class="text-xs text-red-400 col-span-3">Failed to load news (HTTP ${res.status}).</p>`;
      return;
    }
    const data = await res.json();

    if (!data || data.length === 0) {
      el.innerHTML = '<p class="text-xs text-gray-500 col-span-3">No headlines available.</p>';
      return;
    }

    el.innerHTML = data.slice(0, 3).map(item => {
      const safeUrl = /^https?:\/\//i.test(item.url) ? item.url : '#';
      return `
      <a href="${escapeAttr(safeUrl)}" target="_blank" rel="noopener noreferrer"
         class="bg-gray-900 border border-gray-800 hover:border-amber-400 rounded p-3 block transition">
        <div class="flex items-center justify-between mb-2">
          <span class="text-xs text-amber-400 font-bold">${escapeHtml(item.feed_source)}</span>
          <span class="text-xs text-gray-600">${fmtPHT(item.published_at)}</span>
        </div>
        <p class="text-sm text-white leading-snug line-clamp-3">${escapeHtml(item.title)}</p>
      </a>`;
    }).join('');
  } catch (e) {
    el.innerHTML = `<p class="text-xs text-red-400 col-span-3">Failed to load news: ${e.message}</p>`;
  }
}

// ---- Email Header Analyzer ----

document.getElementById('email-header-clear')?.addEventListener('click', () => {
  document.getElementById('email-header-input').value = '';
  const bodyEl = document.getElementById('email-body-input');
  if (bodyEl) bodyEl.value = '';
  const resultEl = document.getElementById('email-header-result');
  resultEl.classList.add('hidden');
  resultEl.innerHTML = '';
});

document.getElementById('email-header-btn')?.addEventListener('click', async () => {
  const input = document.getElementById('email-header-input');
  const resultEl = document.getElementById('email-header-result');
  const btn = document.getElementById('email-header-btn');
  const raw = (input.value || '').trim();

  if (!raw) {
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Paste an email header first.</p>';
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Analyzing...';
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Parsing header and running DNS lookups...</p>';

  try {
    const rawBody = (document.getElementById('email-body-input')?.value || '').trim();
    const res = await fetch('/api/email-header/analyze', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({raw_header: raw, raw_body: rawBody || null, refresh: _takeRefreshFlag()}),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({detail: `HTTP ${res.status}`}));
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Analysis failed: ${err.detail || res.status}</p>`;
      return;
    }

    const data = await res.json();
    resultEl.innerHTML = renderEmailHeaderResult(data);
    // Abuse cards are an enhancement, never let them regress the analysis result.
    try {
      renderEmailAbuseCards(resultEl, data, raw, rawBody);
    } catch (abuseErr) {
      console.error('abuse cards render failed (Email tab):', abuseErr);
    }
  } catch (e) {
    console.error('email-header analyze exception:', e);
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Network error: ${e.message}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Analyze Header';
  }
});


function renderEmailHeaderResult(d) {
  const bec = d.bec_assessment || {};
  const auth = d.authentication || {};
  const from = (d.from || [])[0] || {};
  const replyTo = (d.reply_to || [])[0] || {};
  const returnPath = (d.return_path || [])[0] || {};

  const verdictColor = {
    'high_risk': 'red',
    'medium_risk': 'amber',
    'low_risk_with_indicators': 'yellow',
    'low_risk': 'green',
  }[bec.verdict] || 'gray';

  const verdictLabel = {
    'high_risk': 'HIGH RISK',
    'medium_risk': 'MEDIUM RISK',
    'low_risk_with_indicators': 'LOW RISK (with indicators)',
    'low_risk': 'LOW RISK',
  }[bec.verdict] || 'UNKNOWN';

  let summaryHtml = '';
  if (bec.llm_scam_type || bec.llm_summary) {
    const scamType = bec.llm_scam_type || 'Email analyzed';
    const summaryText = bec.llm_summary || '';
    summaryHtml = `
      <div class="bg-gradient-to-br from-gray-900 to-gray-950 border-l-4 border-${verdictColor}-500 rounded p-5 mb-4">
        <div class="flex items-start gap-3">
          <div class="flex-shrink-0 mt-1">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="text-${verdictColor}-400">
              <circle cx="12" cy="12" r="10"/>
              <line x1="12" x2="12" y1="8" y2="12"/>
              <line x1="12" x2="12.01" y1="16" y2="16"/>
            </svg>
          </div>
          <div class="flex-1">
            <div class="flex items-center justify-between mb-2">
              <h3 class="text-xs uppercase tracking-widest text-gray-500">Summary</h3>
              <span class="text-xs text-gray-600 font-mono">Claude Haiku 4.5</span>
            </div>
            <p class="text-lg font-bold text-${verdictColor}-300 mb-2">${escapeHtml(scamType)}</p>
            <p class="text-sm text-gray-300 leading-relaxed">${escapeHtml(summaryText)}</p>
          </div>
        </div>
      </div>
    `;
  }

  let html = summaryHtml;

  html += `
    <div class="bg-gray-900 border border-${verdictColor}-500 rounded p-5 mb-6">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-${verdictColor}-400 uppercase tracking-wider">Email Risk Assessment</h3>
        <div class="flex items-center gap-3">
          <button class="fe-refresh-btn text-xs text-gray-500 hover:text-amber-400 transition border border-gray-700 hover:border-amber-400 rounded px-2 py-1" data-refresh-kind="email" title="Re-run the analysis, bypassing the cache">&#8635; Refresh</button>
          <span class="text-2xl font-bold text-${verdictColor}-400">${verdictLabel}</span>
        </div>
      </div>
      <div class="mb-3">
        <div class="text-xs text-gray-500 uppercase mb-1">Risk Score</div>
        <div class="bg-gray-800 rounded h-3 overflow-hidden">
          <div class="bg-${verdictColor}-500 h-3" style="width:${bec.score || 0}%"></div>
        </div>
        <div class="text-xs text-gray-400 mt-1">${bec.score || 0} / 100</div>
      </div>
      <div class="space-y-2">
        ${(bec.indicators || []).map(ind => `
          <div class="flex items-start gap-2 text-xs">
            <span class="font-bold uppercase ${
              ind.severity === 'high' ? 'text-red-400' :
              ind.severity === 'medium' ? 'text-amber-400' :
              ind.severity === 'info' ? 'text-blue-400' : 'text-gray-400'
            }">${ind.severity}</span>
            <span class="text-white">${escapeHtml(ind.name)}:</span>
            <span class="text-gray-400">${escapeHtml(ind.detail)}</span>
          </div>
        `).join('') || '<p class="text-xs text-gray-500">No suspicious indicators found.</p>'}
      </div>
      ${bec.coverage_note ? `
      <p class="text-xs ${bec.llm_contributed ? 'text-gray-500' : 'text-amber-400/90'} mt-3">
        ${bec.llm_contributed ? '' : '&#9888; '}${escapeHtml(bec.coverage_note)}
      </p>` : ''}
    </div>
  `;

  // Sits directly under the risk verdict: a sender whose address is in stealer
  // logs is a material part of that assessment. Renders nothing when the source
  // is disabled, over its cap, or upstream failed.
  html += renderHudsonRockEmailCard(d.hudsonrock);
  html += renderHoleheCard(d.holehe);

  if (d.llm_analysis && d.llm_analysis._usage) {
    const u = d.llm_analysis._usage;
    html += `
      <p class="text-xs text-gray-700 mb-6 text-right font-mono">
        ${escapeHtml(u.model || 'LLM')}: ${u.input_tokens || 0} in + ${u.output_tokens || 0} out tokens
        ${u.cache_read_input_tokens ? `(${u.cache_read_input_tokens} cached)` : ''}
      </p>
    `;
  }

  if (d.llm_analysis && d.llm_analysis.rate_limited) {
    html += `
      <div class="bg-amber-950 border border-amber-700 rounded p-3 mb-6">
        <p class="text-xs text-amber-300">${escapeHtml(d.llm_analysis.message)}</p>
      </div>
    `;
  }

  if (d.body_provided && d.body_analysis) {
    const ba = d.body_analysis;
    const catLabels = {
      urgency: 'Urgency / pressure',
      threat: 'Threat language',
      authority_impersonation: 'Authority impersonation',
      financial_lure: 'Financial lure',
      credential_phishing: 'Credential phishing',
      crypto_scam: 'Crypto scam',
      romance: 'Romance / pig butchering',
      invoice_wire_fraud: 'Invoice / wire fraud',
      url_deception: 'URL deception',
      crypto_address_in_body: 'Crypto address in body',
      suspicious_attachment: 'Suspicious attachment',
      reply_trap: 'Reply trap',
      homoglyph: 'Homoglyph attack',
    };
    const catKeys = Object.keys(ba.category_hits || {});
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Body Analysis</h3>
        ${catKeys.length === 0 ? '<p class="text-xs text-green-400">No scam patterns detected in body.</p>' : `
          <div class="flex flex-wrap gap-2 mb-3">
            ${catKeys.map(k => `<span class="bg-red-900 text-red-300 text-xs font-bold px-2 py-0.5 rounded">${escapeHtml(catLabels[k] || k)}</span>`).join('')}
          </div>
        `}
        ${ba.crypto_addresses && ba.crypto_addresses.length > 0 ? `
          <div class="mb-3">
            <p class="text-xs text-gray-500 uppercase mb-2">Crypto Addresses in Body (${ba.crypto_addresses.length})</p>
            <div class="flex flex-wrap gap-2">
              ${ba.crypto_addresses.map(ca => `
                <button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition"
                        onclick="pivotToCrypto('${escapeAttr(ca.address)}')">${escapeHtml(ca.type)}: ${escapeHtml(ca.address.slice(0, 16) + '...')}</button>
              `).join('')}
            </div>
          </div>
        ` : ''}
        ${ba.urls && ba.urls.length > 0 ? `
          <div class="mb-3">
            <p class="text-xs text-gray-500 uppercase mb-2">URLs in Body (${ba.urls.length})</p>
            <div class="flex flex-wrap gap-2">
              ${ba.urls.slice(0, 10).map(u => `
                <button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition"
                        onclick="pivotToScanner('${escapeAttr(u)}')">${escapeHtml(u.length > 60 ? u.slice(0, 60) + '...' : u)}</button>
              `).join('')}
            </div>
          </div>
        ` : ''}
      </div>
    `;
  }

  html += `
    <div class="grid grid-cols-1 md:grid-cols-3 gap-3 mb-6">
      ${emailAuthCard('SPF', auth.spf, d.spf_live)}
      ${emailAuthCard('DKIM', auth.dkim, d.dkim_live)}
      ${emailAuthCard('DMARC', auth.dmarc, d.dmarc_live)}
    </div>
  `;

  html += `
    <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
      <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Sender Identity</h3>
      <table class="w-full text-xs">
        <tr class="border-b border-gray-800">
          <td class="py-2 text-gray-500 uppercase">From</td>
          <td class="py-2 text-white font-mono">
            ${from.display ? `<span class="text-amber-300">${escapeHtml(from.display)}</span> ` : ''}
            &lt;${escapeHtml(from.email || '(none)')}&gt;
          </td>
        </tr>
        <tr class="border-b border-gray-800">
          <td class="py-2 text-gray-500 uppercase">Reply-To</td>
          <td class="py-2 text-white font-mono">${escapeHtml(replyTo.email || '(same as From)')}</td>
        </tr>
        <tr class="border-b border-gray-800">
          <td class="py-2 text-gray-500 uppercase">Return-Path</td>
          <td class="py-2 text-white font-mono">${escapeHtml(returnPath.email || '(none)')}</td>
        </tr>
        <tr class="border-b border-gray-800">
          <td class="py-2 text-gray-500 uppercase">Subject</td>
          <td class="py-2 text-white">${escapeHtml(d.subject || '(none)')}</td>
        </tr>
        <tr class="border-b border-gray-800">
          <td class="py-2 text-gray-500 uppercase">Date</td>
          <td class="py-2 text-white">${escapeHtml(d.date || '(none)')}</td>
        </tr>
        <tr>
          <td class="py-2 text-gray-500 uppercase">Message-ID</td>
          <td class="py-2 text-white font-mono text-xs break-all">${escapeHtml(d.message_id || '(none)')}</td>
        </tr>
      </table>
    </div>
  `;

  if (d.originating_ip) {
    const oip = d.originating_ip;
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider">Originating IP</h3>
          <button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 font-bold px-3 py-1 rounded transition"
                  onclick="pivotToIp('${escapeAttr(oip.ip)}')">
            Investigate in IP Reputation
          </button>
        </div>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <div><div class="text-gray-500 uppercase">IP</div><div class="text-white font-mono">${escapeHtml(oip.ip)}</div></div>
          <div><div class="text-gray-500 uppercase">Reverse DNS</div><div class="text-white font-mono break-all">${escapeHtml(oip.rdns || '-')}</div></div>
          <div><div class="text-gray-500 uppercase">ASN</div><div class="text-white">${escapeHtml(String(oip.asn || '-'))}</div></div>
          <div><div class="text-gray-500 uppercase">Country</div><div class="text-white">${escapeHtml(oip.country || '-')}</div></div>
        </div>
      </div>
    `;
  }

  if (d.received_chain && d.received_chain.length > 0) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Received Chain (oldest first)</h3>
        <div class="space-y-2">
          ${d.received_chain.map((hop, i) => `
            <div class="bg-gray-950 border border-gray-800 rounded p-3 text-xs">
              <div class="flex items-center gap-2 mb-1">
                <span class="bg-amber-400 text-gray-950 font-bold px-2 py-0.5 rounded text-xs">${i}</span>
                ${hop.delay_seconds !== undefined ? `<span class="text-gray-600">+${Math.round(hop.delay_seconds)}s</span>` : ''}
                ${hop.timestamp ? `<span class="text-gray-500">${fmtPHT(hop.timestamp)}</span>` : ''}
              </div>
              <div class="text-gray-400 font-mono break-all">
                ${hop.from_host ? `from <span class="text-white">${escapeHtml(hop.from_host)}</span>` : ''}
                ${hop.ip ? `[<span class="text-amber-300 cursor-pointer hover:underline" onclick="pivotToIp('${escapeAttr(hop.ip)}')">${escapeHtml(hop.ip)}</span>]` : ''}
                ${hop.by_host ? `by <span class="text-white">${escapeHtml(hop.by_host)}</span>` : ''}
                ${hop.with_protocol ? `with <span class="text-gray-500">${escapeHtml(hop.with_protocol)}</span>` : ''}
              </div>
            </div>
          `).join('')}
        </div>
      </div>
    `;
  }

  const iocs = d.iocs || {};
  const iocTotal = (iocs.urls?.length || 0) + (iocs.ips?.length || 0) + (iocs.sha256?.length || 0);
  if (iocTotal > 0) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Extracted IOCs</h3>
        ${iocs.urls?.length ? `
          <div class="mb-3">
            <p class="text-xs text-gray-500 uppercase mb-2">URLs (${iocs.urls.length})</p>
            <div class="flex flex-wrap gap-2">
              ${iocs.urls.map(u => `
                <button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition"
                        onclick="pivotToScanner('${escapeAttr(u)}')">${escapeHtml(u.length > 70 ? u.slice(0, 70) + '...' : u)}</button>
              `).join('')}
            </div>
          </div>
        ` : ''}
        ${iocs.ips?.length ? `
          <div class="mb-3">
            <p class="text-xs text-gray-500 uppercase mb-2">IPs (${iocs.ips.length})</p>
            <div class="flex flex-wrap gap-2">
              ${iocs.ips.map(ip => `
                <button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition"
                        onclick="pivotToIp('${escapeAttr(ip)}')">${escapeHtml(ip)}</button>
              `).join('')}
            </div>
          </div>
        ` : ''}
        ${iocs.sha256?.length ? `
          <div class="mb-3">
            <p class="text-xs text-gray-500 uppercase mb-2">SHA256 hashes (${iocs.sha256.length}), click to check reputation</p>
            <div class="flex flex-wrap gap-2">
              ${iocs.sha256.map(h => `
                <button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition"
                        title="Check URLhaus / MalwareBazaar"
                        onclick="checkHashReputation('${escapeAttr(h)}', 'emailhdr-hashrep')">${escapeHtml(h.slice(0, 16) + '…')} ⌕</button>
              `).join('')}
            </div>
            <div id="emailhdr-hashrep" class="mt-2"></div>
          </div>
        ` : ''}
      </div>
    `;
  }

  if (d.x_headers && Object.keys(d.x_headers).length > 0) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
        <details>
          <summary class="text-sm font-bold text-gray-300 uppercase tracking-wider cursor-pointer">X-Headers (${Object.keys(d.x_headers).length})</summary>
          <table class="w-full text-xs mt-3">
            ${Object.entries(d.x_headers).map(([k, v]) => `
              <tr class="border-b border-gray-800">
                <td class="py-1 pr-3 text-gray-500 font-mono align-top">${escapeHtml(k)}</td>
                <td class="py-1 text-white font-mono break-all">${escapeHtml((v || '').slice(0, 300))}</td>
              </tr>
            `).join('')}
          </table>
        </details>
      </div>
    `;
  }

  if (d.user_agent || d.list_unsubscribe || d.auto_submitted) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Mail Client / Metadata</h3>
        <div class="space-y-2 text-xs">
          ${d.user_agent ? `<div><span class="text-gray-500 uppercase mr-2">Mailer:</span><span class="text-white font-mono">${escapeHtml(d.user_agent)}</span></div>` : ''}
          ${d.list_unsubscribe ? `<div><span class="text-gray-500 uppercase mr-2">List-Unsubscribe:</span><span class="text-white font-mono break-all">${escapeHtml(d.list_unsubscribe)}</span></div>` : ''}
          ${d.auto_submitted ? `<div><span class="text-gray-500 uppercase mr-2">Auto-Submitted:</span><span class="text-white font-mono">${escapeHtml(d.auto_submitted)}</span></div>` : ''}
        </div>
      </div>
    `;
  }

  return html;
}


function emailAuthCard(name, result, live) {
  const color = {
    pass: 'green',
    fail: 'red',
    softfail: 'amber',
    neutral: 'gray',
    none: 'gray',
    temperror: 'amber',
    permerror: 'red',
  }[result] || 'gray';

  const label = (result || 'none').toUpperCase();

  let liveBlock = '';
  if (live) {
    if (live.found) {
      liveBlock = `<p class="text-xs text-gray-400 mt-2 font-mono break-all">${escapeHtml((live.record || '').slice(0, 200))}</p>`;
      if (live.policy) {
        liveBlock += `<p class="text-xs text-gray-500 mt-1">Policy: <span class="text-amber-300">${escapeHtml(live.policy)}</span></p>`;
      }
    } else {
      liveBlock = `<p class="text-xs text-gray-600 mt-2">No record published</p>`;
    }
  }

  return `
    <div class="bg-gray-900 border border-${color}-500 rounded p-4">
      <div class="flex items-center justify-between mb-2">
        <span class="text-xs text-gray-500 uppercase tracking-wider">${name}</span>
        <span class="text-${color}-400 font-bold text-sm">${label}</span>
      </div>
      ${liveBlock}
    </div>
  `;
}


function pivotToIp(ip) {
  window.location.hash = '#ip';
  setTimeout(() => {
    const input = document.getElementById('ip-input');
    const btn = document.getElementById('ip-btn');
    if (input && btn) {
      input.value = ip;
      btn.click();
    }
  }, 200);
}


function escapeAttr(s) {
  if (s === null || s === undefined) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/`/g, '&#96;');
}


// ---- Google Dork Generator ----

document.querySelectorAll('.dork-preset').forEach(btn => {
  btn.addEventListener('click', () => {
    const goal = btn.dataset.goal || '';
    const goalEl = document.getElementById('dork-goal');
    if (goalEl) {
      goalEl.value = goal;
      goalEl.focus();
    }
  });
});

document.getElementById('dork-clear-btn')?.addEventListener('click', () => {
  document.getElementById('dork-goal').value = '';
  document.getElementById('dork-target').value = '';
  const result = document.getElementById('dork-result');
  result.classList.add('hidden');
  result.innerHTML = '';
});

document.getElementById('dork-generate-btn')?.addEventListener('click', async () => {
  const goalEl = document.getElementById('dork-goal');
  const targetEl = document.getElementById('dork-target');
  const resultEl = document.getElementById('dork-result');
  const btn = document.getElementById('dork-generate-btn');

  const goal = (goalEl.value || '').trim();
  const target = (targetEl.value || '').trim();

  if (!goal) {
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Describe what you want to find first.</p>';
    return;
  }
  if (goal.length < 10) {
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Goal too short. Add more detail about what you want to find.</p>';
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Generating...';
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Calling Claude Haiku 4.5 to generate dorks...</p>';

  try {
    const res = await fetch('/api/dork-generator/generate', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({goal: goal, target: target || null}),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({detail: `HTTP ${res.status}`}));
      resultEl.innerHTML = `<p class="text-red-400 text-sm">${escapeHtml(err.detail || `Request failed (${res.status})`)}</p>`;
      return;
    }

    const data = await res.json();
    resultEl.innerHTML = renderDorkResult(data);
  } catch (e) {
    console.error('dork generator exception:', e);
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Network error: ${escapeHtml(e.message)}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Generate Dorks';
  }
});


function renderDorkResult(d) {
  if (d.refused) {
    return `
      <div class="bg-amber-950 border border-amber-700 rounded p-5 mb-6">
        <h3 class="text-sm font-bold text-amber-400 uppercase tracking-wider mb-2">Request Declined</h3>
        <p class="text-sm text-amber-200">${escapeHtml(d.refusal_reason || 'The generator declined this request.')}</p>
        <p class="text-xs text-amber-300 mt-2">Try rephrasing your goal in terms of an organization, domain, or general category rather than a specific named individual.</p>
      </div>
    `;
  }

  const dorks = d.dorks || [];
  if (dorks.length === 0) {
    return '<p class="text-gray-400 text-sm">No dorks generated. Try rephrasing your goal.</p>';
  }

  let html = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-6">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider">Generated Dorks (${dorks.length})</h3>
        ${d.target ? `<span class="text-xs text-gray-500">Target: <span class="text-amber-300 font-mono">${escapeHtml(d.target)}</span></span>` : ''}
      </div>
      ${d.notes ? `<p class="text-xs text-gray-400 mb-4 italic border-l-2 border-gray-700 pl-3">${escapeHtml(d.notes)}</p>` : ''}
      <div class="space-y-4">
  `;

  dorks.forEach((dk, idx) => {
    const riskColor = {
      'high_impact': 'red',
      'sensitive': 'amber',
      'info': 'blue',
    }[dk.risk_level] || 'gray';
    const riskLabel = {
      'high_impact': 'HIGH IMPACT',
      'sensitive': 'SENSITIVE',
      'info': 'INFO',
    }[dk.risk_level] || (dk.risk_level || 'INFO').toUpperCase();

    const googleUrl = `https://www.google.com/search?q=${encodeURIComponent(dk.query)}`;

    html += `
      <div class="bg-gray-950 border border-${riskColor}-700 rounded p-4">
        <div class="flex items-center justify-between mb-2">
          <span class="text-xs font-bold text-gray-500">#${idx + 1}</span>
          <span class="text-xs font-bold px-2 py-0.5 rounded bg-${riskColor}-900 text-${riskColor}-300">${riskLabel}</span>
        </div>
        <div class="bg-black border border-gray-800 rounded p-3 mb-3 font-mono text-xs text-amber-300 break-all relative group">
          <button class="absolute top-1 right-1 text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-0.5 rounded opacity-0 group-hover:opacity-100 transition"
                  onclick="copyDorkToClipboard(this, '${escapeAttr(dk.query)}')">Copy</button>
          ${escapeHtml(dk.query)}
        </div>
        <div class="space-y-2 text-xs">
          <div>
            <span class="text-gray-500 uppercase tracking-wider">What it finds:</span>
            <span class="text-gray-300 ml-2">${escapeHtml(dk.explanation || '')}</span>
          </div>
          <div>
            <span class="text-green-500 uppercase tracking-wider">Defensive use:</span>
            <span class="text-gray-300 ml-2">${escapeHtml(dk.defensive_use || '')}</span>
          </div>
        </div>
        <div class="mt-3 flex gap-2">
          <a href="${googleUrl}" target="_blank" rel="noopener noreferrer"
             class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 font-bold px-3 py-1.5 rounded transition inline-flex items-center gap-1">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" x2="21" y1="14" y2="3"/></svg>
            Search on Google
          </a>
        </div>
      </div>
    `;
  });

  html += '</div></div>';

  if (d._usage) {
    const u = d._usage;
    html += `
      <p class="text-xs text-gray-700 mb-6 text-right font-mono">
        ${escapeHtml(u.model || 'LLM')}: ${u.input_tokens || 0} in + ${u.output_tokens || 0} out tokens
        ${u.cache_read_input_tokens ? `(${u.cache_read_input_tokens} cached)` : ''}
        ${d.cache_hit ? '· result from cache' : ''}
      </p>
    `;
  }

  return html;
}


function copyDorkToClipboard(btn, text) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    btn.classList.add('bg-green-500', 'text-gray-950');
    setTimeout(() => {
      btn.textContent = orig;
      btn.classList.remove('bg-green-500', 'text-gray-950');
    }, 1500);
  }).catch(() => {
    btn.textContent = 'Copy failed';
  });
}


// ---- Email client header retrieval guide ----

const EMAIL_CLIENT_INSTRUCTIONS = {
  'gmail': {
    title: 'Gmail (web)',
    steps: [
      'Open the message in your inbox.',
      'Click the three-dot menu in the top right of the message (next to the Reply button).',
      'Select "Show original".',
      'A new tab opens with the raw message. Click "Copy to clipboard" at the top, OR scroll to the "Original Message" section and select everything from the first "Received:" or "Delivered-To:" line down to the empty line before the body.',
      'Paste into the textarea above, or click "Download Original" to save as .eml and upload it instead.',
    ],
    note: 'The "Show original" page also includes a summary box at the top with SPF / DKIM / DMARC results, but the analyzer here goes deeper.',
  },
  'owa': {
    title: 'Outlook on the Web (OWA / outlook.office.com / outlook.live.com)',
    steps: [
      'Open the message.',
      'Click the three-dot menu at the top right of the message.',
      'Hover over "View" and select "View message source" (or in some versions: "Message details").',
      'A modal or new window opens with the raw message.',
      'Select all text and copy, then paste into the textarea above.',
    ],
  },
  'outlook-desktop': {
    title: 'Outlook for Windows (Classic and New)',
    steps: [
      'Classic Outlook: Open the message in its own window (double-click it). Go to File menu → Properties. The "Internet headers" box at the bottom contains the header.',
      'For full message export: File menu → Save As → choose .msg format. Then upload the .msg file above.',
      'New Outlook: Open the message. Click the three-dot menu → View → View message source.',
    ],
    note: 'Outlook .msg files are the preferred upload format for Windows users. The analyzer parses them natively.',
  },
  'outlook-mac': {
    title: 'Outlook for Mac',
    steps: [
      'Open the message.',
      'Go to View menu → Message → Internet Headers (or right-click the message and select "View Source").',
      'Copy the displayed header text and paste into the textarea above.',
      'Alternative: File menu → Save As → choose .eml format, then upload the file.',
    ],
  },
  'apple-mail': {
    title: 'Apple Mail (macOS)',
    steps: [
      'Open the message.',
      'Go to View menu → Message → Raw Source (keyboard shortcut: Cmd + Option + U).',
      'A new window opens with the full raw message.',
      'Select the header section and copy, then paste into the textarea above.',
      'Alternative: drag the message from the inbox to the Desktop. macOS creates a .eml file you can upload.',
    ],
    note: 'If "Raw Source" is greyed out, the message may still be downloading. Wait a few seconds and try again.',
  },
  'thunderbird': {
    title: 'Mozilla Thunderbird',
    steps: [
      'Open the message.',
      'Go to View menu → Message Source (keyboard shortcut: Ctrl+U on Windows/Linux, Cmd+U on Mac).',
      'A new window opens with the full raw message.',
      'Copy the header section and paste into the textarea above.',
      'Alternative: File menu → Save As → .eml format, then upload.',
    ],
  },
  'emclient': {
    title: 'eM Client',
    steps: [
      'Right-click the message in the message list.',
      'Select View → Show source.',
      'A new window opens with the raw message.',
      'Copy the header section and paste into the textarea above.',
    ],
    note: 'eM Client also has a "Headers" tab at the bottom of the message preview that shows just the header without the body.',
  },
  'proton': {
    title: 'ProtonMail',
    steps: [
      'Open the message.',
      'Click the three-dot menu at the top right of the message.',
      'Select "View headers".',
      'A panel opens showing the raw headers.',
      'Copy the entire header text and paste into the textarea above.',
    ],
    note: 'ProtonMail strips some headers for privacy (e.g. the sender IP is replaced with a Proton internal hop). Auth results from the originating server are preserved.',
  },
  'yahoo': {
    title: 'Yahoo Mail',
    steps: [
      'Open the message.',
      'Click the three-dot menu at the top of the message.',
      'Select "View raw message".',
      'A new window opens with the full raw message.',
      'Copy the header section and paste into the textarea above.',
    ],
  },
  'mobile': {
    title: 'Mobile (iOS Mail, Gmail app, Outlook app, etc.)',
    steps: [
      'Mobile apps generally do NOT expose raw email headers.',
      'Workaround 1: forward the suspicious message to yourself, then open the forwarded copy on a desktop client.',
      "Workaround 2: open your mail provider in the phone's browser (Gmail web, Outlook web) which exposes \"Show original\" / \"View source\" the same way as desktop.",
    ],
    note: 'Forwarded messages introduce new Received hops and the original SPF/DKIM/DMARC results may no longer be valid. Prefer the web interface approach when possible.',
  },
};


function renderEmailClientInstructions(client) {
  const c = EMAIL_CLIENT_INSTRUCTIONS[client];
  const target = document.getElementById('email-client-instructions');
  if (!c || !target) return;

  const stepsHtml = c.steps.map((step, i) => `
    <li class="flex gap-3 mb-2">
      <span class="text-amber-400 font-bold text-xs flex-shrink-0 mt-0.5">${i + 1}.</span>
      <span class="text-sm text-gray-300">${escapeHtml(step)}</span>
    </li>
  `).join('');

  target.innerHTML = `
    <h4 class="text-sm font-bold text-white mb-3">${escapeHtml(c.title)}</h4>
    <ol class="mb-3">${stepsHtml}</ol>
    ${c.note ? `<p class="text-xs text-gray-500 italic mt-3 border-t border-gray-800 pt-3">${escapeHtml(c.note)}</p>` : ''}
  `;
}


document.querySelectorAll('.email-client-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const client = btn.dataset.client;
    document.querySelectorAll('.email-client-btn').forEach(b => {
      b.classList.remove('bg-amber-400', 'text-gray-950');
      b.classList.add('bg-gray-800', 'hover:bg-gray-700', 'text-gray-300');
    });
    btn.classList.remove('bg-gray-800', 'hover:bg-gray-700', 'text-gray-300');
    btn.classList.add('bg-amber-400', 'text-gray-950');
    renderEmailClientInstructions(client);
  });
});

if (document.getElementById('email-client-instructions')) {
  renderEmailClientInstructions('gmail');
}

const emailAnalyzeBtnEl = document.getElementById('email-header-btn');
const emailHelpEl = document.getElementById('email-header-help');
if (emailAnalyzeBtnEl && emailHelpEl) {
  emailAnalyzeBtnEl.addEventListener('click', () => {
    setTimeout(() => { emailHelpEl.open = false; }, 1500);
  });
}


// ---- Email file upload ----

const emailDropzone = document.getElementById('email-upload-dropzone');
const emailFileInput = document.getElementById('email-file-input');
const emailUploadStatus = document.getElementById('email-upload-status');

if (emailDropzone && emailFileInput) {
  emailDropzone.addEventListener('click', () => emailFileInput.click());

  emailDropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    emailDropzone.classList.add('border-amber-400', 'bg-gray-900');
  });

  emailDropzone.addEventListener('dragleave', () => {
    emailDropzone.classList.remove('border-amber-400', 'bg-gray-900');
  });

  emailDropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    emailDropzone.classList.remove('border-amber-400', 'bg-gray-900');
    if (e.dataTransfer.files.length > 0) {
      handleEmailFile(e.dataTransfer.files[0]);
    }
  });

  emailFileInput.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
      handleEmailFile(e.target.files[0]);
    }
  });
}


async function handleEmailFile(file) {
  if (!emailUploadStatus) return;

  const allowedExtensions = ['.eml', '.msg', '.txt'];
  const lowerName = file.name.toLowerCase();
  if (!allowedExtensions.some(ext => lowerName.endsWith(ext))) {
    emailUploadStatus.classList.remove('hidden', 'text-green-400', 'text-gray-400');
    emailUploadStatus.classList.add('text-red-400');
    emailUploadStatus.textContent = 'Unsupported file type. Use .eml, .msg, or .txt.';
    return;
  }

  const maxBytes = 5 * 1024 * 1024;
  if (file.size > maxBytes) {
    emailUploadStatus.classList.remove('hidden', 'text-green-400', 'text-gray-400');
    emailUploadStatus.classList.add('text-red-400');
    emailUploadStatus.textContent = `File too large (${(file.size / 1024 / 1024).toFixed(1)}MB). Max 5MB.`;
    return;
  }

  emailUploadStatus.classList.remove('hidden', 'text-red-400', 'text-green-400');
  emailUploadStatus.classList.add('text-gray-400');
  emailUploadStatus.textContent = `Parsing ${file.name}...`;

  const formData = new FormData();
  formData.append('file', file);

  try {
    const res = await fetch('/api/email-header/upload', {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({detail: `HTTP ${res.status}`}));
      emailUploadStatus.classList.remove('text-gray-400', 'text-green-400');
      emailUploadStatus.classList.add('text-red-400');
      emailUploadStatus.textContent = `Upload failed: ${err.detail || res.status}`;
      return;
    }

    const data = await res.json();

    const headerEl = document.getElementById('email-header-input');
    const bodyEl = document.getElementById('email-body-input');
    if (headerEl) headerEl.value = data.raw_header || '';
    if (bodyEl) bodyEl.value = data.raw_body || '';

    const bodySection = document.getElementById('email-body-section');
    if (bodySection && data.raw_body) bodySection.open = true;

    emailUploadStatus.classList.remove('text-gray-400', 'text-red-400');
    emailUploadStatus.classList.add('text-green-400');
    emailUploadStatus.textContent = `Loaded ${data.filename}: ${data.header_bytes} bytes header, ${data.body_bytes} bytes body. File discarded. Click Analyze to continue.`;
  } catch (e) {
    console.error('email upload exception:', e);
    emailUploadStatus.classList.remove('text-gray-400', 'text-green-400');
    emailUploadStatus.classList.add('text-red-400');
    emailUploadStatus.textContent = `Upload error: ${e.message}`;
  } finally {
    if (emailFileInput) emailFileInput.value = '';
  }
}


// ---- Script Decoder ----

document.getElementById('decoder-clear-btn')?.addEventListener('click', () => {
  document.getElementById('decoder-code').value = '';
  const hintEl = document.getElementById('decoder-hint');
  if (hintEl) hintEl.value = '';
  const resultEl = document.getElementById('decoder-result');
  resultEl.classList.add('hidden');
  resultEl.innerHTML = '';
});

document.getElementById('decoder-btn')?.addEventListener('click', async () => {
  const codeEl = document.getElementById('decoder-code');
  const hintEl = document.getElementById('decoder-hint');
  const resultEl = document.getElementById('decoder-result');
  const btn = document.getElementById('decoder-btn');

  const code = (codeEl.value || '').trim();
  const hint = hintEl ? (hintEl.value || '').trim() : '';

  if (!code) {
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Paste some code first.</p>';
    return;
  }
  if (code.length < 20) {
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Code too short (minimum 20 characters).</p>';
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Decoding...';
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Calling Claude Haiku 4.5 to deobfuscate and analyze...</p>';

  try {
    const res = await fetch('/api/script-decoder/decode', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({code: code, hint: hint || null}),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({detail: `HTTP ${res.status}`}));
      resultEl.innerHTML = `<p class="text-red-400 text-sm">${escapeHtml(err.detail || `Request failed (${res.status})`)}</p>`;
      return;
    }

    const data = await res.json();
    resultEl.innerHTML = renderDecoderResult(data);
  } catch (e) {
    console.error('decoder exception:', e);
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Network error: ${escapeHtml(e.message)}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Decode & Analyze';
  }
});


function renderDecoderResult(d) {
  const severityColor = {
    'critical': 'red',
    'high': 'red',
    'medium': 'amber',
    'low': 'yellow',
    'info': 'green',
  }[d.severity] || 'gray';

  const intentLabel = {
    'download_and_execute': 'Download & Execute',
    'credential_theft': 'Credential Theft',
    'persistence': 'Persistence',
    'lateral_movement': 'Lateral Movement',
    'ransomware': 'Ransomware',
    'reconnaissance': 'Reconnaissance',
    'defense_evasion': 'Defense Evasion',
    'command_and_control': 'Command & Control',
    'data_exfiltration': 'Data Exfiltration',
    'dropper': 'Dropper',
    'legitimate': 'Legitimate',
    'unclear': 'Unclear',
  }[d.intent] || (d.intent || 'unknown');

  let html = `
    <div class="bg-gray-900 border-l-4 border-${severityColor}-500 rounded p-5 mb-4">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-xs text-gray-500 uppercase tracking-widest">Verdict</h3>
        <span class="text-xs font-bold px-2 py-1 rounded bg-${severityColor}-900 text-${severityColor}-300 uppercase">${escapeHtml(d.severity || 'unknown')}</span>
      </div>
      <p class="text-lg font-bold text-${severityColor}-300 mb-2">${escapeHtml(intentLabel)}${d.malware_family ? ' &middot; ' + escapeHtml(d.malware_family) : ''}</p>
      <p class="text-sm text-gray-300 mb-3">${escapeHtml(d.summary || '')}</p>
      <p class="text-sm text-gray-400 leading-relaxed">${escapeHtml(d.explanation || '')}</p>
    </div>
  `;

  if (d.encoding_layers && d.encoding_layers.length > 0) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Encoding Layers</h3>
        <ol class="space-y-1 text-xs">
          ${d.encoding_layers.map((layer, i) => `
            <li class="flex gap-2">
              <span class="text-amber-400 font-bold">${i + 1}.</span>
              <span class="text-gray-300">${escapeHtml(layer)}</span>
            </li>
          `).join('')}
        </ol>
      </div>
    `;
  }

  if (d.deobfuscated_code) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider">Deobfuscated Code</h3>
          <button onclick="copyDecoderCode(this)" class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-0.5 rounded transition">Copy</button>
        </div>
        <pre class="bg-black border border-gray-800 rounded p-3 text-xs text-green-300 overflow-x-auto whitespace-pre-wrap break-words" id="decoder-deob-code">${escapeHtml(d.deobfuscated_code)}</pre>
      </div>
    `;
  }

  if (d.intermediate_stages && d.intermediate_stages.length > 0) {
    html += `
      <details class="bg-gray-900 border border-gray-800 rounded mb-4">
        <summary class="cursor-pointer px-5 py-3 text-sm font-bold text-gray-300 hover:text-amber-400 transition select-none">
          Intermediate Decoding Stages (${d.intermediate_stages.length})
        </summary>
        <div class="px-5 pb-5 space-y-3">
          ${d.intermediate_stages.map((stage, i) => `
            <div>
              <p class="text-xs text-gray-500 uppercase mb-1">Stage ${i + 1}: ${escapeHtml(stage.stage)}</p>
              <pre class="bg-black border border-gray-800 rounded p-3 text-xs text-amber-200 overflow-x-auto whitespace-pre-wrap break-words">${escapeHtml(stage.code)}</pre>
            </div>
          `).join('')}
        </div>
      </details>
    `;
  }

  const iocs = d.iocs || {};
  const iocCategories = [
    {key: 'urls', label: 'URLs', pivot: 'scanner'},
    {key: 'ips', label: 'IPs', pivot: 'ip'},
    {key: 'domains', label: 'Domains', pivot: 'domain'},
    {key: 'hashes', label: 'File hashes', pivot: 'hash'},
    {key: 'file_paths', label: 'File paths', pivot: null},
    {key: 'registry_keys', label: 'Registry keys', pivot: null},
    {key: 'commands', label: 'Commands', pivot: null},
  ];
  const hasIocs = iocCategories.some(cat => iocs[cat.key] && iocs[cat.key].length > 0);
  if (hasIocs) {
    html += '<div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4"><h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Extracted IOCs</h3>';
    iocCategories.forEach(cat => {
      const items = iocs[cat.key] || [];
      if (!items.length) return;
      html += `<div class="mb-3"><p class="text-xs text-gray-500 uppercase mb-2">${escapeHtml(cat.label)} (${items.length})</p><div class="flex flex-wrap gap-2">`;
      items.forEach(item => {
        const display = item.length > 70 ? item.slice(0, 70) + '...' : item;
        if (cat.pivot === 'scanner') {
          html += `<button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition" onclick="pivotToScanner('${escapeAttr(item)}')">${escapeHtml(display)}</button>`;
        } else if (cat.pivot === 'ip') {
          html += `<button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition" onclick="pivotToIp('${escapeAttr(item)}')">${escapeHtml(item)}</button>`;
        } else if (cat.pivot === 'domain') {
          html += `<button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition" onclick="pivotToDomain('${escapeAttr(item)}')">${escapeHtml(item)}</button>`;
        } else if (cat.pivot === 'hash') {
          html += `<button class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-2 py-1 rounded transition" title="Check URLhaus / MalwareBazaar" onclick="checkHashReputation('${escapeAttr(item)}', 'decoder-hashrep')">${escapeHtml(item.slice(0, 16) + '…')} ⌕</button>`;
        } else {
          html += `<span class="bg-gray-800 text-gray-300 text-xs font-mono px-2 py-1 rounded">${escapeHtml(display)}</span>`;
        }
      });
      html += '</div>';
      if (cat.pivot === 'hash') html += '<div id="decoder-hashrep" class="mt-2"></div>';
      html += '</div>';
    });
    html += '</div>';
  }

  if (d.mitre_techniques && d.mitre_techniques.length > 0) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">MITRE ATT&amp;CK Techniques</h3>
        <div class="flex flex-wrap gap-2">
          ${d.mitre_techniques.map(t => `
            <a href="https://attack.mitre.org/techniques/${escapeAttr(t.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer"
               class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 text-xs font-mono px-3 py-1 rounded transition">${escapeHtml(t)}</a>
          `).join('')}
        </div>
      </div>
    `;
  }

  if (d.detection_suggestion) {
    html += `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wider mb-3">Detection Suggestion</h3>
        <p class="text-sm text-gray-300 leading-relaxed">${escapeHtml(d.detection_suggestion)}</p>
      </div>
    `;
  }

  if (d._usage) {
    const u = d._usage;
    html += `
      <p class="text-xs text-gray-700 mb-6 text-right font-mono">
        ${escapeHtml(u.model || 'LLM')}: ${u.input_tokens || 0} in + ${u.output_tokens || 0} out tokens
        ${u.cache_read_input_tokens ? `(${u.cache_read_input_tokens} cached)` : ''}
        ${d.cache_hit ? ' &middot; result from cache' : ''}
      </p>
    `;
  }

  return html;
}


function copyDecoderCode(btn) {
  const codeEl = document.getElementById('decoder-deob-code');
  if (!codeEl) return;
  navigator.clipboard.writeText(codeEl.textContent).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    btn.classList.add('bg-green-500', 'text-gray-950');
    setTimeout(() => {
      btn.textContent = orig;
      btn.classList.remove('bg-green-500', 'text-gray-950');
    }, 1500);
  });
}


function pivotToDomain(domain) {
  window.location.hash = '#domain';
  setTimeout(() => {
    const input = document.getElementById('domain-input');
    const btn = document.getElementById('domain-btn');
    if (input && btn) {
      input.value = domain;
      btn.click();
    }
  }, 200);
}


// ---- Prospect Tab ----

document.getElementById('prospect-btn').addEventListener('click', runProspectLookup);
document.getElementById('prospect-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runProspectLookup();
});

async function runProspectLookup() {
  const raw = document.getElementById('prospect-input').value.trim();
  const resultEl = document.getElementById('prospect-result');
  if (!raw) return;

  resultEl.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5 animate-pulse space-y-3">
      <div class="h-4 bg-gray-800 rounded w-1/3"></div>
      <div class="h-3 bg-gray-800 rounded w-2/3"></div>
      <div class="h-3 bg-gray-800 rounded w-1/2"></div>
    </div>
    <div class="bg-gray-900 border border-gray-800 rounded p-5 animate-pulse space-y-3">
      <div class="h-4 bg-gray-800 rounded w-1/4"></div>
      <div class="h-3 bg-gray-800 rounded w-3/4"></div>
      <div class="h-16 bg-gray-800 rounded w-full"></div>
    </div>`;
  resultEl.classList.remove('hidden');

  try {
    const res = await fetch(`/api/prospect/${encodeURIComponent(raw)}`);
    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${escapeHtml(data.detail || 'Unknown error')}</p>`;
      return;
    }
    renderProspectResult(resultEl, data);
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

function renderProspectResult(el, data) {
  const s = data.sections || {};
  const errors = data.errors || [];
  const derived = data.derived || {};

  const cacheBadge = data.cached
    ? '<span class="text-xs text-gray-500">cached</span>'
    : '<span class="text-xs text-green-400">fresh</span>';

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-4 flex items-center justify-between">
      <span class="brand-badge text-sm px-3 py-1">${escapeHtml(data.domain)}</span>
      ${cacheBadge}
    </div>
    ${renderAboutDomainCard(s.about_domain, errors, derived)}
    ${renderAdsTransparencyCard(s.ads_transparency, s.ads_transparency_historical, errors)}
    ${renderMetaAdPresenceCard(s.meta_page_search, s.meta_ads, errors)}
    ${renderHiringSignalsCard(s.google_jobs, derived, errors)}
    ${renderRecentNewsCard(s.google_news, derived, errors)}
    ${renderTimelineCard(s, errors)}
  `;
}

function renderAboutDomainCard(section, errors, derived) {
  const err = errors.find(e => e.section === 'about_domain');
  const errNote = err
    ? `<p class="text-xs text-gray-500 mb-3 italic">${escapeHtml(err.message)}</p>`
    : '';

  if (!section && (!derived || derived.confidence === 'low')) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Domain Identity</h3>
        ${errNote}
        <p class="text-sm text-gray-500">No identity data available for this domain.</p>
      </div>`;
  }

  const rows = [];
  const kg = (section && section.knowledge_graph) || {};
  const atr = (section && section.about_this_result) || {};
  const sfi = (section && section.site_first_indexed_by_google) || {};

  // Priority 1: knowledge_graph
  if (kg.title) rows.push({ label: 'Name', value: kg.title });
  if (kg.subtitle) rows.push({ label: 'Type', value: kg.subtitle });
  if (kg.description) rows.push({ label: 'Description', value: kg.description, wide: true });
  if (kg.source && kg.source.name) {
    rows.push({ label: 'Source', value: kg.source.name, link: kg.source.link });
  }

  // Priority 2: about_this_result fallback (for domains with no KG)
  if (!kg.title && atr.title) rows.push({ label: 'Name', value: atr.title });
  if (atr.source && atr.source.name) rows.push({ label: 'Source', value: atr.source.name });
  if (atr.displayed_link) rows.push({ label: 'URL', value: atr.displayed_link });

  // Priority 3: site_first_indexed_by_google
  if (sfi.text) rows.push({ label: 'Indexed', value: sfi.text, wide: true });

  // Fields that may appear at the top level of some responses
  if (section && section.displayed_link && !atr.displayed_link) {
    rows.push({ label: 'URL', value: section.displayed_link });
  }
  if (section && section.date) rows.push({ label: 'First indexed', value: section.date });

  // Trustpilot ratings
  const ratings = kg.ratings || [];
  const tp = ratings.find(r => r.source && r.source.toLowerCase().includes('trustpilot'));
  if (tp) {
    const tpStr = `${tp.rating}${tp.count ? ` (${tp.count.toLocaleString()} reviews)` : ''}`;
    rows.push({ label: 'Trustpilot', value: tpStr });
  }

  // Priority 4: resolved identity from resolver (ai_overview or domain fallback)
  // Used when KG, about_this_result, and site_first_indexed are all absent
  if (!rows.length && derived && derived.company_name && derived.confidence !== 'low') {
    rows.push({ label: 'Name', value: derived.company_name });
    if (derived.canonical_name && derived.canonical_name !== derived.company_name) {
      rows.push({ label: 'Legal name', value: derived.canonical_name });
    }
    const srcLabel = derived.source === 'ai_overview' ? 'AI overview' : 'Knowledge graph';
    rows.push({ label: 'Source', value: srcLabel });
  }

  const rowsHtml = rows.length
    ? `<div class="grid grid-cols-1 md:grid-cols-2 gap-4">${rows.map(r => `
        <div class="${r.wide ? 'md:col-span-2' : ''}">
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">${escapeHtml(r.label)}</p>
          ${r.link
            ? `<a href="${escapeAttr(r.link)}" target="_blank" rel="noopener noreferrer" class="text-sm text-amber-400 hover:text-amber-300">${escapeHtml(r.value)}</a>`
            : `<p class="text-sm text-gray-300">${escapeHtml(r.value)}</p>`}
        </div>`).join('')}</div>`
    : '<p class="text-sm text-gray-500">No structured identity data returned.</p>';

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Domain Identity</h3>
      ${errNote}
      ${rowsHtml}
    </div>`;
}

function _renderAdsTabPane(advId, advInfo, creatives, historical, total30d) {
  const advsCreatives = creatives.filter(c => (c.advertiser || {}).id === advId);
  const allFirstDates = advsCreatives.map(c => c.first_shown_datetime).filter(Boolean).sort();
  const allLastDates = advsCreatives.map(c => c.last_shown_datetime).filter(Boolean).sort();
  const firstShown = allFirstDates[0];
  const lastShown = allLastDates[allLastDates.length - 1];

  // historical is now {adv_id: {search_information: {...}}} dict
  const histData = (historical && typeof historical === 'object' && !Array.isArray(historical))
    ? (historical[advId] || null)
    : null;
  const histInfo = histData && histData.search_information;
  const histTotal = histInfo && histInfo.total_results;
  const legalName = histInfo && histInfo.legal_name;
  const basedIn = histInfo && histInfo.based_in;

  const meta = [];
  if (total30d !== undefined && total30d !== null) {
    meta.push({ label: 'Last 30 days (domain)', value: total30d.toLocaleString() + ' ads' });
  }
  if (advsCreatives.length) {
    meta.push({ label: `${escapeHtml(advInfo.name || advId)} (30d)`, value: advsCreatives.length + ' ads' });
  }
  if (histTotal) meta.push({ label: 'Historical total', value: histTotal.toLocaleString() + ' ads (all time)' });
  if (legalName && legalName !== advInfo.name) meta.push({ label: 'Legal name', value: legalName });
  if (basedIn || advInfo.location) meta.push({ label: 'Based in', value: basedIn || advInfo.location });
  if (advId) meta.push({ label: 'Advertiser ID', value: advId });
  if (firstShown) meta.push({ label: 'First shown (30d)', value: fmtPHT(firstShown) });
  if (lastShown) meta.push({ label: 'Last shown (30d)', value: fmtPHT(lastShown) });

  const metaHtml = meta.length
    ? `<div class="grid grid-cols-2 md:grid-cols-3 gap-4 mb-4">${meta.map(m => `
        <div>
          <p class="text-xs text-gray-500 uppercase tracking-wide mb-1">${escapeHtml(m.label)}</p>
          <p class="text-sm text-gray-300 font-mono">${escapeHtml(String(m.value))}</p>
        </div>`).join('')}</div>`
    : '';

  const thumbCreatives = advsCreatives.filter(c => c.image && c.image.link).slice(0, 12);
  const thumbsHtml = thumbCreatives.length
    ? `<div class="mb-4">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Sample creatives (${thumbCreatives.length})</p>
        <div class="flex flex-wrap gap-2">${thumbCreatives.map(c => `
          <div class="prospect-thumb-wrap">
            <img class="prospect-thumb rounded" src="${escapeAttr(c.image.link)}"
                 style="width:80px;height:50px;object-fit:cover;" loading="lazy"
                 alt="Ad creative" />
          </div>`).join('')}</div>
      </div>`
    : '';

  // Top ads table (Fix 4)
  const tableCreatives = [...advsCreatives]
    .sort((a, b) => (b.total_days_shown || 0) - (a.total_days_shown || 0));
  const showAll = tableCreatives.length <= 10;
  const tableRows = tableCreatives.map((c, i) => {
    const hidden = !showAll && i >= 10 ? ' class="ads-table-extra hidden"' : '';
    return `<tr${hidden}>
      <td class="py-1 px-2 text-gray-400">${c.position !== undefined ? c.position : i + 1}</td>
      <td class="py-1 px-2 text-gray-300 capitalize">${escapeHtml(c.format || '')}</td>
      <td class="py-1 px-2 text-gray-400 font-mono text-xs">${c.first_shown_datetime ? fmtPHT(c.first_shown_datetime) : ''}</td>
      <td class="py-1 px-2 text-gray-400 font-mono text-xs">${c.last_shown_datetime ? fmtPHT(c.last_shown_datetime) : ''}</td>
      <td class="py-1 px-2 text-gray-300 font-mono">${c.total_days_shown !== undefined && c.total_days_shown !== null ? c.total_days_shown : ''}</td>
      <td class="py-1 px-2 text-gray-400 text-xs truncate max-w-24">${escapeHtml(c.target_domain || '')}</td>
      <td class="py-1 px-2">${c.details_link ? `<a href="${escapeAttr(c.details_link)}" target="_blank" rel="noopener noreferrer" class="text-xs text-amber-400 hover:text-amber-300">view</a>` : ''}</td>
    </tr>`;
  }).join('');

  const expandBtn = (!showAll)
    ? `<button onclick="this.closest('.ads-table-wrap').querySelectorAll('.ads-table-extra').forEach(r=>r.classList.remove('hidden'));this.remove();"
               class="mt-2 text-xs text-gray-500 hover:text-gray-300">Show all ${tableCreatives.length} ads</button>`
    : '';

  const tableHtml = tableCreatives.length
    ? `<div class="ads-table-wrap mt-4">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Top ads (sorted by days shown)</p>
        <div class="overflow-x-auto">
          <table class="w-full text-xs border-collapse">
            <thead>
              <tr class="border-b border-gray-700">
                <th class="py-1 px-2 text-left text-gray-500 font-normal">#</th>
                <th class="py-1 px-2 text-left text-gray-500 font-normal">Format</th>
                <th class="py-1 px-2 text-left text-gray-500 font-normal">First shown</th>
                <th class="py-1 px-2 text-left text-gray-500 font-normal">Last shown</th>
                <th class="py-1 px-2 text-left text-gray-500 font-normal">Days</th>
                <th class="py-1 px-2 text-left text-gray-500 font-normal">Target</th>
                <th class="py-1 px-2 text-left text-gray-500 font-normal">Link</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-800">${tableRows}</tbody>
          </table>
        </div>
        ${expandBtn}
      </div>`
    : '';

  return metaHtml + thumbsHtml + tableHtml;
}

function renderAdsTransparencyCard(section, historical, errors) {
  const err = errors.find(e => e.section === 'ads_transparency');
  const errNote = err
    ? `<p class="text-xs text-gray-500 mb-3 italic">${escapeHtml(err.message)}</p>`
    : '';

  if (!section) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Google Ads Activity</h3>
        ${errNote}
        <p class="text-sm text-gray-500">No ad activity data available.</p>
      </div>`;
  }

  const creatives = section.ad_creatives || [];
  const total30d = section.search_information && section.search_information.total_results;

  if (!creatives.length) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Google Ads Activity</h3>
        ${errNote}
        <p class="text-sm text-gray-500">No Google Ads activity detected in the last 30 days.</p>
      </div>`;
  }

  // Advertisers array added by service enrichment
  const advertisers = section._advertisers || [];

  if (advertisers.length <= 1) {
    // Single advertiser: simple layout
    const advInfo = advertisers[0] || (creatives[0] && creatives[0].advertiser) || {};
    const advId = advInfo.id || '';
    const paneHtml = _renderAdsTabPane(advId, advInfo, creatives, historical, total30d);
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Google Ads Activity</h3>
        ${errNote}
        ${paneHtml}
      </div>`;
  }

  // Multiple advertisers: tab selector
  const selectorNote = `<p class="text-xs text-gray-500 mb-3">This domain runs ads under ${advertisers.length} advertiser accounts. Select to view each.</p>`;

  const tabBtns = advertisers.map((adv, i) => {
    const active = i === 0;
    const cls = active
      ? 'ads-tab-btn text-xs px-3 py-1 rounded bg-amber-400 text-black font-medium'
      : 'ads-tab-btn text-xs px-3 py-1 rounded bg-gray-700 text-gray-300 hover:bg-gray-600';
    const label = escapeHtml((adv.name || adv.id).slice(0, 40));
    const cnt = `(${adv.count})`;
    return `<button class="${cls}" data-target="ads-pane-${escapeAttr(adv.id)}"
      onclick="(function(btn){
        var cont=btn.closest('.ads-tab-container');
        cont.querySelectorAll('.ads-tab-pane').forEach(function(p){p.classList.add('hidden')});
        cont.querySelectorAll('.ads-tab-btn').forEach(function(b){
          b.classList.remove('bg-amber-400','text-black','font-medium');
          b.classList.add('bg-gray-700','text-gray-300');
        });
        document.getElementById(btn.dataset.target).classList.remove('hidden');
        btn.classList.remove('bg-gray-700','text-gray-300');
        btn.classList.add('bg-amber-400','text-black','font-medium');
      })(this)">${label} ${escapeHtml(cnt)}</button>`;
  }).join('');

  const tabPanes = advertisers.map((adv, i) => {
    const hidden = i === 0 ? '' : ' hidden';
    const paneHtml = _renderAdsTabPane(adv.id, adv, creatives, historical, total30d);
    return `<div id="ads-pane-${escapeAttr(adv.id)}" class="ads-tab-pane${hidden}">${paneHtml}</div>`;
  }).join('');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Google Ads Activity</h3>
      ${errNote}
      <div class="ads-tab-container">
        ${selectorNote}
        <div class="flex flex-wrap gap-2 mb-4">${tabBtns}</div>
        ${tabPanes}
      </div>
    </div>`;
}

function renderMetaAdPresenceCard(pageSearch, metaAds, errors) {
  const err1 = errors.find(e => e.section === 'meta_page_search');
  const err2 = errors.find(e => e.section === 'meta_ads');
  const errNote = [err1, err2].filter(Boolean).map(e =>
    `<p class="text-xs text-gray-500 mb-2 italic">${escapeHtml(e.message)}</p>`
  ).join('');

  const allPages = (pageSearch && pageSearch.page_results) || [];
  // Use the service-selected page (identity-filtered) when available
  const selectedPage = pageSearch && pageSearch._selected_page;
  // Show selected page prominently, then other matching pages
  const pages = selectedPage
    ? [selectedPage, ...allPages.filter(p => p.page_id !== selectedPage.page_id)].slice(0, 5)
    : [...allPages].sort((a, b) => (b.likes || 0) - (a.likes || 0)).slice(0, 5);
  const ads = (metaAds && metaAds.ads) || [];

  // When service filtered all pages out, show empty state for pages section
  const pagesFiltered = pageSearch && pageSearch._selected_page === null && allPages.length > 0;

  if (!pages.length && !ads.length) {
    const note = pagesFiltered
      ? `<p class="text-sm text-gray-500 italic">No Meta pages matched the company identity. ${allPages.length} page(s) were returned but did not match.</p>`
      : '<p class="text-sm text-gray-500">No Meta advertising presence detected.</p>';
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Meta Ad Presence</h3>
        ${errNote}
        ${note}
      </div>`;
  }

  const totalMetaAds = (metaAds && metaAds.search_information && metaAds.search_information.total_results) || ads.length;
  const activeAds = ads.filter(a => a.is_active).length;

  const sortedPages = pages;

  const verifiedBadge = v => v === 'BLUE_VERIFIED'
    ? '<span class="text-xs text-blue-400 ml-1">verified</span>'
    : '';

  const filteredNote = pagesFiltered
    ? `<p class="text-xs text-gray-500 mb-3 italic">No Meta pages matched the company identity after filtering.</p>`
    : '';

  const pagesHtml = sortedPages.length
    ? `<div class="mb-4">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Facebook pages</p>
        <div class="space-y-2">${sortedPages.map(p => `
          <div class="flex items-center gap-3">
            ${p.image_uri ? `<img src="${escapeAttr(p.image_uri)}" class="w-8 h-8 rounded-full flex-shrink-0 bg-gray-800" loading="lazy" alt="" onerror="this.style.display='none'">` : '<div class="w-8 h-8 rounded-full bg-gray-800 flex-shrink-0"></div>'}
            <div class="min-w-0">
              <p class="text-sm text-gray-200 truncate">${escapeHtml(p.name || '')}${verifiedBadge(p.verification)}</p>
              <p class="text-xs text-gray-500">${p.category ? escapeHtml(p.category) + ' · ' : ''}${p.likes ? p.likes.toLocaleString() + ' likes' : ''}${p.ig_followers ? ' · ' + p.ig_followers.toLocaleString() + ' IG followers' : ''}</p>
            </div>
          </div>`).join('')}</div>
      </div>`
    : filteredNote;

  const adsSummaryHtml = (totalMetaAds || activeAds)
    ? `<div class="grid grid-cols-2 gap-4 mb-4">
        ${totalMetaAds ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Total ads (library)</p><p class="text-sm text-gray-300 font-mono">${totalMetaAds.toLocaleString()}</p></div>` : ''}
        ${activeAds ? `<div><p class="text-xs text-gray-500 uppercase tracking-wide mb-1">Active (snapshot)</p><p class="text-sm text-gray-300 font-mono">${activeAds}</p></div>` : ''}
      </div>`
    : '';

  const thumbUrls = ads.flatMap(a => {
    const snap = a.snapshot || {};
    return (snap.images || []).map(img => img.original_image_url).filter(Boolean);
  }).slice(0, 6);

  const thumbsHtml = thumbUrls.length
    ? `<div>
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Sample Meta creatives (${thumbUrls.length})</p>
        <div class="flex flex-wrap gap-2">${thumbUrls.map(url => `
          <div class="prospect-thumb-wrap">
            <img class="prospect-thumb rounded" src="${escapeAttr(url)}"
                 style="width:80px;height:50px;object-fit:cover;" loading="lazy"
                 alt="Meta ad creative" onerror="this.parentElement.style.display='none'" />
          </div>`).join('')}</div>
      </div>`
    : '';

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Meta Ad Presence</h3>
      ${errNote}
      ${pagesHtml}
      ${adsSummaryHtml}
      ${thumbsHtml}
    </div>`;
}

function renderHiringSignalsCard(jobsSection, derived, errors) {
  const err = errors.find(e => e.section === 'google_jobs');
  const errNote = err
    ? `<p class="text-xs text-gray-500 mb-3 italic">${escapeHtml(err.message)}</p>`
    : '';

  const confidence = (derived && derived.confidence) || 'high';

  // Low confidence: jobs call was skipped to avoid garbage results
  if (confidence === 'low') {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Hiring Signals</h3>
        <p class="text-sm text-gray-500">Company identity could not be reliably resolved. Skipping hiring signals to avoid unrelated results.</p>
      </div>`;
  }

  const jobs = (jobsSection && jobsSection.jobs) || [];

  if (!jobs.length) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Hiring Signals</h3>
        ${errNote}
        <p class="text-sm text-gray-500">No open roles found.</p>
      </div>`;
  }

  const displayJobs = jobs;

  // Location frequency
  const locMap = {};
  displayJobs.forEach(j => {
    const loc = j.location || 'Location unknown';
    locMap[loc] = (locMap[loc] || 0) + 1;
  });
  const locEntries = Object.entries(locMap).sort((a, b) => b[1] - a[1]);
  const maxLocCount = locEntries.length ? locEntries[0][1] : 1;

  const barsHtml = locEntries.length > 3
    ? `<div class="mt-3 space-y-1">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Roles by location</p>
        ${locEntries.slice(0, 8).map(([loc, count]) => `
          <div class="flex items-center gap-2">
            <span class="text-xs text-gray-400 w-32 truncate" title="${escapeAttr(loc)}">${escapeHtml(loc)}</span>
            <div class="flex-1 bg-gray-800 rounded h-2">
              <div class="bg-amber-400 rounded h-2" style="width:${Math.round(count / maxLocCount * 100)}%"></div>
            </div>
            <span class="text-xs text-gray-500 w-4 text-right">${count}</span>
          </div>`).join('')}
      </div>`
    : locEntries.length
      ? `<p class="text-sm text-gray-300 mt-2">${locEntries.map(([loc, n]) => `${escapeHtml(loc)} (${n})`).join(', ')}</p>`
      : '';

  const uniqueTitles = [...new Set(displayJobs.map(j => j.title).filter(Boolean))].slice(0, 6);
  const titlesHtml = uniqueTitles.length
    ? `<div class="mb-1">
        <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Open roles (sample)</p>
        <div class="flex flex-wrap gap-2">${uniqueTitles.map(t => `
          <span class="text-xs bg-gray-800 text-gray-300 px-2 py-1 rounded">${escapeHtml(t)}</span>`).join('')}
        </div>
      </div>`
    : '';

  const totalHtml = `<p class="text-sm text-gray-300 mb-3"><span class="font-mono text-amber-400">${displayJobs.length}</span> open role${displayJobs.length !== 1 ? 's' : ''} found</p>`;

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Hiring Signals</h3>
      ${errNote}
      ${totalHtml}
      ${titlesHtml}
      ${barsHtml}
    </div>`;
}

function renderRecentNewsCard(newsSection, derived, errors) {
  const err = errors.find(e => e.section === 'google_news');
  const errNote = err
    ? `<p class="text-xs text-gray-500 mb-3 italic">${escapeHtml(err.message)}</p>`
    : '';

  const confidence = (derived && derived.confidence) || 'high';
  const scopeNote = confidence === 'low'
    ? `<p class="text-xs text-amber-600 mb-3">Company identity could not be reliably resolved from the domain. Domain-scoped news only.</p>`
    : '';

  const articles = (newsSection && newsSection.organic_results) || [];

  if (!articles.length) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Recent News</h3>
        ${errNote}
        ${scopeNote}
        <p class="text-sm text-gray-500">No recent news articles found.</p>
      </div>`;
  }

  const articlesHtml = articles.slice(0, 8).map(a => `
    <div class="flex items-start gap-3 py-2 border-b border-gray-800 last:border-0">
      ${a.favicon
        ? `<img src="${escapeAttr(a.favicon)}" alt="" class="w-4 h-4 mt-0.5 flex-shrink-0" onerror="this.style.display='none'" loading="lazy">`
        : '<div class="w-4 h-4 flex-shrink-0"></div>'}
      <div class="min-w-0">
        <a href="${escapeAttr(a.link)}" target="_blank" rel="noopener noreferrer"
           class="text-sm text-amber-400 hover:text-amber-300 leading-tight block">${escapeHtml(a.title)}</a>
        <p class="text-xs text-gray-500 mt-0.5">${escapeHtml(a.source || '')}${a.date ? ' · ' + escapeHtml(a.date) : ''}</p>
        ${a.snippet ? `<p class="text-xs text-gray-400 mt-1">${escapeHtml(a.snippet.slice(0, 160))}${a.snippet.length > 160 ? '...' : ''}</p>` : ''}
      </div>
    </div>`).join('');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Recent News</h3>
      ${errNote}
      ${scopeNote}
      ${articlesHtml}
    </div>`;
}

function renderTimelineCard(sections, errors) {
  const events = [];

  const ads30d = sections.ads_transparency;
  if (ads30d && ads30d.ad_creatives && ads30d.ad_creatives.length) {
    const firsts = ads30d.ad_creatives.map(c => c.first_shown_datetime).filter(Boolean).sort();
    const lasts = ads30d.ad_creatives.map(c => c.last_shown_datetime).filter(Boolean).sort();
    if (firsts[0]) events.push({ date: firsts[0], label: 'First Google Ad (30-day window)', type: 'ads' });
    const lastLast = lasts[lasts.length - 1];
    if (lastLast && lastLast !== firsts[0]) events.push({ date: lastLast, label: 'Latest Google Ad (30-day window)', type: 'ads' });
  }

  const metaAds = sections.meta_ads;
  if (metaAds && metaAds.ads && metaAds.ads.length) {
    const starts = metaAds.ads.map(a => a.start_date).filter(Boolean).sort();
    const ends = metaAds.ads.map(a => a.end_date).filter(Boolean).sort();
    if (starts[0]) events.push({ date: starts[0], label: 'First Meta Ad (library snapshot)', type: 'meta' });
    const lastEnd = ends[ends.length - 1];
    if (lastEnd && lastEnd !== starts[0]) events.push({ date: lastEnd, label: 'Latest Meta Ad end date', type: 'meta' });
  }

  const news = sections.google_news;
  if (news && news.organic_results) {
    news.organic_results.forEach(a => {
      if (a.iso_date) {
        events.push({ date: a.iso_date, label: `${a.title} (${a.source || 'news'})`, type: 'news', link: a.link });
      }
    });
  }

  if (!events.length) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 mb-3 uppercase tracking-wide">Activity Timeline</h3>
        <p class="text-sm text-gray-500">No dated events to display.</p>
      </div>`;
  }

  events.sort((a, b) => b.date.localeCompare(a.date));

  const dotColors = { ads: 'bg-amber-400', meta: 'bg-blue-400', news: 'bg-gray-500' };

  const eventsHtml = events.map(ev => {
    const dot = dotColors[ev.type] || 'bg-gray-500';
    const label = ev.link
      ? `<a href="${escapeAttr(ev.link)}" target="_blank" rel="noopener noreferrer" class="text-sm text-amber-400 hover:text-amber-300">${escapeHtml(ev.label)}</a>`
      : `<p class="text-sm text-gray-300">${escapeHtml(ev.label)}</p>`;
    return `
      <div class="relative pl-5">
        <div class="absolute left-0 top-1.5 w-2.5 h-2.5 ${dot} rounded-full border-2 border-gray-950 flex-shrink-0"></div>
        <p class="text-xs text-gray-500 mb-0.5">${escapeHtml(fmtPHT(ev.date))}</p>
        ${label}
      </div>`;
  }).join('');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 mb-4 uppercase tracking-wide">Activity Timeline</h3>
      <div class="border-l-2 border-gray-700 pl-4 space-y-3">
        ${eventsHtml}
      </div>
    </div>`;
}


// Load both on page ready (they fire in parallel)
loadThreatPulse();
loadLandingNews();

// ---- Image Reverse Search Tab ----

(function () {
  const urlModeBtn = document.getElementById('img-mode-url');
  const uploadModeBtn = document.getElementById('img-mode-upload');
  const urlMode = document.getElementById('img-url-mode');
  const uploadMode = document.getElementById('img-upload-mode');
  const resultEl = document.getElementById('image-result');
  const dropzone = document.getElementById('img-dropzone');
  const fileInput = document.getElementById('img-file-input');
  const previewArea = document.getElementById('img-preview-area');
  const previewThumb = document.getElementById('img-preview-thumb');
  const previewName = document.getElementById('img-preview-name');
  const previewSize = document.getElementById('img-preview-size');
  let _selectedFile = null;

  function switchMode(mode) {
    if (mode === 'url') {
      urlModeBtn.classList.add('bg-amber-400', 'text-gray-950', 'font-bold');
      urlModeBtn.classList.remove('text-gray-400');
      uploadModeBtn.classList.remove('bg-amber-400', 'text-gray-950', 'font-bold');
      uploadModeBtn.classList.add('text-gray-400');
      urlMode.classList.remove('hidden');
      uploadMode.classList.add('hidden');
    } else {
      uploadModeBtn.classList.add('bg-amber-400', 'text-gray-950', 'font-bold');
      uploadModeBtn.classList.remove('text-gray-400');
      urlModeBtn.classList.remove('bg-amber-400', 'text-gray-950', 'font-bold');
      urlModeBtn.classList.add('text-gray-400');
      uploadMode.classList.remove('hidden');
      urlMode.classList.add('hidden');
    }
  }

  if (urlModeBtn) urlModeBtn.addEventListener('click', () => switchMode('url'));
  if (uploadModeBtn) uploadModeBtn.addEventListener('click', () => switchMode('upload'));

  function showFilePreview(file) {
    _selectedFile = file;
    const reader = new FileReader();
    reader.onload = e => {
      if (previewThumb) previewThumb.src = e.target.result;
    };
    reader.readAsDataURL(file);
    if (previewName) previewName.textContent = file.name;
    if (previewSize) previewSize.textContent = (file.size / 1024).toFixed(1) + ' KB';
    if (previewArea) previewArea.classList.remove('hidden');
  }

  if (dropzone) {
    dropzone.addEventListener('click', () => fileInput && fileInput.click());
    dropzone.addEventListener('dragover', e => {
      e.preventDefault();
      dropzone.classList.add('border-amber-400');
    });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('border-amber-400'));
    dropzone.addEventListener('drop', e => {
      e.preventDefault();
      dropzone.classList.remove('border-amber-400');
      const file = e.dataTransfer.files[0];
      if (file) showFilePreview(file);
    });
  }

  if (fileInput) {
    fileInput.addEventListener('change', () => {
      if (fileInput.files[0]) showFilePreview(fileInput.files[0]);
    });
  }

  function imgSkeleton() {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5 animate-pulse space-y-3">
        <div class="h-4 bg-gray-800 rounded w-1/3"></div>
        <div class="h-48 bg-gray-800 rounded"></div>
      </div>
      <div class="bg-gray-900 border border-gray-800 rounded p-5 animate-pulse space-y-3">
        <div class="h-4 bg-gray-800 rounded w-1/4"></div>
        <div class="grid grid-cols-3 gap-3">
          ${[1,2,3,4,5,6].map(() => '<div class="h-24 bg-gray-800 rounded"></div>').join('')}
        </div>
      </div>
      <div class="bg-gray-900 border border-gray-800 rounded p-5 animate-pulse space-y-3">
        <div class="h-4 bg-gray-800 rounded w-1/4"></div>
        <div class="h-32 bg-gray-800 rounded"></div>
      </div>`;
  }

  async function runImageSearch(imageUrl, isUpload) {
    if (!resultEl) return;
    resultEl.innerHTML = imgSkeleton();
    resultEl.classList.remove('hidden');

    try {
      const body = isUpload ? { signed_url: imageUrl } : { image_url: imageUrl };
      const res = await fetch('/api/image/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        resultEl.innerHTML = `<p class="text-red-400 text-sm">Error: ${escapeHtml(data.detail || 'Unknown error')}</p>`;
        return;
      }
      renderImageResult(resultEl, data, imageUrl);
    } catch (e) {
      resultEl.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${escapeHtml(e.message)}</p>`;
    }
  }

  const analyzeBtn = document.getElementById('img-analyze-btn');
  if (analyzeBtn) {
    analyzeBtn.addEventListener('click', () => {
      const url = (document.getElementById('img-url-input') || {}).value.trim();
      if (url) runImageSearch(url, false);
    });
  }

  const urlInput = document.getElementById('img-url-input');
  if (urlInput) {
    urlInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') analyzeBtn && analyzeBtn.click();
    });
  }

  const uploadAnalyzeBtn = document.getElementById('img-upload-analyze-btn');
  if (uploadAnalyzeBtn) {
    uploadAnalyzeBtn.addEventListener('click', async () => {
      if (!_selectedFile) return;
      uploadAnalyzeBtn.disabled = true;
      uploadAnalyzeBtn.textContent = 'Uploading...';
      try {
        const form = new FormData();
        form.append('file', _selectedFile);
        const res = await fetch('/api/image/upload', { method: 'POST', body: form });
        const data = await res.json();
        if (!res.ok) {
          if (resultEl) resultEl.innerHTML = `<p class="text-red-400 text-sm">Upload failed: ${escapeHtml(data.detail || 'Unknown error')}</p>`;
          resultEl && resultEl.classList.remove('hidden');
          return;
        }
        await runImageSearch(data.signed_url, true);
      } catch (e) {
        if (resultEl) {
          resultEl.innerHTML = `<p class="text-red-400 text-sm">Upload failed: ${escapeHtml(e.message)}</p>`;
          resultEl.classList.remove('hidden');
        }
      } finally {
        uploadAnalyzeBtn.disabled = false;
        uploadAnalyzeBtn.textContent = 'Analyze';
      }
    });
  }
})();


function renderImageResult(el, data, imageUrl) {
  const s = data.sections || {};
  const errors = data.errors || [];
  const cacheBadge = data.cached
    ? '<span class="text-xs text-gray-500">cached</span>'
    : '<span class="text-xs text-green-400">fresh</span>';

  el.innerHTML = [
    renderImagePreviewCard(imageUrl, cacheBadge),
    renderGoogleLensCard(s.google_lens, errors),
    renderYandexCard(s.yandex, errors),
    renderCrossSourceCard(s.cross_source_domains),
    renderExifCard(s.exif),
  ].join('');
}


function renderImagePreviewCard(imageUrl, cacheBadge) {
  const safe = escapeAttr(imageUrl);
  const display = escapeHtml(imageUrl.length > 80 ? imageUrl.slice(0, 80) + '...' : imageUrl);
  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between mb-3">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide">Query Image</h3>
        ${cacheBadge}
      </div>
      <div class="flex gap-4 items-start">
        <img src="${safe}" alt="Query image"
             class="max-w-xs max-h-64 rounded border border-gray-700 object-contain bg-gray-800"
             onerror="this.style.display='none'" />
        <div class="min-w-0">
          <p class="text-xs text-gray-500 mb-1">Source URL</p>
          <a href="${safe}" target="_blank" rel="noopener noreferrer"
             class="text-amber-400 hover:text-amber-300 text-xs break-all font-mono">${display}</a>
        </div>
      </div>
    </div>`;
}


function renderGoogleLensCard(section, errors) {
  const err = errors.find(e => e.section === 'google_lens');
  const errNote = err
    ? `<p class="text-xs text-gray-500 mb-3 italic">${escapeHtml(err.message)}</p>`
    : '';

  const matches = (section && section.visual_matches) || [];
  const related = (section && section.related_searches) || [];
  const hasError = section && section.error && !matches.length;

  const matchesHtml = matches.slice(0, 12).map(m => {
    const thumb = m.thumbnail || (m.image && m.image.link) || '';
    const title = escapeHtml(m.title || m.source || 'Result');
    const link = escapeAttr(m.link || '#');
    const source = escapeHtml(m.source || '');
    const price = m.price ? `<span class="text-green-400 text-xs">${escapeHtml(m.price)}</span>` : '';
    const stock = m.in_stock !== undefined
      ? `<span class="text-xs ${m.in_stock ? 'text-green-500' : 'text-gray-500'}">${m.in_stock ? 'In stock' : 'Out of stock'}</span>`
      : '';
    return `
      <a href="${link}" target="_blank" rel="noopener noreferrer"
         class="block bg-gray-800 rounded p-2 hover:bg-gray-700 transition">
        ${thumb ? `<img src="${escapeAttr(thumb)}" alt="" class="w-full h-24 object-cover rounded mb-2" onerror="this.style.display='none'" />` : '<div class="w-full h-24 bg-gray-700 rounded mb-2 flex items-center justify-center text-gray-600 text-xs">No preview</div>'}
        <p class="text-xs text-gray-300 leading-tight mb-1 line-clamp-2">${title}</p>
        <p class="text-xs text-gray-500">${source}</p>
        ${price} ${stock}
      </a>`;
  }).join('');

  const relatedHtml = related.map(r => {
    const link = escapeAttr(r.link || '#');
    return `<a href="${link}" target="_blank" rel="noopener noreferrer"
               class="text-xs bg-gray-800 px-3 py-1 rounded-full text-gray-300 hover:text-white hover:bg-gray-700 transition">${escapeHtml(r.title || '')}</a>`;
  }).join('');

  const body = matches.length
    ? `<div class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3 mb-4">${matchesHtml}</div>
       ${relatedHtml ? `<div class="flex flex-wrap gap-2"><p class="text-xs text-gray-500 w-full mb-1">Related searches</p>${relatedHtml}</div>` : ''}`
    : (hasError
        ? `<p class="text-sm text-gray-500">${escapeHtml(section.error)}</p>`
        : '<p class="text-sm text-gray-500">No visual matches returned.</p>');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide mb-3">Google Lens Results</h3>
      ${errNote}
      ${body}
    </div>`;
}


function renderYandexCard(section, errors) {
  const err = errors.find(e => e.section === 'yandex');
  const errNote = err
    ? `<p class="text-xs text-gray-500 mb-3 italic">${escapeHtml(err.message)}</p>`
    : '';

  if (!section) {
    return `
      <div class="bg-gray-900 border border-gray-800 rounded p-5">
        <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide mb-3">Yandex Reverse Image</h3>
        ${errNote}
        <p class="text-sm text-gray-500">No Yandex results.</p>
      </div>`;
  }

  const imageSizes = section.image_sizes || {};
  const allSizes = [];
  for (const [group, items] of Object.entries(imageSizes)) {
    for (const item of (items || [])) {
      if (item.size && item.link) allSizes.push(item);
    }
  }

  function parsePx(sizeStr) {
    const m = sizeStr.replace(/\xd7/g, 'x').match(/(\d+)\s*x\s*(\d+)/i);
    return m ? parseInt(m[1]) * parseInt(m[2]) : 0;
  }

  allSizes.sort((a, b) => parsePx(b.size) - parsePx(a.size));

  const sizesHtml = allSizes.length
    ? `<div class="mb-5">
        <h4 class="text-xs font-bold text-amber-400 uppercase tracking-wide mb-2">Image Sizes Found (${allSizes.length})</h4>
        <div class="overflow-x-auto">
          <table class="w-full text-xs">
            <thead><tr class="text-gray-500 border-b border-gray-800">
              <th class="text-left py-1 pr-4">Resolution</th>
              <th class="text-left py-1">Source</th>
            </tr></thead>
            <tbody>
              ${allSizes.slice(0, 20).map(item => {
                const domain = (() => { try { return new URL(item.link).hostname.replace(/^www\./, ''); } catch { return item.link.slice(0,30); } })();
                return `<tr class="border-b border-gray-800 hover:bg-gray-800">
                  <td class="py-1.5 pr-4 text-gray-200 font-mono font-bold">${escapeHtml(item.size)}</td>
                  <td class="py-1.5"><a href="${escapeAttr(item.link)}" target="_blank" rel="noopener noreferrer" class="text-amber-400 hover:text-amber-300">${escapeHtml(domain)}</a></td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
      </div>`
    : '';

  const visualMatches = section.visual_matches || [];
  const similarImages = section.similar_images || [];
  const related = section.related_searches || [];

  const vmHtml = visualMatches.slice(0, 8).map(m => {
    const thumb = m.thumbnail || '';
    const title = escapeHtml(m.title || m.source || '');
    const link = escapeAttr(m.link || '#');
    const source = escapeHtml(m.source || '');
    return `
      <a href="${link}" target="_blank" rel="noopener noreferrer"
         class="block bg-gray-800 rounded p-2 hover:bg-gray-700 transition">
        ${thumb ? `<img src="${escapeAttr(thumb)}" alt="" class="w-full h-20 object-cover rounded mb-1" onerror="this.style.display='none'" />` : '<div class="w-full h-20 bg-gray-700 rounded mb-1"></div>'}
        <p class="text-xs text-gray-300 leading-tight line-clamp-2">${title}</p>
        <p class="text-xs text-gray-500">${source}</p>
      </a>`;
  }).join('');

  const similarHtml = similarImages.slice(0, 8).map(m => {
    const thumb = m.thumbnail || '';
    const link = escapeAttr(m.link || '#');
    return thumb
      ? `<a href="${link}" target="_blank" rel="noopener noreferrer"><img src="${escapeAttr(thumb)}" alt="Similar" class="w-full h-20 object-cover rounded hover:opacity-80 transition" onerror="this.style.display='none'" /></a>`
      : '';
  }).filter(Boolean).join('');

  const relatedHtml = related.map(r =>
    `<a href="${escapeAttr(r.link || '#')}" target="_blank" rel="noopener noreferrer"
        class="text-xs bg-gray-800 px-3 py-1 rounded-full text-gray-300 hover:text-white hover:bg-gray-700 transition">${escapeHtml(r.title || '')}</a>`
  ).join('');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide mb-3">Yandex Reverse Image</h3>
      ${errNote}
      ${sizesHtml}
      ${visualMatches.length ? `<h4 class="text-xs font-bold text-gray-400 uppercase tracking-wide mb-2">Visual Matches (${visualMatches.length})</h4><div class="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">${vmHtml}</div>` : ''}
      ${similarImages.length ? `<h4 class="text-xs font-bold text-gray-400 uppercase tracking-wide mb-2">Similar Images</h4><div class="grid grid-cols-4 sm:grid-cols-8 gap-2 mb-4">${similarHtml}</div>` : ''}
      ${relatedHtml ? `<div class="flex flex-wrap gap-2"><p class="text-xs text-gray-500 w-full mb-1">Related searches</p>${relatedHtml}</div>` : ''}
      ${!sizesHtml && !visualMatches.length && !similarImages.length ? '<p class="text-sm text-gray-500">No results returned.</p>' : ''}
    </div>`;
}


function renderCrossSourceCard(domains) {
  const list = domains || [];
  const signal = list.length >= 3
    ? '<p class="text-xs text-green-400 mb-3">Strong signal: 3 or more overlapping sources found across both engines.</p>'
    : '';
  const body = list.length
    ? `${signal}<div class="flex flex-wrap gap-2">${list.map(d => `<span class="text-xs bg-gray-800 px-3 py-1 rounded text-gray-300 font-mono">${escapeHtml(d)}</span>`).join('')}</div>`
    : '<p class="text-sm text-gray-500">No overlapping sources found across engines.</p>';
  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide mb-3">Cross-Source Corroboration</h3>
      ${body}
    </div>`;
}


function renderExifCard(exif) {
  if (!exif || !Object.keys(exif).length) return '';
  const hasGps = exif.gps && typeof exif.gps.lat === 'number';
  const gpsWarning = hasGps
    ? `<div class="bg-yellow-950 border border-yellow-700 rounded p-3 mb-4 flex items-center gap-2">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="text-yellow-400 flex-shrink-0"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        <p class="text-xs text-yellow-300">This image contains embedded location data.</p>
      </div>`
    : '';

  const rows = [];
  if (exif.camera_make || exif.camera_model) {
    rows.push({ label: 'Camera', value: [exif.camera_make, exif.camera_model].filter(Boolean).join(' ') });
  }
  if (exif.datetime_original) rows.push({ label: 'Date taken', value: exif.datetime_original });
  if (exif.software) rows.push({ label: 'Software', value: exif.software });
  if (exif.orientation) rows.push({ label: 'Orientation', value: String(exif.orientation) });
  if (exif.width && exif.height) rows.push({ label: 'Dimensions', value: `${exif.width} x ${exif.height} px` });
  if (hasGps) {
    const lat = exif.gps.lat.toFixed(6);
    const lon = exif.gps.lon.toFixed(6);
    const alt = exif.gps.altitude !== undefined ? ` (alt: ${exif.gps.altitude}m)` : '';
    const mapUrl = `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}&zoom=15`;
    rows.push({
      label: 'GPS',
      value: `<a href="${escapeAttr(mapUrl)}" target="_blank" rel="noopener noreferrer" class="text-amber-400 hover:text-amber-300">${lat}, ${lon}${escapeHtml(alt)}</a>`,
      raw: true,
    });
  }

  const rowsHtml = rows.map(r =>
    `<tr class="border-b border-gray-800">
      <td class="py-1.5 pr-6 text-xs text-gray-500 whitespace-nowrap">${escapeHtml(r.label)}</td>
      <td class="py-1.5 text-xs text-gray-300">${r.raw ? r.value : escapeHtml(r.value)}</td>
    </tr>`
  ).join('');

  return `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide mb-3">EXIF Data</h3>
      ${gpsWarning}
      <table class="w-full"><tbody>${rowsHtml}</tbody></table>
    </div>`;
}

// ---- Privacy Policy Modal ----

const privacyModal = document.getElementById('privacy-modal');
const openPrivacyBtn = document.getElementById('open-privacy-policy');
const closePrivacyBtnX = document.getElementById('close-privacy-policy');
const closePrivacyBtnFooter = document.getElementById('close-privacy-policy-btn');

function openPrivacyPolicy(e) {
  if (e) e.preventDefault();
  if (privacyModal) {
    privacyModal.classList.remove('hidden');
    document.body.style.overflow = 'hidden';
  }
}

function closePrivacyPolicy() {
  if (privacyModal) {
    privacyModal.classList.add('hidden');
    document.body.style.overflow = '';
  }
}

if (openPrivacyBtn) openPrivacyBtn.addEventListener('click', openPrivacyPolicy);
if (closePrivacyBtnX) closePrivacyBtnX.addEventListener('click', closePrivacyPolicy);
if (closePrivacyBtnFooter) closePrivacyBtnFooter.addEventListener('click', closePrivacyPolicy);

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && privacyModal && !privacyModal.classList.contains('hidden')) {
    closePrivacyPolicy();
  }
});

if (privacyModal) {
  privacyModal.addEventListener('click', (e) => {
    if (e.target === privacyModal) closePrivacyPolicy();
  });
}

window.openPrivacyPolicy = openPrivacyPolicy;


// ============================================================
//  Abuse Reporting (v3.7.0), shared card for IP + Email tabs
//  Compose + Copy work for everyone; Send via Mailgun is gated
//  behind admin HTTP Basic Auth and only appears when the server
//  reports the send path is configured (/api/abuse/send_available).
// ============================================================

const ABUSE_CATEGORIES = [
  ['phishing', 'Phishing / credential harvesting'],
  ['spam', 'Spam (unsolicited bulk email)'],
  ['bec', 'Business Email Compromise'],
  ['malware', 'Malware distribution / C2'],
  ['bruteforce', 'Brute-force login attempts'],
  ['scanning', 'Port / vulnerability scanning'],
  ['ddos', 'DDoS participation'],
  ['crypto_fraud', 'Crypto fraud infrastructure'],
  ['other', 'Other (describe in evidence)'],
];

function abuseNowIso() {
  return new Date().toISOString().replace(/\.\d+Z$/, 'Z');
}

function abusePickIpCategory(data) {
  try {
    if (data && data.urlhaus && (data.urlhaus.urls || data.urlhaus.url_count)) return 'malware';
    const gn = data && data.greynoise;
    if (gn && gn.classification === 'malicious') return 'scanning';
  } catch (e) { /* fall through */ }
  return 'scanning';
}

// IP Reputation tab: observed-activity block from the IP intel already in `data`.
function abuseBuildIpEvidence(data) {
  const lines = [];
  const ip = data.ip || '';
  lines.push(`Observed activity on IP ${ip}:`);
  lines.push('');
  const rs = data.ripestat || {};
  if (rs.asn) lines.push(`ASN: AS${rs.asn}${rs.asn_holder ? ' (' + rs.asn_holder + ')' : ''}${rs.prefix ? ', prefix ' + rs.prefix : ''}.`);
  const ptr = data.reverse_dns || [];
  if (ptr.length) lines.push(`Reverse DNS: ${ptr.join(', ')}.`);
  const gn = data.greynoise || {};
  if (gn.classification) lines.push(`GreyNoise classification: ${gn.classification}${gn.name ? ' (' + gn.name + ')' : ''}.`);
  if (data.shodan && Array.isArray(data.shodan.tags) && data.shodan.tags.length) {
    lines.push(`Shodan tags: ${data.shodan.tags.join(', ')}.`);
  }
  const uhUrls = (data.urlhaus && data.urlhaus.urls) ? data.urlhaus.urls : [];
  if (uhUrls.length) {
    lines.push(`URLhaus: ${uhUrls.length} malicious URL record(s) on this host. Recent:`);
    uhUrls.slice(0, 5).forEach(u => lines.push(`  - ${(u && u.url) ? u.url : u}`));
  }

  // v3.9.0: multi-source reputation signals
  const rep = data.reputation || {};
  const src = rep.sources || {};
  if (rep.verdict) lines.push(`Consensus verdict: ${rep.verdict.verdict}, ${rep.verdict.reasoning}.`);
  const ab = (src.abuseipdb && src.abuseipdb.ok) ? src.abuseipdb.data : null;
  if (ab && ab.confidence != null) lines.push(`AbuseIPDB: ${ab.confidence}% confidence, ${ab.total_reports} reports from ${ab.distinct_users} reporters${(ab.categories || []).length ? ' (' + ab.categories.slice(0, 6).join(', ') + ')' : ''}.`);
  const vt = (src.virustotal && src.virustotal.ok) ? src.virustotal.data : null;
  if (vt) lines.push(`VirusTotal: ${vt.malicious}/${vt.total_engines} vendors malicious${(vt.flagged_vendors || []).length ? ' (' + vt.flagged_vendors.slice(0, 6).join(', ') + ')' : ''}.`);
  const ox = (src.otx && src.otx.ok) ? src.otx.data : null;
  if (ox && ox.pulse_count) lines.push(`AlienVault OTX: ${ox.pulse_count} pulse(s)${(ox.pulse_names || []).length ? ', ' + ox.pulse_names.slice(0, 3).join('; ') : ''}.`);
  const tf = (src.threatfox && src.threatfox.ok) ? src.threatfox.data : null;
  if (tf && tf.matched) lines.push(`ThreatFox: ${(tf.iocs || []).map(i => i.malware).filter(Boolean).slice(0, 3).join(', ')} IOC match.`);
  const mports = (rep.ports && rep.ports.ports) || [];
  if (mports.length) lines.push(`Open ports: ${mports.map(p => p.port + '/' + (p.service || '') + ' [' + (p.sources || []).join(',') + ']').join(', ')}.`);
  const geo = rep.geo || {};
  if (geo.countries && !geo.agreement) lines.push(`Geolocation disputed across sources: ${Object.entries(geo.countries).map(([c, s]) => c + ' (' + s.join(',') + ')').join('; ')}.`);

  lines.push('');
  lines.push('Describe the specific abusive activity you observed (dates, log excerpts, target service) before sending.');
  return lines.join('\n');
}

// ---- client-side helpers for email evidence (nothing sent to the server to parse) ----
function abuseEmailBody(rawHeader, rawBody) {
  let body = (rawBody || '').trim();
  if (!body && rawHeader) {
    const parts = rawHeader.split(/\r?\n\r?\n/);
    if (parts.length > 1) body = parts.slice(1).join('\n\n').trim();
  }
  return body;
}
function abuseStripHtml(s) {
  return (s || '')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/[ \t]+\n/g, '\n')
    .trim();
}
// Refang defanged URLs so phishing links obfuscated as hxxp / example[.]com are
// still extracted.
function abuseRefang(s) {
  return (s || '')
    .replace(/h(?:xx|tt)p(s?)(?:\[?:\]?)\/\//gi, 'http$1://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':');
}
// Decode a MIME body enough to read URLs out of it: quoted-printable, base64
// text parts, or a whole-body base64 blob. Best-effort; returns the input on
// failure. This is why an uploaded Office365 phish (base64 HTML) still yields
// its links client-side.
function abuseDecodeBody(raw) {
  if (!raw) return '';
  let out = raw;
  try {
    if (/Content-Transfer-Encoding:\s*quoted-printable/i.test(raw)) {
      out = out.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
    }
    const decoded = [];
    const re = /Content-Type:\s*text\/(?:html|plain)[\s\S]*?Content-Transfer-Encoding:\s*base64\s*\r?\n\r?\n([A-Za-z0-9+/=\r\n]+)/gi;
    let m;
    while ((m = re.exec(raw)) !== null) {
      const b64 = m[1].replace(/\s+/g, '');
      try { decoded.push(decodeURIComponent(escape(atob(b64)))); } catch (e) { try { decoded.push(atob(b64)); } catch (e2) { /* skip */ } }
    }
    if (decoded.length) out = decoded.join('\n');
    else if (/^[A-Za-z0-9+/=\s]{200,}$/.test(raw.trim())) {
      const b64 = raw.replace(/\s+/g, '');
      try { out = decodeURIComponent(escape(atob(b64))); } catch (e) { try { out = atob(b64); } catch (e2) { /* keep */ } }
    }
  } catch (e) { /* keep out */ }
  return out;
}
function abuseExtractUrls(s) {
  const t = abuseRefang(s || '');
  const found = new Set();
  const trim = (u) => u.replace(/[.,;:!)\]}'"]+$/, '');
  (t.match(/https?:\/\/[^\s<>"')\]]+/gi) || []).forEach(u => found.add(trim(u)));
  (t.match(/\bwww\.[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?:\/[^\s<>"')\]]*)?/gi) || []).forEach(u => found.add(trim(u)));
  (t.match(/\b[a-z0-9][a-z0-9.-]*\.[a-z]{2,}\/[^\s<>"')\]]+/gi) || []).forEach(u => found.add(trim(u)));
  return Array.from(found).slice(0, 40);
}
function abuseExtractAttachments(raw) {
  const out = [];
  const re = /(?:filename|name)\s*=\s*"?([^"\r\n;]+\.[A-Za-z0-9]{1,8})"?/gi;
  let m;
  while ((m = re.exec(raw || '')) !== null) out.push(m[1].trim());
  return Array.from(new Set(out)).slice(0, 10);
}

// Email tab: build the report evidence entirely client-side from the raw email
// (already in the browser) + parsed headers in `data`. Nothing is sent to the
// server to parse and nothing new is persisted, the email-header cache stays
// headers-only, so the tab's "never written to disk" guarantee is preserved.
// opts: {rawHeader, rawBody, variant:'domain'|'ip', fullBody:bool}
// Both abuse cards (sender-domain registrar and sending-IP hoster) call this and
// get the IDENTICAL structured block: full headers, verbatim Received chain, the
// message URLs, and the body (excerpt or full). No per-card divergence.
function abuseBuildEmailEvidence(data, opts) {
  opts = opts || {};
  const from = (data.from || [])[0] || {};
  const rp = (data.return_path || [])[0] || {};
  const auth = data.authentication || {};
  const orig = data.originating_ip || {};
  const rawHeader = opts.rawHeader || '';
  const bodyDecoded = abuseDecodeBody(abuseEmailBody(rawHeader, opts.rawBody));
  const looksHtml = /<html|<body|<div|<a\s|<table/i.test(bodyDecoded.slice(0, 2000));
  const bodyText = (looksHtml ? abuseStripHtml(bodyDecoded) : bodyDecoded)
    // strip leftover MIME part headers / boundary markers from the excerpt
    .replace(/^(?:--[^\r\n]*|(?:Content-[A-Za-z-]+|MIME-Version):[^\r\n]*)$/gim, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  const lines = [];
  lines.push(`Subject: ${data.subject || '(none)'}`);
  lines.push(`From: ${from.email || from.display || '(unknown)'}`);
  lines.push(`Message-ID: ${data.message_id || '(none)'}`);
  lines.push(`Date: ${data.date || '(none)'}`);
  lines.push(`Return-Path: ${rp.email || '(none)'}`);
  lines.push(`Authentication-Results: SPF=${auth.spf || 'none'} DKIM=${auth.dkim || 'none'} DMARC=${auth.dmarc || 'none'}`);
  if (orig.ip) lines.push(`Originating IP: ${orig.ip}${orig.asn ? ' (AS' + orig.asn + ')' : ''}${orig.country ? ', ' + orig.country : ''}`);
  lines.push('');
  lines.push('Received chain (verbatim, oldest first):');
  const hops = data.received_chain || [];
  if (hops.length) hops.forEach(h => lines.push('  ' + (h.raw || `${h.ip || ''} ${h.from_host || ''}`.trim())));
  else lines.push('  (no Received headers found)');
  lines.push('');

  // URLs, the single most important evidence for a registrar abuse desk.
  // Combine the client-decoded body (refanged), the server's decoded-body URLs,
  // and any header URLs.
  const urls = Array.from(new Set([].concat(
    abuseExtractUrls(bodyDecoded),
    (data.body_analysis && data.body_analysis.urls) || [],
    (data.iocs && data.iocs.urls) || [],
  ).map(u => (u || '').trim()).filter(Boolean))).slice(0, 40);
  lines.push('URLs found in the message:');
  if (urls.length) urls.forEach(u => lines.push('  ' + u));
  else lines.push('  (none found, the body may be missing or in a format we could not decode)');
  lines.push('');

  if (opts.fullBody) {
    lines.push('Full message body:');
    lines.push(bodyText || 'Body empty or not present in supplied message.');
  } else {
    lines.push('Body excerpt (first 500 characters):');
    lines.push(bodyText ? bodyText.slice(0, 500) : 'Body empty or not present in supplied message.');
  }

  const atts = Array.from(new Set(
    abuseExtractAttachments(rawHeader).concat(abuseExtractAttachments(opts.rawBody || '')),
  )).slice(0, 10);
  if (atts.length) {
    lines.push('');
    lines.push('Attachments referenced (filenames only, content omitted): ' + atts.join(', '));
  }
  lines.push('');
  lines.push('(To header omitted. Received lines and the body above are verbatim and may contain your address; remove it and any other personal information before sending.)');
  return lines.join('\n');
}

// Build one self-contained abuse-report card into `container`.
// info: {target, targetType('ip'|'domain'), label, defaultCategory, evidence}
function renderAbuseReportCard(container, info) {
  let composed = null;   // last composed report object
  let recipient = null;  // resolved RDAP abuse email

  const optionsHtml = ABUSE_CATEGORIES.map(([v, lbl]) =>
    `<option value="${v}"${v === info.defaultCategory ? ' selected' : ''}>${escapeHtml(lbl)}</option>`
  ).join('');

  container.innerHTML = `
  <div class="bg-gray-900 border border-gray-800 rounded p-5" data-abuse-card>
    <div class="flex items-center gap-2 mb-3">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="text-amber-400 flex-shrink-0"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" x2="4" y1="22" y2="15"/></svg>
      <h3 class="text-sm font-bold text-amber-300 uppercase tracking-wide">Report Abuse, ${escapeHtml(info.label || 'Abuse contact')}</h3>
    </div>
    <div class="bg-yellow-500/10 border border-yellow-500/40 text-yellow-100 rounded p-3 mb-4 text-xs leading-relaxed">
      <strong class="font-bold">How to use this.</strong> FalconEye composes the abuse report. Click Preview to check it, then Copy Report and paste into your own email to send from your address, so the hosting provider can reply directly to you. The Send button is reserved for the FalconEye operator and requires admin credentials.
    </div>
    <div class="bg-blue-950 border border-blue-800 rounded p-3 mb-4 flex items-start gap-2">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="text-blue-400 flex-shrink-0 mt-0.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      <div class="text-xs text-blue-200"><strong class="text-blue-300">Privacy:</strong> the report is composed on the FalconEye server from the evidence you submit (not stored); any PDF is built in your browser. The To header is left out of the evidence, but Received lines and the body are copied verbatim and may still contain your address: review and remove it, and any of your own details, before sending. If the operator sends via Mailgun, the send attempt is logged (timestamp, sender IP address, recipient, target and its type, category, subject line, Mailgun message ID and whether it succeeded), never the report body.</div>
    </div>
    <div class="abuse-contact text-sm text-gray-400 mb-4"><span class="animate-pulse">Looking up abuse contact via RDAP…</span></div>
    <div class="abuse-form space-y-3">
      <div>
        <label class="text-xs text-gray-500 uppercase tracking-wider mb-1 block">Category</label>
        <select class="abuse-category w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm focus:outline-none focus:border-amber-400">${optionsHtml}</select>
      </div>
      <div>
        <label class="text-xs text-gray-500 uppercase tracking-wider mb-1 block">Evidence (editable, redact your own PII before sending)</label>
        ${info.bodyVariants ? `<label class="flex items-center gap-1.5 cursor-pointer text-xs text-gray-400 mb-1.5"><input type="checkbox" class="abuse-fullbody accent-amber-400"> <span>Include full email body (default: 500-character excerpt)</span></label>` : ''}
        <textarea class="abuse-evidence w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-xs font-mono resize-y focus:outline-none focus:border-amber-400" rows="9">${escapeHtml(info.evidence || '')}</textarea>
      </div>
      <div>
        <label class="text-xs text-gray-500 uppercase tracking-wider mb-1 block">Observed at (UTC)</label>
        <input type="text" class="abuse-observed w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-xs font-mono focus:outline-none focus:border-amber-400" value="${escapeAttr(abuseNowIso())}">
      </div>
      <button class="abuse-preview-btn bg-amber-400 text-gray-950 font-bold px-5 py-2 rounded text-sm hover:bg-amber-300 transition">Preview Report</button>
    </div>
    <div class="abuse-preview hidden mt-4 border-t border-gray-800 pt-4">
      <p class="text-xs text-gray-500 uppercase tracking-wider mb-1">Subject</p>
      <p class="abuse-subject text-sm text-gray-200 font-mono break-all mb-3"></p>
      <p class="text-xs text-gray-500 uppercase tracking-wider mb-1">Body</p>
      <pre class="abuse-body text-xs text-gray-300 bg-gray-950 border border-gray-800 rounded p-3 whitespace-pre-wrap break-words max-h-80 overflow-auto mb-2"></pre>
      <div class="abuse-warnings text-xs text-yellow-400 mb-2"></div>
      <div class="flex flex-wrap gap-2">
        <button class="abuse-copy-btn bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300 transition">Copy Report (send from your email)</button>
        <button class="abuse-pdf-btn bg-gray-800 text-amber-300 border border-gray-700 font-bold px-4 py-2 rounded text-sm hover:bg-gray-700 transition">Download as PDF</button>
        <button class="abuse-send-btn hidden bg-gray-800 text-gray-300 font-bold px-4 py-2 rounded text-sm hover:bg-gray-700 transition">Send via Mailgun (operator only)</button>
      </div>
      <div class="abuse-auth hidden mt-3 bg-gray-950 border border-gray-800 rounded p-3">
        <p class="text-xs text-gray-400 mb-2">Admin authentication required to send.</p>
        <div class="flex flex-wrap gap-2 items-center">
          <input type="text" class="abuse-auth-user bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs" placeholder="username" value="admin" autocomplete="username">
          <input type="password" class="abuse-auth-pass bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs" placeholder="password" autocomplete="current-password">
          <button class="abuse-auth-submit bg-amber-400 text-gray-950 font-bold px-3 py-1 rounded text-xs hover:bg-amber-300 transition">Authenticate &amp; Send</button>
        </div>
      </div>
      <div class="abuse-send-status text-xs mt-2"></div>
    </div>
  </div>`;

  const $ = (sel) => container.querySelector(sel);
  const contactEl = $('.abuse-contact');
  const previewEl = $('.abuse-preview');
  const sendBtn = $('.abuse-send-btn');
  const authBox = $('.abuse-auth');
  const statusEl = $('.abuse-send-status');

  // 0) full-body toggle (email-derived cards): swap the editable evidence between
  //    the 500-char excerpt and the full body. Both are prebuilt client-side.
  const fullBodyCb = $('.abuse-fullbody');
  if (fullBodyCb && info.bodyVariants) {
    fullBodyCb.addEventListener('change', () => {
      $('.abuse-evidence').value = fullBodyCb.checked ? info.bodyVariants.full : info.bodyVariants.excerpt;
    });
  }

  // 1) resolve abuse contact via RDAP
  fetch('/api/abuse/lookup', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({target: info.target, target_type: info.targetType}),
  }).then(r => r.json()).then(res => {
    if (res && res.abuse_email) {
      recipient = res.abuse_email;
      const meta = [res.network_name, res.rir].filter(Boolean).map(escapeHtml).join(' · ');
      contactEl.innerHTML = `Abuse contact: <span class="text-green-400 font-mono">${escapeHtml(res.abuse_email)}</span>${meta ? ' <span class="text-gray-500">(' + meta + ')</span>' : ''}`;
    } else {
      const msg = (res && res.error) ? res.error : 'No abuse contact found.';
      contactEl.innerHTML = `<span class="text-yellow-400">${escapeHtml(msg)}</span> You can still compose and copy a report to send manually.`;
    }
  }).catch(() => {
    contactEl.innerHTML = '<span class="text-yellow-400">Abuse contact lookup failed.</span> You can still compose and copy a report.';
  });

  // 2) preview (compose)
  $('.abuse-preview-btn').addEventListener('click', async () => {
    const btn = $('.abuse-preview-btn');
    btn.disabled = true; const orig = btn.textContent; btn.textContent = 'Composing…';
    try {
      const res = await fetch('/api/abuse/compose', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          target: info.target,
          target_type: info.targetType,
          category: $('.abuse-category').value,
          evidence_text: $('.abuse-evidence').value,
          observed_at_utc: $('.abuse-observed').value,
        }),
      });
      const data = await res.json();
      previewEl.classList.remove('hidden');
      if (!res.ok) {
        $('.abuse-subject').textContent = '';
        $('.abuse-body').textContent = (data && data.detail) ? data.detail : ('Compose failed (HTTP ' + res.status + ')');
        sendBtn.classList.add('hidden');
        return;
      }
      composed = data;
      $('.abuse-subject').textContent = data.subject || '';
      $('.abuse-body').textContent = data.body_text || '';
      $('.abuse-warnings').textContent = (data.warnings && data.warnings.length) ? ('⚠ ' + data.warnings.join('; ')) : '';
      // Send renders for everyone once there's a resolved recipient; clicking it
      // triggers admin Basic Auth (non-operators cannot get past the prompt).
      if (recipient) sendBtn.classList.remove('hidden'); else sendBtn.classList.add('hidden');
    } catch (e) {
      previewEl.classList.remove('hidden');
      $('.abuse-body').textContent = 'Network error: ' + e.message;
    } finally {
      btn.disabled = false; btn.textContent = orig;
    }
  });

  // 3) copy to clipboard (always available)
  $('.abuse-copy-btn').addEventListener('click', () => {
    if (!composed) return;
    const text = (composed.subject || '') + '\n\n' + (composed.body_text || '');
    navigator.clipboard.writeText(text).then(() => {
      const b = $('.abuse-copy-btn'); const t = b.textContent; b.textContent = 'Copied ✓';
      setTimeout(() => { b.textContent = t; }, 1500);
    }).catch(() => {
      statusEl.innerHTML = '<span class="text-yellow-400">Clipboard blocked, select the text above to copy.</span>';
    });
  });

  // 3b) download the composed report as a PDF (client-side; uses composed = the
  //     exact previewed subject/body, so redaction applied on screen carries over)
  $('.abuse-pdf-btn').addEventListener('click', () => {
    if (!composed) { statusEl.innerHTML = '<span class="text-yellow-400">Click Preview Report first.</span>'; return; }
    downloadAbusePdf(composed, info);
  });

  // 4) send via Mailgun, credentials travel ONLY in the JSON body (never an
  //    Authorization header / Basic Auth), so the browser's native auth dialog
  //    can never appear and race the in-page form (v3.8.1 fix). The in-page form
  //    is the single credential surface; creds are remembered for the session so
  //    multiple sends need one entry.
  const doSend = async (adminUser, adminPassword) => {
    statusEl.innerHTML = '<span class="text-gray-400 animate-pulse">Sending…</span>';
    try {
      const res = await fetch('/api/abuse/send', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          composed: composed,
          recipient_email: recipient,
          admin_user: adminUser,
          admin_password: adminPassword,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (data && data.sent) {
        window.__abuseCreds = {user: adminUser, password: adminPassword};
        authBox.classList.add('hidden');
        statusEl.innerHTML = `<span class="text-green-400">✓ Sent to ${escapeHtml(recipient)}${data.mailgun_message_id ? ' (id: ' + escapeHtml(String(data.mailgun_message_id)) + ')' : ''}.</span>`;
        sendBtn.disabled = true;
      } else if (data && data.rate_limited) {
        statusEl.innerHTML = `<span class="text-yellow-400">Rate limited: ${escapeHtml(data.error || 'try again later')}.</span>`;
      } else if (data && /invalid credentials/i.test(data.error || '')) {
        window.__abuseCreds = null;
        authBox.classList.remove('hidden');
        statusEl.innerHTML = '<span class="text-red-400">Authentication failed. Check the password and try again.</span>';
      } else {
        statusEl.innerHTML = `<span class="text-red-400">Send failed: ${escapeHtml((data && data.error) || ('HTTP ' + res.status))}.</span>`;
      }
    } catch (e) {
      statusEl.innerHTML = '<span class="text-red-400">Network error: ' + escapeHtml(e.message) + '</span>';
    }
  };

  sendBtn.addEventListener('click', () => {
    if (!composed || !recipient) return;
    if (window.__abuseCreds) doSend(window.__abuseCreds.user, window.__abuseCreds.password);
    else { authBox.classList.remove('hidden'); $('.abuse-auth-pass').focus(); }
  });

  $('.abuse-auth-submit').addEventListener('click', () => {
    const u = $('.abuse-auth-user').value || '';
    const p = $('.abuse-auth-pass').value || '';
    if (!p) { statusEl.innerHTML = '<span class="text-yellow-400">Enter a password.</span>'; return; }
    doSend(u, p);
  });
}

// Email Header tab: render up to two abuse cards (sender domain + sending IP).
function renderEmailAbuseCards(resultEl, data, rawHeader, rawBody) {
  const wrap = document.createElement('div');
  wrap.className = 'mt-6 space-y-4';
  resultEl.appendChild(wrap);

  // Both cards get the same structured evidence (built once) and the full-body toggle.
  const excerpt = abuseBuildEmailEvidence(data, {rawHeader: rawHeader, rawBody: rawBody, fullBody: false});
  const full = abuseBuildEmailEvidence(data, {rawHeader: rawHeader, rawBody: rawBody, fullBody: true});
  const variants = {excerpt: excerpt, full: full};

  const from = (data.from || [])[0] || {};
  if (from.domain) {
    const c = document.createElement('div');
    wrap.appendChild(c);
    renderAbuseReportCard(c, {
      target: from.domain, targetType: 'domain',
      label: 'Sender domain registrar (RDAP)',
      defaultCategory: 'phishing',
      evidence: excerpt,
      bodyVariants: variants,
    });
  }

  const orig = (data.originating_ip && data.originating_ip.ip)
    ? data.originating_ip.ip
    : ((data.iocs && data.iocs.ips && data.iocs.ips[0]) ? data.iocs.ips[0] : null);
  if (orig) {
    const c = document.createElement('div');
    wrap.appendChild(c);
    renderAbuseReportCard(c, {
      target: orig, targetType: 'ip',
      label: 'Sending IP hoster (RDAP)',
      defaultCategory: 'spam',
      evidence: excerpt,
      bodyVariants: variants,
    });
  }
}


// ============================================================
//  Username Enumeration (v3.8.0)
// ============================================================

const USERNAME_RE = /^[a-zA-Z0-9._-]{1,40}$/;

document.getElementById('username-btn')?.addEventListener('click', runUsernameScan);
document.getElementById('username-input')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') runUsernameScan();
});

async function runUsernameScan() {
  const input = document.getElementById('username-input');
  const resultEl = document.getElementById('username-result');
  const btn = document.getElementById('username-btn');
  const username = (input.value || '').trim();
  const scope = (document.querySelector('input[name="username-scope"]:checked') || {}).value || 'quick';
  const includeNsfw = !!(document.getElementById('username-nsfw') || {}).checked;

  resultEl.classList.remove('hidden');
  if (!username) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Enter a username first.</p>';
    return;
  }
  if (!USERNAME_RE.test(username)) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Invalid username. Use 1-40 characters: letters, digits, and . _ - only.</p>';
    return;
  }

  const est = scope === 'full' ? 'up to ~50s' : '~20s';
  btn.disabled = true;
  const origLabel = btn.textContent;
  btn.textContent = 'Scanning…';
  resultEl.innerHTML = `<p class="text-gray-400 text-sm animate-pulse">Checking ${scope === 'full' ? 'all' : '~280'} platforms for &ldquo;${escapeHtml(username)}&rdquo; (${est})…</p>`;

  try {
    const res = await fetch('/api/username/scan', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username: username, scope: scope, include_nsfw: includeNsfw}),
    });
    const data = await res.json();
    if (!res.ok) {
      const label = res.status === 429 ? 'Rate limited' : 'Scan failed';
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">${label}</p>
        <p class="text-xs text-gray-400">${escapeHtml((data && data.detail) || ('HTTP ' + res.status))}</p></div>`;
      return;
    }
    renderUsernameResult(resultEl, data);
  } catch (e) {
    // A SyntaxError here means res.json() choked on a non-JSON body (nginx/CF
    // gateway error page, plain-text 500, etc.), show a clean message instead
    // of the raw parse error.
    const msg = e instanceof SyntaxError
      ? (scope === 'full'
          ? 'Full scan timed out or failed, try Quick scope or retry.'
          : 'Scan timed out or failed, try again.')
      : `Request failed: ${escapeHtml(e.message)}`;
    resultEl.innerHTML = `<p class="text-red-400 text-sm">${msg}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = origLabel;
  }
}

function renderUsernameResult(el, data) {
  const cats = data.categories || [];
  const confBadge = (c) => c === 'high'
    ? '<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-green-500/15 text-green-400 border border-green-500/30">high</span>'
    : '<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-700 text-gray-300">medium</span>';
  const srcBadges = (sources) => (sources || []).map(s =>
    `<span class="text-[10px] px-1.5 py-0.5 rounded bg-gray-800 text-gray-400 border border-gray-700">${s === 'wmn' ? 'WMN' : 'Sherlock'}</span>`).join(' ');

  const catHtml = cats.map(cat => {
    const hits = cat.hits.map(h => {
      const isTg = /telegram/i.test(h.site);
      const pivot = isTg
        ? `<button class="username-tg-pivot text-[11px] text-amber-400 hover:text-amber-300 underline" data-handle="${escapeAttr(data.username)}">→ Telegram</button>`
        : '';
      return `<div class="flex items-center justify-between gap-3 py-1.5 border-b border-gray-800/60">
        <div class="flex items-center gap-2 min-w-0">
          <a href="${escapeAttr(h.url)}" target="_blank" rel="noopener noreferrer" class="text-sm text-gray-200 hover:text-amber-400 truncate">${escapeHtml(h.site)}</a>
          ${confBadge(h.confidence)}
        </div>
        <div class="flex items-center gap-2 flex-shrink-0">${srcBadges(h.sources)}${pivot}</div>
      </div>`;
    }).join('');
    return `<details class="bg-gray-900 border border-gray-800 rounded mb-2" open>
      <summary class="cursor-pointer px-4 py-2.5 text-sm font-bold text-gray-200 hover:text-amber-400 select-none flex items-center justify-between">
        <span>${escapeHtml(cat.name)}</span>
        <span class="text-xs font-normal text-gray-500">${cat.count} hit${cat.count === 1 ? '' : 's'}</span>
      </summary>
      <div class="px-4 pb-3">${hits}</div>
    </details>`;
  }).join('');

  const warnHtml = (data.warnings || []).map(w => `<p class="text-xs text-yellow-400/90 mb-1">⚠ ${escapeHtml(w)}</p>`).join('');

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5 mb-4">
      <div class="flex items-center justify-between flex-wrap gap-3 mb-4">
        <div class="flex items-center gap-3">
          <span class="brand-badge text-sm px-3 py-1 font-mono">${escapeHtml(data.username)}</span>
          <span class="text-xs text-gray-500">${escapeHtml(data.scope)} scan</span>
        </div>
        <div class="flex items-center gap-2">
          <button id="username-copy" class="text-xs bg-gray-800 text-gray-300 px-3 py-1.5 rounded hover:bg-gray-700 transition">Copy handle</button>
          <button id="username-csv" class="text-xs bg-gray-800 text-gray-300 px-3 py-1.5 rounded hover:bg-gray-700 transition">Export CSV</button>
        </div>
      </div>
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-4 text-center">
        <div><p class="text-2xl font-bold text-amber-300">${data.hit_count}</p><p class="text-xs text-gray-500 uppercase tracking-wide">hits</p></div>
        <div><p class="text-2xl font-bold text-green-400">${data.dual_source_count}</p><p class="text-xs text-gray-500 uppercase tracking-wide">high conf.</p></div>
        <div><p class="text-2xl font-bold text-gray-200">${data.checked_count}</p><p class="text-xs text-gray-500 uppercase tracking-wide">checked</p></div>
        <div><p class="text-2xl font-bold text-gray-200">${(data.duration_ms / 1000).toFixed(1)}s</p><p class="text-xs text-gray-500 uppercase tracking-wide">duration</p></div>
      </div>
    </div>
    ${warnHtml ? `<div class="mb-4">${warnHtml}</div>` : ''}
    ${cats.length ? catHtml : '<p class="text-sm text-gray-400">No hits found for this username.</p>'}
  `;

  const copyBtn = document.getElementById('username-copy');
  if (copyBtn) copyBtn.addEventListener('click', () => {
    navigator.clipboard.writeText(data.username).then(() => {
      copyBtn.textContent = 'Copied ✓';
      setTimeout(() => { copyBtn.textContent = 'Copy handle'; }, 1500);
    }).catch(() => {});
  });
  const csvBtn = document.getElementById('username-csv');
  if (csvBtn) csvBtn.addEventListener('click', () => exportUsernameCsv(data));
  el.querySelectorAll('.username-tg-pivot').forEach(b =>
    b.addEventListener('click', () => usernamePivotTelegram(b.dataset.handle)));
}

function exportUsernameCsv(data) {
  const rows = [['category', 'site', 'url', 'confidence', 'sources']];
  (data.categories || []).forEach(cat => cat.hits.forEach(h => {
    rows.push([cat.name, h.site, h.url || '', h.confidence, (h.sources || []).join('+')]);
  }));
  const csv = rows.map(r => r.map(f => `"${String(f).replace(/"/g, '""')}"`).join(',')).join('\r\n');
  const blob = new Blob([csv], {type: 'text/csv;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `falconeye-username-${data.username}-${data.scope}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function usernamePivotTelegram(handle) {
  const input = document.getElementById('telegram-input');
  if (input) input.value = handle;
  window.location.hash = '#telegram';
  if (input) setTimeout(() => input.focus(), 200);
}

// ============================================================================
//  Client-side PDF export (v3.9.1)
//  jsPDF is vendored at /static/lib/jspdf.umd.min.js (self-hosted, no CDN).
//  One shared builder (fePdfNew + fe* primitives) drives both report types -
//  the IP reputation report and the abuse report. Everything runs in the
//  browser; no bytes are sent to the server and nothing is written to disk
//  server-side, consistent with the app's privacy posture.
//  A4 page (210×297mm) with 18mm margins: content fits Letter width (216mm) and
//  scales to Letter height on print, so it reads cleanly on both. Prose is
//  Helvetica; technical data (IPs, hashes, headers, ports) is Courier.
// ============================================================================

// ---- Sock Puppet Generator ----

const SP_OPSEC = [
  "Create the account off your home network. Some platforms flag VPN egress, so a separate public connection is often better than a datacenter VPN IP for signup.",
  "If the persona will interact, verify with a temporary number first, then switch the account to a more permanent controlled number. Expect VoIP numbers to be blocked on signup.",
  "Match the VPN or exit region to the persona's stated location and timezone. A Toronto legend logging in from Manila egress is the classic tell.",
  "Choose the email provider to fit the persona's sophistication.",
  "Lock privacy settings to minimum exposure immediately after creation.",
  "Turn on 2FA on the controlled number.",
  "Age the account with light normal activity before operational use.",
  "Keep the DOB identical across every platform. Never reuse one persona across unrelated cases. Never mix in any of your own real data.",
];
const SP_AVATAR = {
  intro: "This dossier does not include a photo, by design. Never reuse a real person's photo for a persona: it is the fastest way to burn the puppet and it can harm the real individual. Generate a synthetic face instead, then inspect it for the usual artifacts around ears, teeth, eyes, hairlines, jewelry, and background before use, and crop or lightly edit out anything that looks off.",
  whereHeading: "Where to generate one:",
  sources: [
    "thispersondoesnotexist.com (refresh for a new StyleGAN face each load; note it does not let you steer age, gender, or ethnicity, so refresh until the face fits this persona's gender, age, and region)",
    "Generated Photos (generated.photos) for filterable synthetic faces where you need a specific age or gender",
    "Any local or hosted image model you control, if you need tight control over the face and want to avoid a shared public pool",
  ],
  match: "Match the face to the Cover: the apparent age, gender, and regional appearance should line up with this persona's stated details.",
};
const SP_STARTING_POINT = "This dossier is a generated starting point, not a finished identity. Fields are produced from locale data and an AI back-story and will not all be perfect out of the box. Serious investigators should treat it as useful scaffolding and review, adjust, add, or remove details so the persona holds together for the specific platform and investigation it is built for. Verify anything you will rely on operationally: the street, the employer, the timing, and the way the legend reads against the target community.";
const SP_TIER_NOTE = {
  A: "Full local data: name, address, and phone format are native to this country.",
  B: "Local name. Phone, timezone and currency come from offline country metadata; the street is left for you to set. The city is written by the Legend pass, or falls back to a curated city or the capital if the Legend is off.",
  C: "No local name library for this country. The name and city come from the Legend pass constrained to the country, with an offline fallback if the Legend is off.",
};
let _spLastData = null;

document.getElementById('sp-btn').addEventListener('click', generateSockpuppet);

// The country <option> list is rendered server-side into index.html, so there is
// nothing to fetch here; just set the tier note for the current selection.
function initSockpuppet() { updateSpCountryNote(); }

function updateSpCountryNote() {
  const sel = document.getElementById('sp-country');
  const note = document.getElementById('sp-country-note');
  if (!sel || !note) return;
  if (!sel.value || sel.value === 'random') { note.textContent = 'A random ISO country will be chosen.'; return; }
  const opt = sel.options[sel.selectedIndex];
  note.textContent = SP_TIER_NOTE[(opt && opt.dataset.tier) || 'A'];
}

function spCopy(btn) {
  navigator.clipboard.writeText(btn.dataset.copy || '').then(() => {
    const t = btn.textContent; btn.textContent = 'copied'; setTimeout(() => { btn.textContent = t; }, 1200);
  });
}

function spField(label, value) {
  const blank = (value === null || value === undefined || value === '');
  const v = blank ? '(to be set by the operator)' : String(value);
  return `<div class="flex items-start justify-between gap-3 py-1.5 border-b border-gray-800/60">
      <div class="min-w-0"><p class="text-xs text-gray-500 uppercase tracking-wide">${escapeHtml(label)}</p>
        <p class="text-sm text-gray-100 break-words">${escapeHtml(v)}</p></div>
      <button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-1 rounded transition shrink-0" data-copy="${escapeAttr(v)}" onclick="spCopy(this)">copy</button>
    </div>`;
}

function spTwin(label, native, roman) {
  const nv = (native === null || native === undefined || native === '') ? '' : String(native);
  const rv = (roman === null || roman === undefined || roman === '') ? '' : String(roman);
  const primary = nv || rv || '(to be set by the operator)';
  const showRoman = rv && rv !== nv;
  return `<div class="flex items-start justify-between gap-3 py-1.5 border-b border-gray-800/60">
      <div class="min-w-0">
        <p class="text-xs text-gray-500 uppercase tracking-wide">${escapeHtml(label)}</p>
        <p class="text-sm text-gray-100 break-words">${escapeHtml(primary)}</p>
        ${showRoman ? `<p class="text-xs text-gray-400 break-words">roman: ${escapeHtml(rv)}</p>` : ''}
      </div>
      <div class="flex flex-col gap-1 shrink-0">
        <button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-1 rounded transition" data-copy="${escapeAttr(primary)}" onclick="spCopy(this)">copy</button>
        ${showRoman ? `<button class="text-xs bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 px-2 py-1 rounded transition" data-copy="${escapeAttr(rv)}" onclick="spCopy(this)">roman</button>` : ''}
      </div>
    </div>`;
}

function spCard(title, rowsHtml) {
  return `<div class="bg-gray-900 border border-gray-800 rounded p-5">
      <h3 class="text-sm font-bold text-gray-300 uppercase tracking-wide mb-2">${escapeHtml(title)}</h3>${rowsHtml}</div>`;
}

function spHandles(list) {
  const chips = (list || []).map(h => `<span class="inline-flex items-center gap-1 bg-gray-950 border border-gray-800 rounded px-2 py-1">
      <span class="text-xs text-amber-300 font-mono">${escapeHtml(h)}</span>
      <button class="text-[10px] text-gray-500 hover:text-amber-300" data-copy="${escapeAttr(h)}" onclick="spCopy(this)">copy</button></span>`).join('');
  return `<p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Username suggestions</p>
      <div class="flex flex-wrap gap-2">${chips}</div>
      <p class="text-xs text-gray-500 mt-2">Suggestions. Check availability on the target platform; FalconEye does not check or reserve handles.</p>`;
}

function renderSockpuppet(el, data) {
  const cov = data.cover || {};
  const p = cov.personal || {}, a = cov.address || {}, ct = cov.contact || {}, pr = cov.professional || {}, ad = cov.additional || {}, so = cov.social || {};
  const tierLabel = { A: 'Tier A (full local data)', B: 'Tier B (local name, metadata address)', C: 'Tier C (AI name and city)' }[cov.tier] || '';

  let html = `<div class="bg-amber-400/10 border border-amber-500/40 rounded p-3 flex items-center justify-between gap-3">
      <p class="text-xs text-amber-300">${escapeHtml(data.disclaimer || 'Research persona. Fictional. Not for impersonation of any real individual.')}</p>
      <span class="text-xs text-gray-500 shrink-0">${escapeHtml(tierLabel)}</span></div>`;
  if (cov.romanization_approximate) {
    html += `<p class="text-xs text-gray-500">Romanization is an approximate offline transliteration. Enable the Legend for a natural romanization.</p>`;
  }

  html += spCard('Personal',
    spTwin('Full name', p.full_name, p.name_roman) + spField('Date of birth', p.date_of_birth) +
    spField('Age', p.age) + spField('Gender', p.gender) + spField('Nationality', p.nationality));

  html += spCard('Address',
    spTwin('Street', a.street, a.street_roman) + spTwin('City', a.city, a.city_roman) +
    spTwin('Region', a.region, a.region_roman) + spField('Postal code', a.postal_code) + spField('Country', a.country));

  html += spCard('Contact',
    spField('Primary stem', ct.username_stem) + spField('Email (placeholder)', ct.email_placeholder) +
    spField('Phone (placeholder)', ct.phone_placeholder) +
    `<div class="mt-3">${spHandles(ct.username_suggestions)}</div>`);

  html += spCard('Professional',
    spTwin('Employer', pr.employer, pr.employer_roman) + spTwin('Job title', pr.job_title, pr.job_title_roman) +
    spField('Department', pr.department) + spField('Years of experience', pr.years_experience) +
    spField('Career since', pr.career_start_year));

  html += spCard('Additional',
    spField('Timezone', ad.timezone) + spField('Currency', ad.currency) + spField('Calling code', ad.calling_code) +
    spField('Favorite color', ad.favorite_color) + spField('Vehicle', ad.vehicle));

  html += spCard('Fictional social header',
    spField('Handle', so.handle) + spField('Bio', so.bio) +
    spField('Followers', so.followers) + spField('Following', so.following) + spField('Posts', so.posts) +
    `<p class="text-xs text-gray-500 mt-2">${escapeHtml(so.note || '')}</p>`);

  if (cov.financial) {
    const fi = cov.financial;
    html += spCard('Financial filler (test-only)',
      spField('Card number', fi.card_number) + spField('Provider', fi.provider) +
      spField('Expiry', fi.expiry) + spField('IBAN', fi.iban) +
      `<p class="text-xs text-red-300/80 mt-2">${escapeHtml(fi.note || '')}</p>`);
  }

  const lg = data.legend || {};
  if (lg.available && lg.content) {
    const c = lg.content;
    const para = (label, val) => val ? `<div class="mb-2"><p class="text-xs text-gray-500 uppercase">${escapeHtml(label)}</p><p class="text-sm text-gray-200">${escapeHtml(val)}</p></div>` : '';
    html += spCard('Legend (back-story)',
      para('Occupation context', c.occupation_context) + para('Education', c.education) +
      para('Hobbies and interests', c.hobbies) + para('Life history', c.life_history) +
      para('Writing voice', c.writing_voice) + `<p class="text-xs text-gray-500 mt-1">${escapeHtml(c._source_note || '')}</p>`);
  } else {
    html += spCard('Legend (back-story)', `<p class="text-sm text-gray-400">${escapeHtml(lg.message || 'Legend not generated. The Cover above is complete.')}</p>`);
  }

  html += spCard('Avatar',
    `<p class="text-sm text-gray-300">${escapeHtml(SP_AVATAR.intro)}</p>` +
    `<p class="text-sm text-gray-400 mt-2">${escapeHtml(SP_AVATAR.whereHeading)}</p>` +
    `<ul class="list-disc pl-5 space-y-1 text-sm text-gray-300 mt-1">${SP_AVATAR.sources.map(s => `<li>${escapeHtml(s)}</li>`).join('')}</ul>` +
    `<p class="text-sm text-gray-300 mt-2">${escapeHtml(SP_AVATAR.match)}</p>`);
  html += spCard('Operator OPSEC checklist',
    `<ul class="list-disc pl-5 space-y-1.5 text-sm text-gray-300">${SP_OPSEC.map(i => `<li>${escapeHtml(i)}</li>`).join('')}</ul>`);
  html += `<div class="flex justify-end"><button onclick="downloadSockpuppetPdf()" class="bg-gray-800 hover:bg-amber-400 hover:text-gray-950 text-amber-300 font-bold px-4 py-2 rounded text-sm transition">Download dossier PDF</button></div>`;
  el.innerHTML = html;
}

async function generateSockpuppet() {
  const el = document.getElementById('sp-result');
  const body = {
    gender: document.getElementById('sp-gender').value,
    country: document.getElementById('sp-country').value || 'random',
    include_financial: document.getElementById('sp-financial').checked,
    include_legend: document.getElementById('sp-legend').checked,
  };
  const ageVal = document.getElementById('sp-age').value.trim();
  if (ageVal) body.age = parseInt(ageVal, 10);
  el.classList.remove('hidden');
  el.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Building persona...</p>';
  try {
    const res = await fetch('/api/sockpuppet/generate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await res.json();
    if (!res.ok) { el.innerHTML = `<p class="text-red-400 text-sm">${escapeHtml(data.detail || 'Generation failed')}</p>`; return; }
    _spLastData = data;
    renderSockpuppet(el, data);
  } catch (e) {
    el.innerHTML = `<p class="text-red-400 text-sm">Request failed: ${escapeHtml(e.message)}</p>`;
  }
}

function downloadSockpuppetPdf() {
  if (!_spLastData) return;
  if (!fePdfReady()) { alert('PDF library not loaded.'); return; }
  const cov = _spLastData.cover || {};
  const p = cov.personal || {}, a = cov.address || {}, ct = cov.contact || {}, pr = cov.professional || {}, ad = cov.additional || {}, so = cov.social || {};
  const st = fePdfNew();
  feBrandHeader(st, 'FalconEye Sock Puppet Dossier', [
    _spLastData.disclaimer || 'Research persona. Fictional. Not for impersonation of any real individual.',
    'Generated ' + fePdfUtcStamp(),
  ]);
  feText(st, SP_STARTING_POINT, { size: 9, color: FE_PDF.muted });
  // Roman twins so no field renders blank in the Latin-1 PDF.
  feHeading(st, 'Personal');
  feKeyVal(st, 'Full name', p.name_roman || p.full_name);
  feKeyVal(st, 'Date of birth', p.date_of_birth);
  feKeyVal(st, 'Age', String(p.age));
  feKeyVal(st, 'Gender', p.gender);
  feKeyVal(st, 'Nationality', p.nationality);
  feHeading(st, 'Address');
  feKeyVal(st, 'Street', a.street_roman || a.street);
  feKeyVal(st, 'City', a.city_roman || a.city);
  feKeyVal(st, 'Region', a.region_roman || a.region);
  feKeyVal(st, 'Postal code', a.postal_code);
  feKeyVal(st, 'Country', a.country);
  feHeading(st, 'Contact');
  feKeyVal(st, 'Primary stem', ct.username_stem);
  feKeyVal(st, 'Email placeholder', ct.email_placeholder);
  feKeyVal(st, 'Phone placeholder', ct.phone_placeholder);
  feText(st, 'Username suggestions: ' + (ct.username_suggestions || []).join(', '), { size: 9.5 });
  feHeading(st, 'Professional');
  feKeyVal(st, 'Employer', pr.employer_roman || pr.employer);
  feKeyVal(st, 'Job title', pr.job_title_roman || pr.job_title);
  feKeyVal(st, 'Department', pr.department);
  feKeyVal(st, 'Years of experience', String(pr.years_experience));
  feKeyVal(st, 'Career since', String(pr.career_start_year));
  feHeading(st, 'Additional');
  feKeyVal(st, 'Timezone', ad.timezone);
  feKeyVal(st, 'Currency', ad.currency);
  feKeyVal(st, 'Calling code', ad.calling_code);
  feKeyVal(st, 'Favorite color', ad.favorite_color);
  feKeyVal(st, 'Vehicle', ad.vehicle);
  feHeading(st, 'Fictional social header');
  feKeyVal(st, 'Handle', so.handle);
  feKeyVal(st, 'Bio', so.bio);
  feKeyVal(st, 'Followers / Following / Posts', so.followers + ' / ' + so.following + ' / ' + so.posts);
  if (cov.financial) {
    const fi = cov.financial;
    feHeading(st, 'Financial filler (test-only)');
    feKeyVal(st, 'Card number', fi.card_number);
    feKeyVal(st, 'Provider', fi.provider);
    feKeyVal(st, 'Expiry', fi.expiry);
    feKeyVal(st, 'IBAN', fi.iban);
    feText(st, fi.note, { size: 8.5, color: FE_PDF.muted });
  }
  const lg = _spLastData.legend || {};
  feHeading(st, 'Legend (back-story)');
  if (lg.available && lg.content) {
    const c = lg.content;
    const row = (label, val) => { if (val) { feText(st, label, { size: 9, style: 'bold', color: FE_PDF.muted }); feText(st, val, { size: 10 }); } };
    row('Occupation context', c.occupation_context);
    row('Education', c.education);
    row('Hobbies and interests', c.hobbies);
    row('Life history', c.life_history);
    row('Writing voice', c.writing_voice);
  } else {
    feText(st, lg.message || 'Legend not generated. The Cover is complete.', { size: 10, color: FE_PDF.muted });
  }
  feHeading(st, 'Avatar');
  feText(st, SP_AVATAR.intro, { size: 10 });
  feText(st, SP_AVATAR.whereHeading, { size: 10 });
  SP_AVATAR.sources.forEach(s => feText(st, '- ' + s, { size: 9.5 }));
  feText(st, SP_AVATAR.match, { size: 10 });
  feHeading(st, 'Operator OPSEC checklist');
  SP_OPSEC.forEach(item => feText(st, '- ' + item, { size: 9.5 }));
  feFooterAll(st, ['FalconEye Sock Puppet Generator', 'Fictional research persona. Not for impersonation.']);
  st.doc.save('falconeye-sockpuppet-' + (feSanitizeName(p.name_roman || 'persona') || 'persona') + '-' + fePdfDate() + '.pdf');
}


const FE_PDF = {
  M: 18,
  SANS: 'helvetica',
  MONO: 'courier',
  ink:   [33, 37, 41],      // near-black body text
  muted: [107, 114, 128],   // gray labels / captions
  amber: [176, 116, 12],    // brand amber, darkened for paper
  red:   [185, 28, 28],
  green: [21, 128, 61],
  rule:  [209, 213, 219],   // light hairlines
  fill:  [243, 244, 246],   // table header fill
};

function _c(doc, rgb) { doc.setTextColor(rgb[0], rgb[1], rgb[2]); }
function feLh(size) { return size * 0.5; }   // line pitch (mm) for a given pt size

// jsPDF's built-in fonts (Helvetica/Courier) are Latin-1 only, so common
// Unicode punctuation (em dash, ellipsis, curly quotes, arrows) would render as
// blank gaps. Map those to ASCII equivalents and drop anything else outside the
// printable Latin-1 range. Wired into doc.text (see fePdfNew) so it covers every
// string the report writers emit.
function feSan(s) {
  if (Array.isArray(s)) return s.map(feSan);
  if (s == null) return s;
  return String(s)
    .replace(/[\u2014\u2013]/g, '-')
    .replace(/…/g, '...')
    .replace(/[‘’‛]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/→/g, '->')
    .replace(/≥/g, '>=').replace(/≤/g, '<=')
    .replace(/[^\t\n\r\x20-\x7E\xA0-\xFF]/g, '');
}

function fePdfReady() { return !!(window.jspdf && window.jspdf.jsPDF); }

function fePdfNew() {
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ unit: 'mm', format: 'a4', compress: true });
  // Route every string through the Latin-1 sanitizer so no glyph renders blank.
  const _text = doc.text.bind(doc);
  doc.text = function (txt, x, y, opts) { return _text(feSan(txt), x, y, opts); };
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const M = FE_PDF.M;
  return {
    doc, pageW, pageH, M,
    contentW: pageW - 2 * M,
    bottom: pageH - M - 8,   // reserve space above the footer
    y: M,
  };
}

function feEnsure(st, h) {
  if (st.y + h > st.bottom) { st.doc.addPage(); st.y = st.M; }
}

function feRule(st, gap) {
  gap = (gap == null) ? 3 : gap;
  st.doc.setDrawColor(FE_PDF.rule[0], FE_PDF.rule[1], FE_PDF.rule[2]);
  st.doc.setLineWidth(0.2);
  st.doc.line(st.M, st.y, st.M + st.contentW, st.y);
  st.y += gap;
}

// Wrapping text writer. Preserves explicit newlines, wraps each line to width,
// and page-breaks per line so nothing is ever cut mid-line.
function feText(st, text, opts) {
  opts = opts || {};
  const doc = st.doc;
  const size = opts.size || 10;
  const font = opts.mono ? FE_PDF.MONO : FE_PDF.SANS;
  const style = opts.style || 'normal';
  const color = opts.color || FE_PDF.ink;
  const lh = opts.lineHeight || feLh(size);
  const indent = opts.indent || 0;
  const maxW = (opts.maxW || st.contentW) - indent;
  doc.setFont(font, style);
  doc.setFontSize(size);
  _c(doc, color);
  const raw = (text == null) ? '' : String(text);
  const paras = raw.split('\n');
  for (const para of paras) {
    const lines = para.length ? doc.splitTextToSize(para, maxW) : [''];
    for (const line of lines) {
      feEnsure(st, lh);
      doc.text(line, st.M + indent, st.y + lh - 1.4);
      st.y += lh;
    }
  }
  if (opts.gapAfter != null) st.y += opts.gapAfter;
}

// Section heading with an underline rule. Keeps the heading with the first line
// of following content (won't orphan at a page bottom).
function feHeading(st, text) {
  st.y += 2.5;
  feEnsure(st, 16);
  feText(st, text, { size: 11, style: 'bold', color: FE_PDF.amber });
  feRule(st, 3);
}

// Label + value on one row; value wraps under itself and may be monospace.
function feKeyVal(st, label, value, opts) {
  opts = opts || {};
  const doc = st.doc;
  const size = 9.5;
  const lh = feLh(size) + 0.6;
  feEnsure(st, lh);
  doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(size); _c(doc, FE_PDF.muted);
  const labelText = label + ':  ';
  const baseY = st.y + lh - 1.4;
  doc.text(labelText, st.M, baseY);
  const lw = doc.getTextWidth(labelText);
  doc.setFont(opts.mono ? FE_PDF.MONO : FE_PDF.SANS, 'normal'); _c(doc, FE_PDF.ink);
  const valMaxW = st.contentW - lw;
  const vlines = doc.splitTextToSize(String(value == null ? '-' : value), valMaxW);
  doc.text(vlines[0] || '', st.M + lw, baseY);
  st.y += lh;
  for (let i = 1; i < vlines.length; i++) {
    feEnsure(st, lh);
    doc.setFont(opts.mono ? FE_PDF.MONO : FE_PDF.SANS, 'normal'); _c(doc, FE_PDF.ink);
    doc.text(vlines[i], st.M + lw, st.y + lh - 1.4);
    st.y += lh;
  }
}

function feBrandHeader(st, title, subtitleLines) {
  const doc = st.doc;
  feEnsure(st, 10);
  doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(17); _c(doc, FE_PDF.amber);
  doc.text('FalconEye', st.M, st.y + 5);
  doc.setFont(FE_PDF.SANS, 'normal'); doc.setFontSize(8.5); _c(doc, FE_PDF.muted);
  const tag = (FE_CONFIG.siteOrigin || 'FalconEye').replace(/^https?:\/\//, '');
  doc.text(tag, st.M + st.contentW - doc.getTextWidth(tag), st.y + 5);
  st.y += 9;
  feRule(st, 4);
  feText(st, title, { size: 13, style: 'bold', color: FE_PDF.ink, gapAfter: 0.5 });
  for (const line of (subtitleLines || [])) {
    feText(st, line, { size: 9, color: FE_PDF.muted });
  }
  st.y += 3;
}

function feVerdictBanner(st, verdict, reasoning) {
  const rgb = { MALICIOUS: FE_PDF.red, SUSPICIOUS: FE_PDF.amber, CLEAN: FE_PDF.green, INCOMPLETE: FE_PDF.muted }[verdict] || FE_PDF.muted;
  const doc = st.doc;
  feEnsure(st, 13);
  doc.setFillColor(rgb[0], rgb[1], rgb[2]);
  doc.rect(st.M, st.y, 1.8, 9, 'F');
  doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(15); _c(doc, rgb);
  doc.text(String(verdict || 'UNKNOWN'), st.M + 4, st.y + 7);
  st.y += 11;
  if (reasoning) feText(st, String(reasoning), { size: 10, color: FE_PDF.ink, gapAfter: 1 });
}

// Simple paginated table. cols: [{title, width(mm), mono}]. rows: array of arrays.
// opts.size sets the font size of the cells and the header (default 9 and 8.5);
// the line height follows it. Column widths are the caller's, or feFitColumns'.
function feTable(st, cols, rows, opts) {
  const doc = st.doc;
  // A cell may be an array: one value per line, each kept whole.
  rows = rows.map(r => r.map(v => Array.isArray(v) ? (v.length ? v.join('\n') : '-') : v));
  if (cols.some(c => c.width == null)) {
    const fit = feFitColumns(st, cols, rows, opts);
    cols = fit.cols;
    opts = Object.assign({}, opts, { size: fit.size });
  }
  const size = (opts && opts.size) || 9;
  const headSize = Math.min(8.5, size);
  const lineH = size * 4.4 / 9;
  const headH = 6;
  const drawHeader = () => {
    feEnsure(st, headH + 6);
    doc.setFillColor(FE_PDF.fill[0], FE_PDF.fill[1], FE_PDF.fill[2]);
    doc.rect(st.M, st.y, st.contentW, headH, 'F');
    doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(headSize); _c(doc, FE_PDF.muted);
    let x = st.M + 1.5;
    for (const c of cols) { doc.text(c.title, x, st.y + 4); x += c.width; }
    st.y += headH;
  };
  drawHeader();
  for (const r of rows) {
    const cellLines = cols.map((c, i) => {
      doc.setFont(c.mono ? FE_PDF.MONO : FE_PDF.SANS, 'normal'); doc.setFontSize(size);
      return doc.splitTextToSize(String(r[i] == null ? '' : r[i]), c.width - 3);
    });
    const nLines = Math.max(1, ...cellLines.map(l => l.length));
    const h = Math.max(headH, nLines * lineH + 1.6);
    if (st.y + h > st.bottom) { doc.addPage(); st.y = st.M; drawHeader(); }
    let x = st.M + 1.5;
    for (let i = 0; i < cols.length; i++) {
      const c = cols[i];
      doc.setFont(c.mono ? FE_PDF.MONO : FE_PDF.SANS, 'normal'); doc.setFontSize(size); _c(doc, FE_PDF.ink);
      let yy = st.y + 4;
      for (const ln of cellLines[i]) { doc.text(ln, x, yy); yy += lineH; }
      x += c.width;
    }
    doc.setDrawColor(FE_PDF.rule[0], FE_PDF.rule[1], FE_PDF.rule[2]); doc.setLineWidth(0.15);
    doc.line(st.M, st.y + h, st.M + st.contentW, st.y + h);
    st.y += h;
  }
  st.y += 2;
}

/* Column widths from the content, so no value breaks in the middle (v3.42.2,
 * every jsPDF table since v3.42.3: feTable calls this whenever a column has
 * no fixed width).
 *
 * Each column has a kind:
 *   nowrap  every line of a cell stays whole (an address, "AS16276", "140.6 ms",
 *           a date, a hash); an array cell puts one value on each line
 *   words   cells wrap only at spaces, so the column is at least its longest
 *           word; a URL or a dotted hostname inside may wrap (feBreakable)
 *   any     cells may wrap anywhere (a long hostname); at least `min` mm
 * The header title is never split either. Space left over goes to the words
 * and any columns, up to their longest line, then to the last column. When the
 * minimums do not fit the content width at the given size, the size steps down
 * by 0.5 pt to 6 pt; below that the columns are scaled to fit (a value may then
 * break, which only a cell over about 50 mm of unbroken text can cause).
 * Returns { cols (with width), size }. */
const FE_FIT_PAD = 3.6;
/* May this token wrap anywhere? A URL or a dotted hostname may; an IP address,
 * a prefix and every other word may not. Same rule as breakable_token in
 * app/pdf/report.py. */
function feBreakable(tok) {
  const t = String(tok).replace(/^[()[\]{},;:'"]+|[()[\]{},;:'"]+$/g, '');
  if (!t) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(t)) return false;
  if (/^[0-9a-fA-F:]+(\.\d{1,3}){0,3}(\/\d{1,3})?$/.test(t) && t.includes(':')) return false;
  if (t.includes('://') || t.includes('/')) return true;
  return t.includes('.') && /[A-Za-z]/.test(t) && t.length > 12;
}   // feTable wraps at width - 3; 0.6 mm more absorbs rounding
function feFitColumns(st, cols, rows, opts) {
  const doc = st.doc;
  let size = (opts && opts.size) || 9;
  const minSize = 6;
  const measure = (text, c, sz) => {
    doc.setFont(c.mono ? FE_PDF.MONO : FE_PDF.SANS, 'normal'); doc.setFontSize(sz);
    return doc.getTextWidth(text);
  };
  const plan = sz => cols.map((c, i) => {
    doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(Math.min(8.5, sz));
    const head = doc.getTextWidth(c.title) + FE_FIT_PAD;
    let natural = head, longestWord = head;
    for (const r of rows) {
      for (const v of String(r[i] == null ? '' : r[i]).split('\n')) {
        natural = Math.max(natural, measure(v, c, sz) + FE_FIT_PAD);
        if (c.kind === 'words') {
          for (const w of v.split(/\s+/)) {
            if (w && !feBreakable(w)) longestWord = Math.max(longestWord, measure(w, c, sz) + FE_FIT_PAD);
          }
        }
      }
    }
    const min = c.kind === 'nowrap' ? natural
      : c.kind === 'words' ? longestWord
      : Math.min(natural, Math.max(head, c.min || 18));
    return { min, natural };
  });
  let p = plan(size);
  while (p.reduce((a, x) => a + x.min, 0) > st.contentW && size > minSize) {
    size = Math.max(minSize, size - 0.5);
    p = plan(size);
  }
  let widths = p.map(x => x.min);
  const total = widths.reduce((a, w) => a + w, 0);
  if (total > st.contentW) {
    widths = widths.map(w => w * st.contentW / total);
  } else {
    let spare = st.contentW - total;
    // Two rounds: every flexible column up to a comfortable 40 mm (or its
    // natural width) first, so one long free-text column cannot starve the
    // others; then what is left, in proportion. Same as fit_widths on the server.
    for (const cap of [n => Math.min(n, 40), n => n]) {
      const want = p.map((x, i) => cols[i].kind === 'nowrap' ? 0 : Math.max(0, cap(x.natural) - widths[i]));
      const wanted = want.reduce((a, w) => a + w, 0);
      if (wanted > 0 && spare > 0) {
        const share = Math.min(1, spare / wanted);
        widths = widths.map((w, i) => w + want[i] * share);
        spare -= wanted * share;
      }
    }
    widths[widths.length - 1] += spare;
  }
  return { cols: cols.map((c, i) => ({ ...c, width: widths[i] })), size };
}

// Footer stamped on every page after the body is fully laid out.
function feFooterAll(st, footerLines) {
  const doc = st.doc;
  const total = doc.getNumberOfPages();
  for (let p = 1; p <= total; p++) {
    doc.setPage(p);
    const fy = st.pageH - st.M + 3;
    doc.setDrawColor(FE_PDF.rule[0], FE_PDF.rule[1], FE_PDF.rule[2]); doc.setLineWidth(0.2);
    doc.line(st.M, fy - 4, st.M + st.contentW, fy - 4);
    doc.setFont(FE_PDF.SANS, 'normal'); doc.setFontSize(7.5); _c(doc, FE_PDF.muted);
    if (footerLines[0]) doc.text(footerLines[0], st.M, fy);
    if (footerLines[1]) doc.text(footerLines[1], st.M, fy + 3.2);
    const pg = 'Page ' + p + ' of ' + total;
    doc.text(pg, st.M + st.contentW - doc.getTextWidth(pg), fy);
  }
}

// Faint diagonal watermark on every page, stamped after the body is laid out
// (same timing as feFooterAll). Used by the Attack Surface report to carry the
// domain, and in operator mode the engagement reference, across every page.
function feWatermark(st, text) {
  const doc = st.doc;
  const total = doc.getNumberOfPages();
  for (let p = 1; p <= total; p++) {
    doc.setPage(p);
    doc.setFont(FE_PDF.SANS, 'bold');
    doc.setFontSize(44);
    doc.setTextColor(232, 227, 216);
    doc.text(String(text || ''), st.pageW / 2, st.pageH / 2, { align: 'center', angle: 26 });
  }
}

// --- filename + timestamp helpers ---
function fePad2(n) { return String(n).padStart(2, '0'); }
function fePdfDate() {
  const d = new Date();
  return d.getUTCFullYear() + '-' + fePad2(d.getUTCMonth() + 1) + '-' + fePad2(d.getUTCDate());
}
function fePdfUtcStamp() {
  const d = new Date();
  return d.getUTCFullYear() + '-' + fePad2(d.getUTCMonth() + 1) + '-' + fePad2(d.getUTCDate()) +
    ' ' + fePad2(d.getUTCHours()) + ':' + fePad2(d.getUTCMinutes()) + ':' + fePad2(d.getUTCSeconds()) + ' UTC';
}
function feSanitizeName(s) {
  return String(s == null ? '' : s)
    .replace(/\./g, '-')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 80) || 'report';
}

// --- per-source state → human label + colour (mirrors the on-screen sub-cards) ---
function feSourceState(s) {
  if (!s) return { txt: 'not queried', rgb: FE_PDF.muted };
  const map = {
    ok:         { txt: 'ok', rgb: FE_PDF.green },
    not_found:  { txt: 'no records', rgb: FE_PDF.muted },
    no_key:     { txt: 'no API key configured', rgb: FE_PDF.muted },
    quota:      { txt: 'quota reached', rgb: FE_PDF.amber },
    no_credits: { txt: 'monthly credits exhausted', rgb: FE_PDF.muted },
    disabled:   { txt: 'not enabled on this instance', rgb: FE_PDF.muted },
    error:      { txt: (s.error || 'error'), rgb: FE_PDF.red },
  };
  return map[s.state] || { txt: (s.state || 'unknown'), rgb: FE_PDF.muted };
}

function feSourceHead(st, name, s) {
  const stt = feSourceState(s);
  const doc = st.doc;
  feEnsure(st, 11);
  doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(10); _c(doc, FE_PDF.ink);
  const baseY = st.y + 4;
  doc.text(name, st.M, baseY);
  const nw = doc.getTextWidth(name);
  doc.setFont(FE_PDF.SANS, 'normal'); doc.setFontSize(8.5); _c(doc, stt.rgb);
  doc.text('- ' + stt.txt, st.M + nw + 2, baseY);
  st.y += 5.5;
}

function feListShort(arr, n) {
  if (!arr || !arr.length) return '';
  const shown = arr.slice(0, n).join(', ');
  return arr.length > n ? shown + ', … (+' + (arr.length - n) + ' more)' : shown;
}

// --- IP report per-source blocks ---
function feIpAbuseIpdb(st, s) {
  feSourceHead(st, 'AbuseIPDB', s);
  if (s && s.state === 'ok') {
    const d = s.data || {};
    feKeyVal(st, 'Abuse confidence', (d.confidence != null ? d.confidence + '%' : '-'));
    feKeyVal(st, 'Reports', (d.total_reports != null ? d.total_reports : '-') +
      (d.distinct_users != null ? '  (' + d.distinct_users + ' distinct reporters)' : ''));
    if (d.usage_type) feKeyVal(st, 'Usage type', d.usage_type);
    if (d.isp) feKeyVal(st, 'ISP', d.isp);
    if (d.categories && d.categories.length) feKeyVal(st, 'Categories', d.categories.join(', '));
    if (d.last_reported) feKeyVal(st, 'Last reported', d.last_reported, { mono: true });
  }
  st.y += 2;
}
function feIpVirusTotal(st, s) {
  feSourceHead(st, 'VirusTotal', s);
  if (s && s.state === 'ok') {
    const d = s.data || {};
    feKeyVal(st, 'Detections', (d.malicious || 0) + ' malicious / ' + (d.suspicious || 0) +
      ' suspicious of ' + (d.total_engines != null ? d.total_engines : '-') + ' engines');
    if (d.flagged_vendors && d.flagged_vendors.length) feKeyVal(st, 'Flagged by', feListShort(d.flagged_vendors, 12));
    if (d.as_owner) feKeyVal(st, 'AS owner', d.as_owner);
  }
  st.y += 2;
}
function feIpOtx(st, s) {
  feSourceHead(st, 'AlienVault OTX', s);
  if (s && s.state === 'ok') {
    const d = s.data || {};
    feKeyVal(st, 'Pulses', (d.pulse_count != null ? d.pulse_count : 0));
    if (d.pulse_names && d.pulse_names.length) feKeyVal(st, 'Pulse names', feListShort(d.pulse_names, 4));
    if (d.malware_families && d.malware_families.length) feKeyVal(st, 'Malware families', d.malware_families.join(', '));
    if (d.tags && d.tags.length) feKeyVal(st, 'Tags', feListShort(d.tags, 12));
  }
  st.y += 2;
}
function feIpCensys(st, s) {
  feSourceHead(st, 'Censys (enrichment, not part of the verdict)', s);
  if (s && s.state === 'ok') {
    const d = s.data || {};
    const nports = (d.ports || []).length;
    feKeyVal(st, 'Services', nports + ' open port' + (nports === 1 ? '' : 's') + ' (see Open ports)');
    if (d.os) feKeyVal(st, 'OS', d.os);
    if (d.asn) feKeyVal(st, 'ASN', 'AS' + d.asn + (d.asn_name ? '  ' + d.asn_name : ''));
    if (d.asn_country) feKeyVal(st, 'ASN country', d.asn_country);
    if (d.last_updated) feKeyVal(st, 'Last updated', d.last_updated, { mono: true });
  }
  st.y += 2;
}
function feIpThreatFox(st, s) {
  feSourceHead(st, 'ThreatFox', s);
  if (s && s.state === 'ok') {
    const d = s.data || {};
    const iocs = d.iocs || [];
    feKeyVal(st, 'IOC matches', iocs.length);
    iocs.slice(0, 6).forEach((i, idx) => {
      feKeyVal(st, 'IOC ' + (idx + 1), [i.malware, i.threat_type, (i.confidence != null ? i.confidence + '% conf' : '')]
        .filter(Boolean).join(' · '));
    });
  } else if (s && s.state === 'not_found') {
    feText(st, 'No IOC match in ThreatFox.', { size: 9, color: FE_PDF.muted });
  }
  st.y += 2;
}
function feIpGreyNoise(st, gn) {
  const doc = st.doc;
  feEnsure(st, 11);
  doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(10); _c(doc, FE_PDF.ink);
  doc.text('GreyNoise', st.M, st.y + 4);
  st.y += 5.5;
  if (!gn || (gn.message === undefined && !gn.classification)) {
    feText(st, 'Not queried / no data.', { size: 9, color: FE_PDF.muted });
  } else if (gn.message && gn.message.includes('not observed')) {
    feText(st, 'Not observed scanning the internet or in the RIOT (known-benign) dataset.', { size: 9, color: FE_PDF.muted });
  } else {
    feKeyVal(st, 'Classification', (gn.classification || 'unknown'));
    if (gn.name && gn.name !== 'unknown') feKeyVal(st, 'Actor', gn.name);
    const tags = [];
    if (gn.noise) tags.push('scanning the internet');
    if (gn.riot) tags.push('known-benign service (RIOT)');
    if (tags.length) feKeyVal(st, 'Signals', tags.join(' · '));
    if (gn.last_seen) feKeyVal(st, 'Last seen', gn.last_seen, { mono: true });
  }
  st.y += 2;
}
function feIpUrlhaus(st, uh) {
  const doc = st.doc;
  feEnsure(st, 11);
  doc.setFont(FE_PDF.SANS, 'bold'); doc.setFontSize(10); _c(doc, FE_PDF.ink);
  doc.text('URLhaus', st.M, st.y + 4);
  st.y += 5.5;
  if (!uh || uh.query_status !== 'ok') {
    feText(st, 'No URLhaus records for this host.', { size: 9, color: FE_PDF.muted });
  } else {
    const urls = uh.urls || [];
    feKeyVal(st, 'Malicious URLs', (uh.url_count || urls.length));
    if (uh.firstseen) feKeyVal(st, 'First seen', uh.firstseen, { mono: true });
    const bl = uh.blacklists || {};
    if (Object.keys(bl).length) feKeyVal(st, 'Blacklists', Object.entries(bl).map(([k, v]) => k + ': ' + v).join(' · '));
    urls.slice(0, 5).forEach((u) => feKeyVal(st, (u.url_status || 'unknown').toUpperCase(), u.url, { mono: true }));
  }
  st.y += 2;
}

function feIpPortsTable(st, ports, shodan) {
  const rows = (ports && ports.ports) || [];
  if (!rows.length) {
    const consulted = (ports && ports.consulted && ports.consulted.length)
      ? ports.consulted.join(', ') : 'Shodan InternetDB, Censys';
    feText(st, 'No open ports observed (consulted: ' + consulted + ').', { size: 9.5, color: FE_PDF.muted });
    return;
  }
  const sorted = rows.slice().sort((a, b) => (a.port || 0) - (b.port || 0));
  feTable(st,
    [{ title: 'PORT', kind: 'nowrap', mono: true }, { title: 'SERVICE', kind: 'words' }, { title: 'SOURCE(S)', kind: 'words' }],
    sorted.map(p => [String(p.port != null ? p.port : '-'), (p.service || '-'), (p.sources || []).join(', ')]));
}

function fePdfSourcesQueried(data) {
  const names = { abuseipdb: 'AbuseIPDB', virustotal: 'VirusTotal', otx: 'AlienVault OTX', threatfox: 'ThreatFox', censys: 'Censys' };
  const rep = (data.reputation || {}).sources || {};
  const list = [];
  // A source switched off was never asked, so it does not belong on a list of
  // what this report queried.
  for (const k of Object.keys(names)) if (rep[k] && rep[k].state !== 'disabled') list.push(names[k]);
  // GreyNoise and URLhaus are only asked when this instance has their key.
  if (data.greynoise) list.push('GreyNoise');
  if (data.urlhaus) list.push('URLhaus');
  list.push('Shodan InternetDB', 'RIPEstat');
  return list.join(', ');
}

function downloadIpReportPdf(data) {
  try {
    if (!fePdfReady()) { alert('PDF library did not load, reload the page and try again.'); return; }
    const st = fePdfNew();
    const rep = (data && data.reputation) || {};
    const rs = (data && data.ripestat) || {};
    const ip = (data && data.ip) || 'unknown';
    const stamp = fePdfUtcStamp();

    feBrandHeader(st, 'IP Reputation Report, ' + ip, [
      'Generated ' + stamp,
      'OSINT intelligence summary, aggregated third-party signals, provided as-is.',
    ]);

    if (rep.verdict) { feVerdictBanner(st, rep.verdict.verdict, rep.verdict.reasoning); st.y += 1; }

    feHeading(st, 'Network');
    feKeyVal(st, 'IP address', ip, { mono: true });
    if (rs.asn) feKeyVal(st, 'ASN', 'AS' + rs.asn);
    if (rs.asn_holder) feKeyVal(st, 'Network', rs.asn_holder);
    if (rs.prefix) feKeyVal(st, 'Prefix', rs.prefix, { mono: true });
    const ptr = (data.reverse_dns || []);
    feKeyVal(st, 'Reverse DNS', ptr.length ? ptr.join(', ') : 'none', { mono: true });

    if (rep.geo && rep.geo.countries && Object.keys(rep.geo.countries).length) {
      feHeading(st, 'Geolocation consensus');
      if (rep.geo.agreement) {
        feText(st, 'Sources agree on: ' + Object.keys(rep.geo.countries).join(', '), { size: 10 });
      } else {
        feText(st, 'Sources disagree on the country. Geolocation is an estimate; single-source country claims are often wrong.', { size: 10, gapAfter: 1 });
        for (const [code, labels] of Object.entries(rep.geo.countries)) {
          feKeyVal(st, code, (labels || []).join(', '));
        }
      }
      if (rep.geo.is_hosting_asn) feText(st, 'Note: hosting/VPS/cloud ASN, geolocation is least reliable here.', { size: 8.5, color: FE_PDF.muted, gapAfter: 1 });
    }

    feHeading(st, 'Sources');
    const S = rep.sources || {};
    feIpAbuseIpdb(st, S.abuseipdb);
    feIpVirusTotal(st, S.virustotal);
    feIpOtx(st, S.otx);
    feIpThreatFox(st, S.threatfox);
    feIpGreyNoise(st, data.greynoise);
    feIpUrlhaus(st, data.urlhaus);
    if (S.censys && S.censys.state !== 'disabled') feIpCensys(st, S.censys);

    feHeading(st, 'Open ports');
    feIpPortsTable(st, rep.ports, data.shodan);

    feFooterAll(st, [
      'Generated by FalconEye · ' + (FE_CONFIG.siteOrigin || 'FalconEye').replace(/^https?:\/\//, '') + ' · ' + stamp,
      'Data sources queried: ' + fePdfSourcesQueried(data),
    ]);

    st.doc.save('falconeye-ip-report-' + feSanitizeName(ip) + '-' + fePdfDate() + '.pdf');
  } catch (e) {
    console.error('IP report PDF failed:', e);
    alert('Could not generate the PDF: ' + e.message);
  }
}

// Render the composed abuse letter: prose proportional, the Evidence block
// monospace (IPs, headers, hashes). Falls back to whole-body proportional if
// the template markers are absent.
function feAbuseBody(st, body) {
  body = String(body || '');
  const evIdx = body.search(/^\s*Evidence:\s*$/m);
  if (evIdx < 0) { feText(st, body, { size: 9.5 }); return; }
  const after = body.slice(evIdx);
  const endMatch = after.match(/\n\s*\n(I am reporting this in good faith|Regards,)/);
  const evEnd = endMatch ? (evIdx + endMatch.index) : body.length;
  const preText = body.slice(0, evIdx).replace(/\s+$/, '');
  const evBlock = body.slice(evIdx, evEnd).replace(/^\s*Evidence:\s*\n?/, '').trim();
  const postText = body.slice(evEnd).replace(/^\s+/, '');
  if (preText) feText(st, preText, { size: 9.5, gapAfter: 1.5 });
  feText(st, 'Evidence:', { size: 9.5, style: 'bold', gapAfter: 0.5 });
  feText(st, evBlock, { size: 8.5, mono: true, gapAfter: 1.5 });
  if (postText) feText(st, postText, { size: 9.5 });
}

function downloadAbusePdf(composed, info) {
  try {
    if (!fePdfReady()) { alert('PDF library did not load, reload the page and try again.'); return; }
    if (!composed) { alert('Compose the report first (click Preview Report).'); return; }
    const st = fePdfNew();
    const target = (info && info.target) || 'target';
    const stamp = fePdfUtcStamp();

    feBrandHeader(st, 'Abuse Report', [
      'Target: ' + target,
      'Generated ' + stamp,
    ]);

    feHeading(st, 'Subject');
    feText(st, composed.subject || '(no subject)', { size: 10, style: 'bold', gapAfter: 1 });

    feHeading(st, 'Report');
    feAbuseBody(st, composed.body_text || '');

    if (composed.warnings && composed.warnings.length) {
      st.y += 1;
      feText(st, 'Notes: ' + composed.warnings.join('; '), { size: 8.5, color: FE_PDF.amber });
    }

    feFooterAll(st, [
      'Generated by FalconEye · ' + (FE_CONFIG.siteOrigin || 'FalconEye').replace(/^https?:\/\//, '') + ' · ' + stamp,
      'Composed by the FalconEye server; PDF built in the browser.',
    ]);

    st.doc.save('falconeye-abuse-report-' + feSanitizeName(target) + '-' + fePdfDate() + '.pdf');
  } catch (e) {
    console.error('Abuse report PDF failed:', e);
    alert('Could not generate the PDF: ' + e.message);
  }
}

// ============================================================================
//  Theme toggle (v3.10.0). data-theme on <html> is set pre-paint by the inline
//  head script from the fe_theme cookie (default dark). Here we wire the header
//  button to flip it and persist the choice. No localStorage, a cookie only.
// ============================================================================
(function initThemeToggle() {
  const btn = document.getElementById('theme-toggle');
  if (!btn) return;
  const sun = btn.querySelector('.icon-sun');
  const moon = btn.querySelector('.icon-moon');
  function sync() {
    const light = document.documentElement.getAttribute('data-theme') === 'light';
    if (sun) sun.classList.toggle('hidden', light);    // sun shown in dark
    if (moon) moon.classList.toggle('hidden', !light); // moon shown in light
    btn.setAttribute('title', light ? 'Switch to dark theme' : 'Switch to light theme');
  }
  sync();
  btn.addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    document.cookie = 'fe_theme=' + next + '; path=/; max-age=' + (365 * 24 * 3600) + '; SameSite=Lax';
    sync();
  });
})();

// ============================================================================
//  Breach Check, Have I Been Pwned (v3.14.0)
// ============================================================================
//  Pwned Passwords (Section 2) is deliberately the ONLY fetch in this whole
//  section that does not go to our own /api/breach/*, it calls
//  api.pwnedpasswords.com directly from the browser so the password never
//  reaches our server, verifiable in DevTools. Everything else (email/domain
//  lookups, recent/browse-all reference data) goes through our backend, which
//  proxies HIBP server-side (see app/breach/).

let breachShowSensitive = false;
const breachRevealed = new Set();
let lastBreachEmailData = null;
let lastBreachEmail = '';
let lastBreachDomainData = null;

function breachAttribution() {
  return `<p class="text-sm text-gray-400 mt-3">Data provided by <a href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer" class="text-amber-400 hover:text-amber-300 underline">Have I Been Pwned</a> under CC BY 4.0</p>`;
}

function breachDcChipClass(dc) {
  const lower = (dc || '').toLowerCase();
  if (lower === 'passwords') return 'bg-red-500/15 text-red-400 border-red-500/30';
  if (['credit card', 'bank account', 'financial', 'payment'].some(k => lower.includes(k))) return 'bg-red-900/40 text-red-300 border-red-800';
  if (lower === 'email addresses') return 'bg-gray-800 text-gray-400 border-gray-700';
  return 'bg-amber-500/15 text-amber-400 border-amber-500/30'; // personal data (names, addresses, DOB, ...)
}

function breachLogoHtml(b) {
  const safe = b.logo_path && /^https:\/\//i.test(b.logo_path);
  return safe
    ? `<img src="${escapeAttr(b.logo_path)}" alt="" class="w-10 h-10 rounded bg-white object-contain flex-shrink-0" onerror="this.style.display='none'" />`
    : `<div class="w-10 h-10 rounded bg-gray-800 flex items-center justify-center text-amber-400 font-bold flex-shrink-0">${escapeHtml((b.title || b.name || '?').charAt(0).toUpperCase())}</div>`;
}

function renderBreachCard(b, redactable) {
  const isRedacted = redactable && b.is_sensitive && !breachShowSensitive && !breachRevealed.has(b.name);
  if (isRedacted) {
    return `<div class="bg-gray-900 border border-red-900/50 rounded p-4 flex items-center justify-between gap-3 flex-wrap">
      <span class="text-sm text-red-300">&#128274; Sensitive breach redacted</span>
      <button class="breach-reveal-btn text-xs bg-gray-800 hover:bg-gray-700 text-amber-300 px-3 py-1.5 rounded transition" data-name="${escapeAttr(b.name)}">Click to reveal</button>
    </div>`;
  }
  const chips = (b.data_classes || []).map(dc =>
    `<span class="text-[10px] font-bold px-1.5 py-0.5 rounded border ${breachDcChipClass(dc)}">${escapeHtml(dc)}</span>`).join(' ');
  const flags = [];
  if (b.is_sensitive) flags.push('<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-red-900/40 text-red-300 border border-red-700">&#9888; sensitive</span>');
  if (b.is_verified) flags.push('<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-green-900/20 text-green-400 border border-green-700">verified</span>');
  if (b.is_fabricated) flags.push('<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-700 text-gray-300">fabricated</span>');
  if (b.is_spam_list) flags.push('<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-700 text-gray-300">spam list</span>');
  if (b.is_retired) flags.push('<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-700 text-gray-300">retired</span>');
  return `<div class="bg-gray-900 border border-gray-800 rounded p-4">
    <div class="flex items-start gap-3">
      ${breachLogoHtml(b)}
      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-2 flex-wrap mb-1">
          <h4 class="text-sm font-bold text-white">${escapeHtml(b.title || b.name || 'Unknown')}</h4>
          ${flags.join(' ')}
        </div>
        <p class="text-xs text-gray-500 mb-2">${escapeHtml(b.breach_date || '?')} &middot; ${(b.pwn_count || 0).toLocaleString()} accounts${b.domain ? ' &middot; ' + escapeHtml(b.domain) : ''}</p>
        ${b.description ? `<p class="text-xs text-gray-400 mb-2">${escapeHtml(b.description)}</p>` : ''}
        <div class="flex flex-wrap gap-1.5">${chips}</div>
      </div>
    </div>
  </div>`;
}

function renderBreachTimeline(breaches) {
  const dated = (breaches || []).filter(b => b.breach_date).slice().sort((a, b) => a.breach_date.localeCompare(b.breach_date));
  if (!dated.length) return '';
  return `<div class="bg-gray-900 border border-gray-800 rounded p-4 overflow-x-auto">
    <p class="text-xs text-gray-500 uppercase tracking-wide mb-4">Timeline</p>
    <div class="flex items-end gap-6 min-w-max pt-3" style="border-top:2px solid rgb(var(--g700))">
      ${dated.map(b => `
        <div class="flex flex-col items-center text-center flex-shrink-0" style="margin-top:-7px" title="${escapeAttr(b.title || b.name || '')}">
          <div class="w-3 h-3 rounded-full border-2 border-gray-950 ${b.is_sensitive ? 'bg-red-500' : 'bg-amber-400'}"></div>
          <span class="text-[10px] text-gray-400 mt-1 whitespace-nowrap">${escapeHtml(b.breach_date)}</span>
          <span class="text-[10px] text-gray-600 whitespace-nowrap max-w-[90px] truncate">${escapeHtml(b.title || b.name || '')}</span>
        </div>`).join('')}
    </div>
  </div>`;
}

function wireBreachRevealButtons(el) {
  el.querySelectorAll('.breach-reveal-btn').forEach(btn => btn.addEventListener('click', () => {
    breachRevealed.add(btn.dataset.name);
    if (lastBreachEmailData) renderBreachEmailResult(lastBreachEmailData, lastBreachEmail);
    if (lastBreachDomainData) renderBreachDomainResult(lastBreachDomainData);
  }));
}

document.getElementById('breach-show-sensitive')?.addEventListener('change', (e) => {
  breachShowSensitive = e.target.checked;
  if (lastBreachEmailData) renderBreachEmailResult(lastBreachEmailData, lastBreachEmail);
  if (lastBreachDomainData) renderBreachDomainResult(lastBreachDomainData);
});

// ---- Section 1: Check an email ----

document.getElementById('breach-email-btn').addEventListener('click', runBreachEmailCheck);
document.getElementById('breach-email-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runBreachEmailCheck();
});

async function runBreachEmailCheck() {
  const input = document.getElementById('breach-email-input');
  const resultEl = document.getElementById('breach-email-result');
  const btn = document.getElementById('breach-email-btn');
  const email = (input.value || '').trim();

  resultEl.classList.remove('hidden');
  if (!email) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Enter an email address first.</p>';
    return;
  }

  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = 'Checking…';
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Checking Have I Been Pwned…</p>';

  try {
    const res = await fetch('/api/breach/email', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email: email}),
    });
    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">Check failed</p>
        <p class="text-xs text-gray-400">${escapeHtml(data.detail || ('HTTP ' + res.status))}</p></div>`;
      return;
    }
    if (data.rate_limited) {
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">Rate limited</p>
        <p class="text-xs text-gray-400">${escapeHtml(data.error || 'Try again later.')}</p></div>`;
      return;
    }
    renderBreachEmailResult(data, email);
  } catch (e) {
    const msg = e instanceof SyntaxError
      ? 'Check timed out or failed, try again.'
      : `Request failed: ${escapeHtml(e.message)}`;
    resultEl.innerHTML = `<p class="text-red-400 text-sm">${msg}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

function renderBreachEmailResult(data, email) {
  lastBreachEmailData = data;
  lastBreachEmail = email;
  const el = document.getElementById('breach-email-result');
  el.classList.remove('hidden');

  const notice = data.password_exposed_count > 0
    ? `<div class="bg-red-900/20 border border-red-700/40 rounded p-3 mb-3">
        <p class="text-sm text-red-300 font-bold">Passwords for this email have been exposed in ${data.password_exposed_count} breach${data.password_exposed_count === 1 ? '' : 'es'}. If any were reused across sites, credentials may still be in circulation.</p>
      </div>`
    : '';
  const cacheBadge = data.cache_hit
    ? '<span class="text-xs text-gray-500">cached</span>'
    : '<span class="text-xs text-green-400">fresh</span>';

  const summary = `<div class="bg-gray-900 border border-gray-800 rounded p-5">
    <div class="flex items-center justify-between flex-wrap gap-3 mb-3">
      <div class="flex items-center gap-3">
        <span class="brand-badge text-sm px-3 py-1 font-mono">${escapeHtml(email)}</span>
        ${cacheBadge}
      </div>
      <div class="flex items-center gap-2">
        <button id="breach-email-pivot-username" class="text-xs bg-gray-800 hover:bg-gray-700 text-amber-300 px-3 py-1.5 rounded transition">&#8594; Username Enum</button>
        <button id="breach-email-pivot-domain" class="text-xs bg-gray-800 hover:bg-gray-700 text-amber-300 px-3 py-1.5 rounded transition">&#8594; Domain Intel</button>
        <button id="breach-email-csv" class="text-xs bg-gray-800 text-gray-300 px-3 py-1.5 rounded hover:bg-gray-700 transition">Export CSV</button>
      </div>
    </div>
    ${notice}
    <div class="grid grid-cols-2 sm:grid-cols-4 gap-4 text-center">
      <div><p class="text-2xl font-bold ${data.breach_count ? 'text-red-400' : 'text-green-400'}">${data.breach_count}</p><p class="text-xs text-gray-500 uppercase tracking-wide">breaches</p></div>
      <div><p class="text-2xl font-bold text-gray-200">${data.paste_count}</p><p class="text-xs text-gray-500 uppercase tracking-wide">pastes</p></div>
      <div><p class="text-sm font-bold text-gray-300 mt-1.5">${escapeHtml(data.earliest_breach_date || '-')}</p><p class="text-xs text-gray-500 uppercase tracking-wide">earliest</p></div>
      <div><p class="text-sm font-bold text-gray-300 mt-1.5">${escapeHtml(data.latest_breach_date || '-')}</p><p class="text-xs text-gray-500 uppercase tracking-wide">latest</p></div>
    </div>
  </div>`;

  const cardsHtml = (data.breaches || []).length
    ? data.breaches.map(b => renderBreachCard(b, true)).join('')
    : '<p class="text-sm text-gray-400">No breaches found for this email.</p>';

  el.innerHTML = `
    ${summary}
    ${renderBreachTimeline(data.breaches)}
    <div class="space-y-3">${cardsHtml}</div>
    ${renderBreachPastes(data.pastes || [])}
    ${breachAttribution()}
  `;

  wireBreachRevealButtons(el);
  document.getElementById('breach-email-pivot-username')?.addEventListener('click', () => pivotToUsernameEnum(email.split('@')[0]));
  document.getElementById('breach-email-pivot-domain')?.addEventListener('click', () => pivotToDomain(email.split('@')[1] || ''));
  document.getElementById('breach-email-csv')?.addEventListener('click', () => exportBreachCsv(data.breaches, `falconeye-breach-${email.replace(/[^a-z0-9.]/gi, '_')}.csv`));
}

function renderBreachPastes(pastes) {
  if (!pastes.length) return '';
  const rows = pastes.map(p => `<div class="flex items-center justify-between py-1.5 border-b border-gray-800/60 text-sm gap-3">
    <span class="text-gray-300 truncate">${escapeHtml(p.source || '?')}${p.title ? ', ' + escapeHtml(p.title) : ''}</span>
    <span class="text-xs text-gray-500 flex-shrink-0">${escapeHtml(p.date || '?')} &middot; ${escapeHtml(p.id || '')}</span>
  </div>`).join('');
  return `<div class="bg-gray-900 border border-gray-800 rounded p-4">
    <p class="text-xs text-gray-500 uppercase tracking-wide mb-2">Paste appearances (${pastes.length})</p>
    ${rows}
  </div>`;
}

function exportBreachCsv(breaches, filename) {
  const rows = [
    ['Data provided by Have I Been Pwned (https://haveibeenpwned.com) under CC BY 4.0'],
    ['title', 'breach_date', 'pwn_count', 'data_classes', 'is_sensitive'],
  ];
  (breaches || []).forEach(b => rows.push([
    b.title || b.name || '', b.breach_date || '', b.pwn_count || 0, (b.data_classes || []).join('|'), b.is_sensitive,
  ]));
  const csv = rows.map(r => r.map(f => `"${String(f).replace(/"/g, '""')}"`).join(',')).join('\r\n');
  const blob = new Blob([csv], {type: 'text/csv;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// ---- Section 2: Check a password (client-side K-anonymity, never proxied) ----

document.getElementById('breach-password-btn').addEventListener('click', runBreachPasswordCheck);
document.getElementById('breach-password-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runBreachPasswordCheck();
});

async function runBreachPasswordCheck() {
  const input = document.getElementById('breach-password-input');
  const resultEl = document.getElementById('breach-password-result');
  const btn = document.getElementById('breach-password-btn');
  const password = input.value || '';

  resultEl.classList.remove('hidden');
  if (!password) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Enter a password first.</p>';
    return;
  }

  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = 'Checking…';
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Hashing locally (SHA-1) and querying the k-anonymity range…</p>';

  try {
    const enc = new TextEncoder().encode(password);
    const digestBuf = await crypto.subtle.digest('SHA-1', enc);
    const hex = Array.from(new Uint8Array(digestBuf)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    const prefix = hex.slice(0, 5);
    const suffix = hex.slice(5);

    // Direct browser -> api.pwnedpasswords.com fetch. Never routed through our
    // backend, that is the whole point (verify in DevTools Network tab).
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const text = await res.text();

    let count = 0;
    for (const line of text.split('\n')) {
      const [sfx, cnt] = line.trim().split(':');
      if (sfx === suffix) { count = parseInt(cnt, 10) || 0; break; }
    }

    if (count > 0) {
      resultEl.innerHTML = `<div class="bg-red-900/20 border border-red-700/40 rounded p-4">
        <p class="text-red-400 text-sm font-bold">This password has been seen ${count.toLocaleString()} times in known data breaches. Do not use it.</p>
      </div>`;
    } else {
      resultEl.innerHTML = `<div class="bg-green-900/20 border border-green-700/40 rounded p-4">
        <p class="text-green-400 text-sm font-bold">This password has not appeared in known breaches indexed by HIBP.</p>
        <p class="text-xs text-gray-400 mt-1">"Not appeared" means "not in this corpus", it does not mean the password is strong or unique. Use a password manager to generate unique passwords for every service.</p>
      </div>`;
    }
    resultEl.innerHTML += breachAttribution();
  } catch (e) {
    resultEl.innerHTML = `<p class="text-red-400 text-sm">Check failed: ${escapeHtml(e.message)}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
    input.value = ''; // don't leave the password sitting in the DOM longer than needed
  }
}

// ---- Section 3: Check a domain ----

document.getElementById('breach-domain-btn').addEventListener('click', runBreachDomainCheck);
document.getElementById('breach-domain-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') runBreachDomainCheck();
});

async function runBreachDomainCheck() {
  const input = document.getElementById('breach-domain-input');
  const resultEl = document.getElementById('breach-domain-result');
  const btn = document.getElementById('breach-domain-btn');
  const domain = (input.value || '').trim();

  resultEl.classList.remove('hidden');
  if (!domain) {
    resultEl.innerHTML = '<p class="text-red-400 text-sm">Enter a domain first.</p>';
    return;
  }

  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = 'Checking…';
  resultEl.innerHTML = '<p class="text-gray-400 text-sm animate-pulse">Checking Have I Been Pwned…</p>';

  try {
    const res = await fetch('/api/breach/domain', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain: domain}),
    });
    const data = await res.json();
    if (!res.ok) {
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">Check failed</p>
        <p class="text-xs text-gray-400">${escapeHtml(data.detail || ('HTTP ' + res.status))}</p></div>`;
      return;
    }
    if (data.rate_limited) {
      resultEl.innerHTML = `<div class="bg-yellow-900/20 border border-yellow-700/30 rounded p-4">
        <p class="text-yellow-400 text-sm font-bold mb-1">Rate limited</p>
        <p class="text-xs text-gray-400">${escapeHtml(data.error || 'Try again later.')}</p></div>`;
      return;
    }
    renderBreachDomainResult(data);
  } catch (e) {
    const msg = e instanceof SyntaxError
      ? 'Check timed out or failed, try again.'
      : `Request failed: ${escapeHtml(e.message)}`;
    resultEl.innerHTML = `<p class="text-red-400 text-sm">${msg}</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

function renderBreachDomainResult(data) {
  lastBreachDomainData = data;
  const el = document.getElementById('breach-domain-result');
  el.classList.remove('hidden');

  const cardsHtml = (data.breaches || []).length
    ? data.breaches.map(b => renderBreachCard(b, true)).join('')
    : '<p class="text-sm text-gray-400">No breaches found for this domain.</p>';

  el.innerHTML = `
    <div class="bg-gray-900 border border-gray-800 rounded p-5">
      <div class="flex items-center justify-between flex-wrap gap-3 mb-3">
        <span class="brand-badge text-sm px-3 py-1 font-mono">${escapeHtml(data.domain)}</span>
        <div class="flex items-center gap-2">
          ${data.hosting_ip ? `<button id="breach-domain-pivot-ip" class="text-xs bg-gray-800 hover:bg-gray-700 text-amber-300 px-3 py-1.5 rounded transition">&#8594; IP Reputation (${escapeHtml(data.hosting_ip)})</button>` : ''}
          <button id="breach-domain-csv" class="text-xs bg-gray-800 text-gray-300 px-3 py-1.5 rounded hover:bg-gray-700 transition">Export CSV</button>
        </div>
      </div>
      <p class="text-2xl font-bold ${data.breach_count ? 'text-red-400' : 'text-green-400'}">${data.breach_count} <span class="text-xs text-gray-500 uppercase tracking-wide font-normal">breach${data.breach_count === 1 ? '' : 'es'}</span></p>
    </div>
    <div class="space-y-3">${cardsHtml}</div>
    ${breachAttribution()}
  `;

  wireBreachRevealButtons(el);
  document.getElementById('breach-domain-pivot-ip')?.addEventListener('click', () => pivotToIp(data.hosting_ip));
  document.getElementById('breach-domain-csv')?.addEventListener('click', () => exportBreachCsv(data.breaches, `falconeye-breach-${data.domain}.csv`));
}

// ---- Section 4: Recent breaches ----

let breachRecentLoaded = false;

async function loadBreachRecent() {
  if (breachRecentLoaded) return;
  breachRecentLoaded = true;
  const el = document.getElementById('breach-recent-result');
  try {
    const res = await fetch('/api/breach/recent');
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    const items = data.breaches || [];
    if (!items.length) {
      el.innerHTML = '<p class="text-sm text-gray-400">No recent breach data available.</p>';
      return;
    }
    el.innerHTML = `
      <div class="grid gap-3 sm:grid-cols-2">
        ${items.map(b => `
          <a href="https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(b.name || '')}" target="_blank" rel="noopener noreferrer"
             class="bg-gray-900 border border-gray-800 rounded p-4 flex items-start gap-3 hover:border-gray-700 transition">
            ${breachLogoHtml(b)}
            <div class="min-w-0">
              <p class="text-sm font-bold text-white truncate">${escapeHtml(b.title || b.name)}</p>
              <p class="text-xs text-gray-500 mb-1">Added ${escapeHtml(b.added_date || '?')} &middot; ${(b.pwn_count || 0).toLocaleString()} accounts</p>
              ${b.description ? `<p class="text-xs text-gray-400 line-clamp-2">${escapeHtml(b.description)}</p>` : ''}
            </div>
          </a>`).join('')}
      </div>
      ${breachAttribution()}
    `;
  } catch (e) {
    el.innerHTML = `<p class="text-red-400 text-sm">Could not load recent breaches: ${escapeHtml(e.message)}</p>`;
    breachRecentLoaded = false; // allow a retry on the next tab visit
  }
}

// ---- Section 5: Browse all breaches (collapsible, lazy-loaded) ----

let breachAllData = null;
let breachAllSort = {key: 'added_date', dir: 'desc'};

document.getElementById('breach-all-details').addEventListener('toggle', function () {
  if (this.open && !breachAllData) loadBreachAll();
});
document.getElementById('breach-all-search').addEventListener('input', () => renderBreachAllTable());
document.querySelectorAll('.breach-all-sort').forEach(th => th.addEventListener('click', () => {
  const key = th.dataset.sort;
  if (breachAllSort.key === key) breachAllSort.dir = breachAllSort.dir === 'asc' ? 'desc' : 'asc';
  else breachAllSort = {key: key, dir: 'asc'};
  renderBreachAllTable();
}));

async function loadBreachAll() {
  const tbody = document.getElementById('breach-all-tbody');
  tbody.innerHTML = '<tr><td colspan="4" class="py-3 text-gray-500 animate-pulse">Loading…</td></tr>';
  try {
    const res = await fetch('/api/breach/all');
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    breachAllData = data.breaches || [];
    renderBreachAllTable();
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="4" class="py-3 text-red-400">Could not load: ${escapeHtml(e.message)}</td></tr>`;
  }
}

function renderBreachAllTable() {
  if (!breachAllData) return;
  const q = (document.getElementById('breach-all-search').value || '').trim().toLowerCase();
  let rows = breachAllData.filter(b =>
    !q || (b.title || '').toLowerCase().includes(q) || (b.domain || '').toLowerCase().includes(q));

  const {key, dir} = breachAllSort;
  rows = rows.slice().sort((a, b) => {
    let av = a[key], bv = b[key];
    if (key === 'pwn_count') { av = av || 0; bv = bv || 0; }
    else { av = (av || '').toString().toLowerCase(); bv = (bv || '').toString().toLowerCase(); }
    if (av < bv) return dir === 'asc' ? -1 : 1;
    if (av > bv) return dir === 'asc' ? 1 : -1;
    return 0;
  });

  const tbody = document.getElementById('breach-all-tbody');
  tbody.innerHTML = rows.length ? rows.map(b => `
      <tr class="border-b border-gray-800/60">
        <td class="py-2 pr-3 text-gray-200">${escapeHtml(b.title || b.name || '')}${b.is_sensitive ? ' <span class="text-red-400" title="Sensitive breach">&#9888;</span>' : ''}</td>
        <td class="py-2 pr-3 text-gray-400">${escapeHtml(b.breach_date || '?')}</td>
        <td class="py-2 pr-3 text-gray-400">${(b.pwn_count || 0).toLocaleString()}</td>
        <td class="py-2 pr-3 text-gray-500">${escapeHtml((b.data_classes || []).slice(0, 4).join(', '))}${(b.data_classes || []).length > 4 ? '…' : ''}</td>
      </tr>`).join('')
    : '<tr><td colspan="4" class="py-3 text-gray-500">No breaches match.</td></tr>';

  document.getElementById('breach-all-footer').innerHTML =
    `<p class="text-xs text-gray-500 mb-1">${rows.length} of ${breachAllData.length} breaches</p>${breachAttribution()}`;
}

// ============================================================================
//  Ransomware Watch (v3.16.0). Reads app/ransomware/routes.py only, this tab
//  never calls ransomware.live or RansomLook from the browser (see Part 1 of
//  the v3.16.0 brief). Every panel carries its own "as of" / staleness line
//  sourced from the collector_runs metadata each endpoint returns.
// ============================================================================

var RW_SEA_COUNTRIES = ['PH', 'SG', 'MY', 'ID', 'TH', 'VN', 'HK', 'TW'];

// ---- v3.18.0: sub-view routing (Overview/Regional/Feed/Groups/Watchlist) ----
// Pure render switch - no fetch call anywhere in this block. Data is already
// local (loaded once by loadRansomwareTab()); switching sub-views only
// toggles which already-populated DOM subtree is visible.
// RW_SUBVIEWS/RW_DEFAULT_SUBVIEW are declared near VALID_TABS at the top of
// this file - see the comment there for why.

function getRwSubviewFromHash() {
  const hash = window.location.hash.replace(/^#/, '').toLowerCase().trim();
  const parts = hash.split('/');
  if (parts[0] !== 'ransomware') return RW_DEFAULT_SUBVIEW;
  return RW_SUBVIEWS.includes(parts[1]) ? parts[1] : RW_DEFAULT_SUBVIEW;
}

// Third hash segment (#ransomware/{view}/{range}) - defaults to 12 months
// (Part 3: "twelve months is the window that actually reflects current
// activity"), including for pre-v3.19.0 bookmarks/links that only have
// the view segment.
function getRwRangeFromHash() {
  const hash = window.location.hash.replace(/^#/, '').toLowerCase().trim();
  const parts = hash.split('/');
  if (parts[0] !== 'ransomware') return RW_DEFAULT_RANGE;
  return RW_RANGES.includes(parts[2]) ? parts[2] : RW_DEFAULT_RANGE;
}

function showRwSubview(view) {
  if (!RW_SUBVIEWS.includes(view)) view = RW_DEFAULT_SUBVIEW;
  document.querySelectorAll('.rw-subview').forEach(el => {
    el.classList.toggle('hidden', el.id !== 'rw-subview-' + view);
  });
  document.querySelectorAll('.rw-subview-btn').forEach(btn => {
    const active = btn.dataset.subview === view;
    btn.classList.toggle('bg-amber-400', active);
    btn.classList.toggle('text-gray-950', active);
    btn.classList.toggle('bg-gray-800', !active);
    btn.classList.toggle('text-gray-300', !active);
    btn.classList.toggle('hover:bg-gray-700', !active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
}

function syncRwRangeSelect() {
  const sel = document.getElementById('rw-range-select');
  if (sel) sel.value = getRwRangeFromHash();
}

function switchRwSubview(view) {
  const targetHash = '#ransomware/' + view + '/' + getRwRangeFromHash();
  if (window.location.hash.toLowerCase() !== targetHash) {
    window.location.hash = targetHash; // hashchange -> showTab -> showRwSubview
  } else {
    showRwSubview(view);
  }
}

function switchRwRange(range) {
  if (!RW_RANGES.includes(range)) range = RW_DEFAULT_RANGE;
  const targetHash = '#ransomware/' + getRwSubviewFromHash() + '/' + range;
  if (window.location.hash.toLowerCase() !== targetHash) {
    window.location.hash = targetHash; // hashchange -> showTab -> rwApplyRange (no fetch, loadRansomwareTab is throttled)
  } else {
    rwApplyRange(range);
  }
}

(function wireRwSubviewNav() {
  const nav = document.getElementById('rw-subview-nav');
  if (!nav) return;
  nav.addEventListener('click', (e) => {
    const btn = e.target.closest('.rw-subview-btn');
    if (!btn) return;
    switchRwSubview(btn.dataset.subview);
  });
})();

(function wireRwRangeSelect() {
  const sel = document.getElementById('rw-range-select');
  if (!sel) return;
  sel.addEventListener('change', () => switchRwRange(sel.value));
})();

// ISO 3166-1 numeric -> alpha-2, for joining our alpha-2-keyed victim counts
// to the vendored topojson (whose feature ids are ISO numeric codes).
var RW_ISO_NUMERIC_TO_ALPHA2 = {"004":"AF","008":"AL","010":"AQ","012":"DZ","016":"AS","020":"AD","024":"AO","028":"AG","031":"AZ","032":"AR","036":"AU","040":"AT","044":"BS","048":"BH","050":"BD","051":"AM","052":"BB","056":"BE","060":"BM","064":"BT","068":"BO","070":"BA","072":"BW","076":"BR","084":"BZ","086":"IO","090":"SB","092":"VG","096":"BN","100":"BG","104":"MM","108":"BI","112":"BY","116":"KH","120":"CM","124":"CA","132":"CV","136":"KY","140":"CF","144":"LK","148":"TD","152":"CL","156":"CN","158":"TW","170":"CO","174":"KM","178":"CG","180":"CD","184":"CK","188":"CR","191":"HR","192":"CU","196":"CY","203":"CZ","204":"BJ","208":"DK","212":"DM","214":"DO","218":"EC","222":"SV","226":"GQ","231":"ET","232":"ER","233":"EE","234":"FO","238":"FK","239":"GS","242":"FJ","246":"FI","248":"AX","250":"FR","258":"PF","260":"TF","262":"DJ","266":"GA","268":"GE","270":"GM","275":"PS","276":"DE","288":"GH","296":"KI","300":"GR","304":"GL","308":"GD","316":"GU","320":"GT","324":"GN","328":"GY","332":"HT","334":"HM","336":"VA","340":"HN","344":"HK","348":"HU","352":"IS","356":"IN","360":"ID","364":"IR","368":"IQ","372":"IE","376":"IL","380":"IT","384":"CI","388":"JM","392":"JP","398":"KZ","400":"JO","404":"KE","408":"KP","410":"KR","414":"KW","417":"KG","418":"LA","422":"LB","426":"LS","428":"LV","430":"LR","434":"LY","438":"LI","440":"LT","442":"LU","446":"MO","450":"MG","454":"MW","458":"MY","462":"MV","466":"ML","470":"MT","478":"MR","480":"MU","484":"MX","492":"MC","496":"MN","498":"MD","499":"ME","500":"MS","504":"MA","508":"MZ","512":"OM","516":"NA","520":"NR","524":"NP","528":"NL","531":"CW","533":"AW","534":"SX","540":"NC","548":"VU","554":"NZ","558":"NI","562":"NE","566":"NG","570":"NU","574":"NF","578":"NO","580":"MP","583":"FM","584":"MH","585":"PW","586":"PK","591":"PA","598":"PG","600":"PY","604":"PE","608":"PH","612":"PN","616":"PL","620":"PT","624":"GW","626":"TL","630":"PR","634":"QA","642":"RO","643":"RU","646":"RW","652":"BL","654":"SH","659":"KN","660":"AI","662":"LC","663":"MF","666":"PM","670":"VC","674":"SM","678":"ST","682":"SA","686":"SN","688":"RS","690":"SC","694":"SL","702":"SG","703":"SK","704":"VN","705":"SI","706":"SO","710":"ZA","716":"ZW","724":"ES","728":"SS","729":"SD","732":"EH","740":"SR","748":"SZ","752":"SE","756":"CH","760":"SY","762":"TJ","764":"TH","768":"TG","776":"TO","780":"TT","784":"AE","788":"TN","792":"TR","795":"TM","796":"TC","800":"UG","804":"UA","807":"MK","818":"EG","826":"GB","831":"GG","832":"JE","833":"IM","834":"TZ","840":"US","850":"VI","854":"BF","858":"UY","860":"UZ","862":"VE","876":"WF","882":"WS","887":"YE","894":"ZM"};

async function rwFetch(path) {
  try {
    const resp = await fetch(path);
    if (!resp.ok) return null;
    return await resp.json();
  } catch (e) {
    console.error('Ransomware Watch fetch failed:', path, e);
    return null;
  }
}

function rwTimeAgo(iso) {
  if (!iso) return 'unknown';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return 'unknown';
  const mins = Math.floor((Date.now() - then) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

var RW_PHASE_LABEL = {
  victims_stats: 'Victims/press', group_activity: 'Group activity',
  mirror_health: 'Leak site health', watchlist: 'Watchlist',
};

// meta is the panel's own response object - routes.py spreads phase metadata
// (state/as_of/source_status/source_label/detail/last_attempted_at) onto the
// top level of every endpoint's JSON, alongside that panel's own data.
function rwAsOfLine(meta, label) {
  if (!meta) return '';
  if (meta.state === 'not_yet_collected') {
    const attempted = meta.last_attempted_at
      ? `Last attempted: ${rwTimeAgo(meta.last_attempted_at)}.`
      : 'No collection has been attempted yet.';
    return `<span class="text-gray-600">${escapeHtml(label)} - data collection has not run yet. ${attempted}</span>`;
  }
  const src = meta.source_label ? ` via ${escapeHtml(meta.source_label)}` : '';
  if (meta.source_status === 'ok') {
    return `<span>${escapeHtml(label)} as of ${rwTimeAgo(meta.as_of)}${src}</span>`;
  }
  const word = meta.source_status === 'degraded' ? 'degraded' : 'unavailable';
  return `<span class="text-amber-500">${escapeHtml(label)} as of ${rwTimeAgo(meta.as_of)}${src} - ${word}${meta.detail ? ': ' + escapeHtml(meta.detail) : ''}</span>`;
}

async function loadRwStatusBanner() {
  const banner = document.getElementById('rw-status-banner');
  if (!banner) return;
  const data = await rwFetch('/api/ransomware/status');
  if (!data) {
    banner.className = 'mb-4 bg-red-950 border border-red-800 rounded p-3 text-xs text-red-200';
    banner.innerHTML = 'Could not reach the Ransomware Watch service.';
    banner.classList.remove('hidden');
    return;
  }
  if (data.state === 'not_yet_collected') {
    const attempted = data.last_attempted_at
      ? `Last attempted collection: ${rwTimeAgo(data.last_attempted_at)}.`
      : 'No collection has been attempted yet.';
    banner.className = 'mb-4 bg-gray-900 border border-gray-700 rounded p-3 text-xs text-gray-300';
    banner.innerHTML = `<strong class="text-gray-200">Data collection has not run yet.</strong> Panels below will populate once the scheduled collector completes its first cycle. ${attempted}`;
    banner.classList.remove('hidden');
    return;
  }
  const degraded = Object.entries(data.phases || {})
    .filter(([, m]) => m.source_status === 'degraded' || m.source_status === 'error');
  if (degraded.length) {
    const lines = degraded.map(([phase, m]) =>
      `${RW_PHASE_LABEL[phase] || phase}: ${m.source_label || 'source'} ${m.source_status}, last good data ${m.as_of ? rwTimeAgo(m.as_of) : 'unknown'}`);
    banner.className = 'mb-4 bg-amber-950 border border-amber-800 rounded p-3 text-xs text-amber-200';
    banner.innerHTML = `<strong class="text-amber-300">Partial data.</strong> ${lines.map(escapeHtml).join(' &middot; ')}`;
    banner.classList.remove('hidden');
    return;
  }
  banner.classList.add('hidden');
}

// Part 6: every victim entry is a claim - this label is attached to each
// individual card/row, not just a page-level footer.
function rwClaimBadge(corroborated) {
  if (corroborated) {
    return `<span class="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded bg-green-900 text-green-300" title="This victim listing appears independently in both ransomware.live and RansomLook. Still a claim, not a confirmed fact.">&check; Corroborated claim</span>`;
  }
  return `<span class="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-800 text-gray-400" title="Reported by a single source. Not independently verified against the named organization.">&#9888; Single-source claim</span>`;
}

var _rwInfoSeq = 0;
function rwInfostealerBadge(count, detail) {
  if (!count) return '';
  _rwInfoSeq += 1;
  const id = `rw-info-${_rwInfoSeq}`;
  const rows = [];
  if (detail) {
    if (detail.employees) rows.push(`Employees: ${detail.employees}${detail.last_employee_compromised ? ' (last seen ' + escapeHtml(String(detail.last_employee_compromised)) + ')' : ''}`);
    if (detail.users) rows.push(`Users/customers: ${detail.users}${detail.last_user_compromised ? ' (last seen ' + escapeHtml(String(detail.last_user_compromised)) + ')' : ''}`);
    if (detail.thirdparties) rows.push(`Third parties: ${detail.thirdparties}`);
  }
  const detailHtml = `<div id="${id}" class="hidden mt-1 text-[11px] text-gray-400 bg-gray-950 border border-gray-800 rounded p-2 space-y-0.5">
    ${rows.map(r => `<div>${r}</div>`).join('') || '<div>No further breakdown available.</div>'}
    <div class="text-gray-600">Source: Hudson Rock infostealer telemetry, via ransomware.live.</div>
  </div>`;
  return `<button type="button" class="rw-info-toggle text-[10px] font-bold px-1.5 py-0.5 rounded bg-red-950 text-red-300 hover:bg-red-900 transition" data-target="${id}">${count} credential${count === 1 ? '' : 's'} exposed</button>${detailHtml}`;
}

document.addEventListener('click', (e) => {
  const btn = e.target.closest('.rw-info-toggle');
  if (!btn) return;
  const target = document.getElementById(btn.dataset.target);
  if (target) target.classList.toggle('hidden');
});

// Defense-in-depth host check, mirroring store.safe_permalink() server-side -
// this must only ever be ransomware.live's OWN link, never a leak-site URL.
function rwSafePermalink(url) {
  if (!url) return null;
  try {
    const u = new URL(url);
    if (u.protocol === 'https:' && (u.hostname === 'ransomware.live' || u.hostname === 'www.ransomware.live')) {
      return url;
    }
  } catch (e) { /* fall through */ }
  return null;
}

function rwPermalinkLink(permalink) {
  const safe = rwSafePermalink(permalink);
  if (!safe) return '';
  return `<a href="${escapeAttr(safe)}" target="_blank" rel="noopener noreferrer" class="text-amber-400 hover:text-amber-300 underline text-xs">ransomware.live &rarr;</a>`;
}

function rwVictimCard(v) {
  return `<div class="bg-gray-900 border border-gray-800 rounded p-3">
    <div class="flex flex-wrap items-center gap-x-2 gap-y-1 mb-1.5">
      <span class="font-bold text-gray-100">${escapeHtml(v.victim_name || 'unnamed')}</span>
      <span class="text-gray-600">&middot;</span>
      <span class="text-gray-300">${escapeHtml(v.group_name || 'unknown group')}</span>
      <span class="text-gray-600">&middot;</span>
      <span class="text-gray-400">${escapeHtml(v.country || 'unknown')}</span>
      <span class="text-gray-600">&middot;</span>
      <span class="text-gray-400">${escapeHtml(v.sector || 'unknown sector')}</span>
      <span class="text-gray-600 text-xs ml-auto">${escapeHtml((v.discovered || '').slice(0, 10))}</span>
    </div>
    <div class="flex flex-wrap items-center gap-2">
      ${rwClaimBadge(v.corroborated)}
      ${rwInfostealerBadge(v.infostealer_count, v.infostealer_detail)}
      ${rwPermalinkLink(v.permalink)}
    </div>
  </div>`;
}

function rwPhSeaRow(v) {
  return `<tr class="border-b border-gray-900">
    <td class="py-2 pr-3 text-gray-200">${escapeHtml(v.victim_name || 'unnamed')}</td>
    <td class="py-2 pr-3 text-gray-300">${escapeHtml(v.group_name || 'unknown')}</td>
    <td class="py-2 pr-3 text-gray-400">${escapeHtml(v.country || '')}</td>
    <td class="py-2 pr-3 text-gray-400">${escapeHtml(v.sector || 'unknown')}</td>
    <td class="py-2 pr-3 text-gray-500">${escapeHtml((v.discovered || '').slice(0, 10))}</td>
    <td class="py-2 pr-3">${rwClaimBadge(v.corroborated)}</td>
    <td class="py-2 pr-3">${rwPermalinkLink(v.permalink)}</td>
  </tr>`;
}

function rwPhSeaBars(counts) {
  if (!counts || !counts.length) return '<p class="text-xs text-gray-600">No data yet.</p>';
  // Sorted by count so the PH-relative-to-neighbors comparison reads at a glance.
  const sorted = [...counts].sort((a, b) => b.count - a.count);
  const max = Math.max(1, ...sorted.map(c => c.count));
  return sorted.map(c => `
    <div class="flex items-center gap-2 mb-1.5">
      <span class="w-9 text-xs text-gray-400 font-bold">${escapeHtml(c.country)}</span>
      <div class="flex-1 bg-gray-900 rounded h-4 overflow-hidden">
        <div class="bg-amber-500 h-4" style="width:${Math.max(2, Math.round(100 * c.count / max))}%"></div>
      </div>
      <span class="w-10 text-xs text-gray-300 text-right">${c.count}</span>
    </div>`).join('');
}

function rwPhSeaTrendTable(trend) {
  if (!trend || !trend.length) return '<p class="text-xs text-gray-600">No trend data yet.</p>';
  const months = [...new Set(trend.map(t => t.month))].sort();
  const byKey = {};
  trend.forEach(t => { byKey[`${t.month}|${t.country}`] = t.count; });
  const header = `<tr class="text-gray-500 border-b border-gray-800"><th class="py-1 pr-2 text-left">Month</th>${RW_SEA_COUNTRIES.map(c => `<th class="py-1 px-2 text-right">${c}</th>`).join('')}</tr>`;
  const rows = months.map(m => `<tr class="border-b border-gray-900"><td class="py-1 pr-2 text-gray-400">${escapeHtml(m)}</td>${RW_SEA_COUNTRIES.map(c => `<td class="py-1 px-2 text-right text-gray-300">${byKey[`${m}|${c}`] || 0}</td>`).join('')}</tr>`).join('');
  return `<p class="text-xs text-gray-500 mb-1">Month-over-month (by discovery month)</p><div class="overflow-x-auto"><table class="w-full text-xs"><thead>${header}</thead><tbody>${rows}</tbody></table></div>`;
}

// v3.18.0: row caps. GROUP_ACTIVITY_CAP matches "top 10 per window" (Part 2);
// data arrives pre-sorted by post_count DESC from the collector (no local
// ranking added here - just a slice). MIRROR_GROUPS_CAP extends the same
// treatment the lockbit3 fix already gave the mirrors-within-a-group list to
// the group list itself, alphabetical since there's no activity signal to
// rank groups by without touching the data layer.
var RW_GROUP_ACTIVITY_CAP = 10;
var RW_MIRROR_GROUPS_CAP = 20;

function rwGroupsTbody(rows) {
  if (!rows || !rows.length) return '<tr><td colspan="2" class="py-2 text-gray-600">No data.</td></tr>';
  const shown = rows.slice(0, RW_GROUP_ACTIVITY_CAP);
  return shown.map(r => `<tr class="border-b border-gray-900">
    <td class="py-1.5 pr-3 text-gray-300">${escapeHtml(r.group_name || 'unknown')}</td>
    <td class="py-1.5 pr-3 text-gray-400">${r.post_count}</td>
  </tr>`).join('');
}

function rwMirrorGroupCard(name, g) {
  const chips = g.mirrors.map(m => {
    const apiPart = m.uptime_30d != null ? `${m.uptime_30d}% (API, 30d)` : 'no API figure';
    const compPart = m.uptime_computed != null ? ` &middot; ${m.uptime_computed}% (computed, ${m.computed_window_days}d)` : '';
    return `<span class="inline-block bg-gray-950 border border-gray-800 rounded px-2 py-1 text-[11px] text-gray-300 mr-1.5 mb-1.5">${escapeHtml(m.label)}: ${apiPart}${compPart}</span>`;
  }).join('');
  const hiddenNote = g.hidden_count ? `<span class="text-gray-600 text-[11px]">+${g.hidden_count} more mirror(s) with historical/offline entries, not shown</span>` : '';
  return `<div class="bg-gray-900 border border-gray-800 rounded p-3">
    <div class="font-bold text-gray-200 text-sm mb-1.5">${escapeHtml(name)}</div>
    <div class="flex flex-wrap items-center">${chips}${hiddenNote}</div>
  </div>`;
}

function rwMirrorsList(groups) {
  const names = Object.keys(groups || {}).sort();
  if (!names.length) return { html: '<p class="text-gray-500 text-sm">No mirror health data yet.</p>', shown: 0, total: 0 };
  const shownNames = names.slice(0, RW_MIRROR_GROUPS_CAP);
  const html = shownNames.map(name => rwMirrorGroupCard(name, groups[name])).join('');
  return { html, shown: shownNames.length, total: names.length };
}

function rwTierBadge(tier) {
  if (tier === 1) return '<span class="inline-block text-[10px] font-bold px-1.5 py-0.5 rounded bg-amber-950 text-amber-300">Tier 1</span>';
  if (tier === 2) return '<span class="inline-block text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-800 text-gray-500" title="Broad geographic term - logged for review only, never alerts">Tier 2</span>';
  return '<span class="inline-block text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-800 text-gray-600" title="Recorded before tiering existed">Legacy</span>';
}

// Tier is implicit from which tbody a row lands in (tier1/tier2 render into
// separate tables - see index.html) so the row itself no longer needs a
// tier column; "legacy" (pre-tiering) hits still show a badge since they
// can't cleanly join either table.
function rwWatchlistRow(h) {
  const legacyBadge = (h.tier !== 1 && h.tier !== 2) ? rwTierBadge(h.tier) + ' ' : '';
  return `<tr class="border-b border-gray-900">
    <td class="py-1.5 pr-3 text-gray-300">${legacyBadge}${escapeHtml(h.term)}</td>
    <td class="py-1.5 pr-3 text-gray-400">${escapeHtml(h.match_type)}${h.matched_name ? ': ' + escapeHtml(h.matched_name) : ''}</td>
    <td class="py-1.5 pr-3 text-gray-400">${escapeHtml(h.group_name || '')}</td>
    <td class="py-1.5 pr-3 text-gray-500">${escapeHtml((h.found_at || '').slice(0, 16).replace('T', ' '))}</td>
  </tr>`;
}

// Generic "show first N, reveal the rest on click" - shared by Latest
// Victims and the Regional victim list (Part 2). Pure client-side slice of
// data that's already been fetched - never triggers a second request.
function rwSetupShowMore(buttonEl, allItems, applyFn, initialCount) {
  const shown = Math.min(initialCount, allItems.length);
  applyFn(allItems.slice(0, shown));
  const remaining = allItems.length - shown;
  if (remaining > 0) {
    buttonEl.classList.remove('hidden');
    buttonEl.textContent = `Show ${remaining} more (${allItems.length} total)`;
    buttonEl.onclick = () => {
      applyFn(allItems);
      buttonEl.classList.add('hidden');
    };
  } else {
    buttonEl.classList.add('hidden');
  }
}

// ---- World map (D3 choropleth, vendored topojson - see Part 1/5 of the brief) ----

function rwCssVarRgb(name) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const parts = v.split(/\s+/).map(Number);
  return parts.length === 3 && parts.every(n => !Number.isNaN(n)) ? parts : [107, 114, 128];
}
function rwCssVarRgbCss(name) { return `rgb(${rwCssVarRgb(name).join(' ')})`; }

function rwMapColor(count, maxCount) {
  if (!count) return rwCssVarRgbCss('--g800');
  const t = maxCount > 0 ? Math.log(count + 1) / Math.log(maxCount + 1) : 0;
  const lo = rwCssVarRgb('--am700');
  const hi = rwCssVarRgb('--rd600');
  const mix = lo.map((c, i) => Math.round(c + (hi[i] - c) * t));
  return `rgb(${mix.join(' ')})`;
}

var _rwTopoCache = null;
var _rwLastMapCounts = null;
var _rwLastMapRangeText = '';

async function renderRansomwareMap(countries, rangeText) {
  _rwLastMapCounts = countries;
  if (rangeText !== undefined) _rwLastMapRangeText = rangeText;
  const container = document.getElementById('rw-map-container');
  if (!container) return;
  if (!countries || !countries.length) {
    container.innerHTML = '<p class="text-gray-500 text-sm p-4">No geographic data yet.</p>';
    return;
  }
  if (!window.d3 || !window.topojson) {
    container.innerHTML = '<p class="text-gray-500 text-sm p-4">Map library did not load.</p>';
    return;
  }
  if (!_rwTopoCache) {
    try {
      const resp = await fetch('/static/lib/world-countries-50m.json');
      _rwTopoCache = await resp.json();
    } catch (e) {
      container.innerHTML = '<p class="text-gray-500 text-sm p-4">Could not load map data.</p>';
      return;
    }
  }
  const topo = _rwTopoCache;
  const geo = topojson.feature(topo, topo.objects.countries);

  const counts = {};
  let maxCount = 0;
  for (const c of countries) {
    counts[c.country] = c.count;
    if (c.count > maxCount) maxCount = c.count;
  }

  const width = container.clientWidth || 800;
  const height = container.clientHeight || 280; // fixed by CSS (index.html), read here so there's one source of truth
  container.innerHTML = '';
  container.style.position = 'relative';

  const svg = d3.select(container).append('svg')
    .attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', '100%');
  const projection = d3.geoNaturalEarth1().fitSize([width, height], geo);
  const path = d3.geoPath(projection);

  const tooltip = d3.select(container).append('div')
    .style('position', 'absolute').style('pointer-events', 'none').style('opacity', 0)
    .style('background', rwCssVarRgbCss('--g900')).style('color', rwCssVarRgbCss('--g100'))
    .style('border', `1px solid ${rwCssVarRgbCss('--g700')}`).style('border-radius', '4px')
    .style('padding', '4px 8px').style('font-size', '11px').style('z-index', 10).style('transition', 'opacity 0.1s');

  svg.selectAll('path')
    .data(geo.features)
    .join('path')
    .attr('d', path)
    .attr('fill', d => {
      const a2 = RW_ISO_NUMERIC_TO_ALPHA2[String(d.id).padStart(3, '0')];
      return rwMapColor(a2 ? (counts[a2] || 0) : 0, maxCount);
    })
    .attr('stroke', rwCssVarRgbCss('--g950'))
    .attr('stroke-width', 0.4)
    .on('mousemove', function (event, d) {
      const a2 = RW_ISO_NUMERIC_TO_ALPHA2[String(d.id).padStart(3, '0')];
      const count = a2 ? (counts[a2] || 0) : 0;
      const name = (d.properties && d.properties.name) || 'Unknown';
      const rect = container.getBoundingClientRect();
      tooltip.style('opacity', 1)
        .html(`<strong>${escapeHtml(name)}</strong>: ${count} victim${count === 1 ? '' : 's'}`)
        .style('left', (event.clientX - rect.left + 12) + 'px')
        .style('top', (event.clientY - rect.top + 12) + 'px');
    })
    .on('mouseleave', () => tooltip.style('opacity', 0));

  const legend = document.getElementById('rw-map-legend');
  if (legend) {
    const rangeText = _rwLastMapRangeText || 'selected range';
    legend.innerHTML = `<span>0</span><span class="inline-block w-24 h-2 rounded" style="background:linear-gradient(to right, ${rwCssVarRgbCss('--am700')}, ${rwCssVarRgbCss('--rd600')})"></span><span>${maxCount}</span><span class="text-gray-600 ml-2">victims, ${escapeHtml(rangeText)}</span>`;
  }
}

// Re-render with cached data on theme toggle so map colors track the CSS vars.
(function rwWireThemeMapRerender() {
  const btn = document.getElementById('theme-toggle');
  if (!btn) return;
  btn.addEventListener('click', () => {
    if (_rwLastMapCounts) renderRansomwareMap(_rwLastMapCounts, _rwLastMapRangeText);
  });
})();

// ---- panel loaders ----
//
// v3.19.0: every panel below now has a load*() (fetch once, cache to
// _rwData, render) and a render*() (pure re-render from cache, no fetch)
// pair. The tab-level range selector's onchange handler (rwApplyRange, near
// loadRansomwareTab below) calls only the render*() half - switching range
// never re-fetches (Part 3's "no upstream calls, no refetch on change").
// _rwData itself is declared near RW_SUBVIEWS/RW_RANGES at the top of this
// file, not here - see the comment there (rwApplyRange is reached
// synchronously from the initial showTab() call before this line runs).

function currentRwRange() {
  return getRwRangeFromHash();
}

// "Last 12 months (2025-07-24 to 2026-07-24)" - the one shared format used
// in every range-scoped heading (Part 1), so a bar chart and the table next
// to it always show the identical string when they're on the same window.
function rwFormatRangeLabel(range, start, end) {
  const label = RW_RANGE_LABELS[range] || range;
  if (!start || !end) return label;
  return `${label} (${start} to ${end})`;
}

function rwSetRangeLabel(elId, range, bucket) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = (bucket && bucket.start) ? `- ${rwFormatRangeLabel(range, bucket.start, bucket.end)}` : '';
}

function rwDiscoveredInRange(discovered, start, end) {
  if (!discovered) return false;
  const d = discovered.slice(0, 10);
  return d >= start && d <= end;
}

function renderRwPulse(data, range) {
  const el = document.getElementById('rw-pulse');
  const asOf = document.getElementById('rw-pulse-asof');
  if (!data) return;
  if (data.state === 'not_yet_collected') {
    el.innerHTML = '<p class="text-gray-500 text-sm">Not collected yet.</p>';
    asOf.innerHTML = rwAsOfLine(data, 'Global pulse');
    rwSetRangeLabel('rw-pulse-range-label', range, null);
    return;
  }
  const bucket = (data.ranges && data.ranges[range]) || {};
  rwSetRangeLabel('rw-pulse-range-label', range, bucket);
  const allTimeLabel = `All tracked victims, ${data.data_start || '?'} to ${data.as_of_date || '?'}`;
  const tiles = [
    ['Victims', bucket.victims], ['Active groups', bucket.active_groups],
    ['Countries hit', bucket.countries_hit], [allTimeLabel, data.total_victims_tracked],
  ];
  el.innerHTML = `<div class="grid grid-cols-2 md:grid-cols-4 gap-3">${tiles.map(([label, val]) => `
    <div class="bg-gray-900 border border-gray-800 rounded p-3 text-center">
      <div class="text-2xl font-bold text-amber-400">${val == null ? '-' : val}</div>
      <div class="text-xs text-gray-500 mt-1">${escapeHtml(label)}</div>
    </div>`).join('')}</div>
    ${data.infostealer_sample_line ? `<p class="text-xs text-gray-400 mt-3">${escapeHtml(data.infostealer_sample_line)}</p>` : ''}`;
  asOf.innerHTML = rwAsOfLine(data, 'Global pulse');
}

async function loadRwPulse() {
  const el = document.getElementById('rw-pulse');
  const data = await rwFetch('/api/ransomware/pulse');
  if (!data) { el.innerHTML = '<p class="text-red-400 text-sm">Could not load.</p>'; return; }
  _rwData.pulse = data;
  renderRwPulse(data, currentRwRange());
}

function renderRwMap(data, range) {
  const asOf = document.getElementById('rw-map-asof');
  if (!data) return;
  asOf.innerHTML = rwAsOfLine(data, 'World map');
  const bucket = (data.ranges && data.ranges[range]) || {};
  rwSetRangeLabel('rw-map-range-label', range, bucket);
  const rangeText = bucket.start ? rwFormatRangeLabel(range, bucket.start, bucket.end) : 'selected range';
  renderRansomwareMap(bucket.countries || [], rangeText);
}

async function loadRwMap() {
  const data = await rwFetch('/api/ransomware/map');
  if (!data) return;
  _rwData.map = data;
  renderRwMap(data, currentRwRange());
}

var RW_PHSEA_VICTIMS_INITIAL = 15;
var RW_LATEST_VICTIMS_INITIAL = 15;

function renderRwPhSea(data, range) {
  const bars = document.getElementById('rw-phsea-bars');
  const trend = document.getElementById('rw-phsea-trend');
  const tbody = document.getElementById('rw-phsea-victims-tbody');
  const showMoreBtn = document.getElementById('rw-phsea-showmore');
  const asOf = document.getElementById('rw-phsea-asof');
  if (!data) return;
  if (data.state === 'not_yet_collected') {
    bars.innerHTML = '<p class="text-gray-500 text-sm">Not collected yet.</p>';
    showMoreBtn.classList.add('hidden');
    asOf.innerHTML = rwAsOfLine(data, 'PH & SEA');
    rwSetRangeLabel('rw-phsea-range-label', range, null);
    return;
  }
  const bucket = (data.ranges && data.ranges[range]) || {};
  rwSetRangeLabel('rw-phsea-range-label', range, bucket);
  bars.innerHTML = rwPhSeaBars(bucket.counts || []);
  trend.innerHTML = rwPhSeaTrendTable(bucket.trend || []);
  const allVictims = data.victims || [];
  const victims = bucket.start ? allVictims.filter(v => rwDiscoveredInRange(v.discovered, bucket.start, bucket.end)) : allVictims;
  if (!victims.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="py-2 text-gray-600">No victims recorded yet.</td></tr>';
    showMoreBtn.classList.add('hidden');
  } else {
    rwSetupShowMore(showMoreBtn, victims, (rows) => { tbody.innerHTML = rows.map(rwPhSeaRow).join(''); }, RW_PHSEA_VICTIMS_INITIAL);
  }
  asOf.innerHTML = rwAsOfLine(data, 'PH & SEA');
}

async function loadRwPhSea() {
  const bars = document.getElementById('rw-phsea-bars');
  const data = await rwFetch('/api/ransomware/ph-sea');
  if (!data) { bars.innerHTML = '<p class="text-red-400 text-sm">Could not load.</p>'; return; }
  _rwData.phsea = data;
  renderRwPhSea(data, currentRwRange());
}

function renderRwLatest(data, range) {
  const el = document.getElementById('rw-latest-list');
  const showMoreBtn = document.getElementById('rw-latest-showmore');
  const asOf = document.getElementById('rw-latest-asof');
  if (!data) return;
  if (data.state === 'not_yet_collected') {
    el.innerHTML = '<p class="text-gray-500 text-sm">Not collected yet.</p>';
    showMoreBtn.classList.add('hidden');
    asOf.innerHTML = rwAsOfLine(data, 'Latest victims');
    rwSetRangeLabel('rw-latest-range-label', range, null);
    return;
  }
  const bucket = (data.ranges && data.ranges[range]) || {};
  rwSetRangeLabel('rw-latest-range-label', range, bucket);
  const allVictims = data.victims || [];
  const victims = bucket.start ? allVictims.filter(v => rwDiscoveredInRange(v.discovered, bucket.start, bucket.end)) : allVictims;
  if (!victims.length) {
    el.innerHTML = '<p class="text-gray-500 text-sm">No victims recorded yet.</p>';
    showMoreBtn.classList.add('hidden');
  } else {
    rwSetupShowMore(showMoreBtn, victims, (rows) => { el.innerHTML = rows.map(rwVictimCard).join(''); }, RW_LATEST_VICTIMS_INITIAL);
  }
  asOf.innerHTML = rwAsOfLine(data, 'Latest victims');
}

async function loadRwLatest() {
  const el = document.getElementById('rw-latest-list');
  const data = await rwFetch('/api/ransomware/latest');
  if (!data) { el.innerHTML = '<p class="text-red-400 text-sm">Could not load.</p>'; return; }
  _rwData.latest = data;
  renderRwLatest(data, currentRwRange());
}

// Group Activity keeps its own fixed 7d/30d windows regardless of the
// tab-level range selector (Part 1 still requires real dates in the
// heading, just not driven by the selector - RansomLook only ever hands the
// collector these two fixed windows, so there's no local data to reslice a
// "last 90 days" group-activity ranking from).
function rwDateNDaysAgo(anchorIso, days) {
  const anchor = anchorIso ? new Date(anchorIso) : new Date();
  if (Number.isNaN(anchor.getTime())) return null;
  return new Date(anchor.getTime() - days * 86400000).toISOString().slice(0, 10);
}

function renderRwGroups(data) {
  const t7 = document.getElementById('rw-groups-7d-tbody');
  const t30 = document.getElementById('rw-groups-30d-tbody');
  const more7 = document.getElementById('rw-groups-7d-more');
  const more30 = document.getElementById('rw-groups-30d-more');
  const asOf = document.getElementById('rw-groups-asof');
  const label7 = document.getElementById('rw-groups-7d-range-label');
  const label30 = document.getElementById('rw-groups-30d-range-label');
  if (!data) return;
  const g7 = data.groups_7d || [], g30 = data.groups_30d || [];
  t7.innerHTML = rwGroupsTbody(g7);
  t30.innerHTML = rwGroupsTbody(g30);
  more7.textContent = g7.length > RW_GROUP_ACTIVITY_CAP ? `+${g7.length - RW_GROUP_ACTIVITY_CAP} more not shown` : '';
  more30.textContent = g30.length > RW_GROUP_ACTIVITY_CAP ? `+${g30.length - RW_GROUP_ACTIVITY_CAP} more not shown` : '';
  const anchor = data.as_of || null;
  const end = (anchor || new Date().toISOString()).slice(0, 10);
  if (label7) { const s = rwDateNDaysAgo(anchor, 7); label7.textContent = s ? `(${s} to ${end})` : ''; }
  if (label30) { const s = rwDateNDaysAgo(anchor, 30); label30.textContent = s ? `(${s} to ${end})` : ''; }
  asOf.innerHTML = rwAsOfLine(data, 'Group activity');
}

async function loadRwGroups() {
  const data = await rwFetch('/api/ransomware/groups');
  if (!data) return;
  _rwData.groups = data;
  renderRwGroups(data);
}

async function loadRwMirrors() {
  const el = document.getElementById('rw-mirrors-list');
  const moreEl = document.getElementById('rw-mirrors-groups-more');
  const asOf = document.getElementById('rw-mirrors-asof');
  const data = await rwFetch('/api/ransomware/mirrors');
  if (!data) { el.innerHTML = '<p class="text-red-400 text-sm">Could not load.</p>'; return; }
  _rwData.mirrors = data;
  const result = rwMirrorsList(data.groups);
  el.innerHTML = result.html;
  const hiddenGroups = result.total - result.shown;
  moreEl.textContent = hiddenGroups > 0 ? `+${hiddenGroups} more group(s) not shown` : '';
  asOf.innerHTML = rwAsOfLine(data, 'Leak site health');
}

function renderRwWatchlist(data, range) {
  const tier1Tbody = document.getElementById('rw-watchlist-tier1-tbody');
  const tier2Tbody = document.getElementById('rw-watchlist-tier2-tbody');
  const tier2Toggle = document.getElementById('rw-watchlist-tier2-toggle');
  const asOf = document.getElementById('rw-watchlist-asof');
  if (!data) return;
  const bucket = (data.ranges && data.ranges[range]) || {};
  rwSetRangeLabel('rw-watchlist-range-label', range, bucket);
  const allHits = data.hits || [];
  // "all" keeps every hit including those with no discovered date (some
  // watchlist matches aren't tied to a single named victim) - identical to
  // pre-v3.19.0 coverage. Narrower ranges can only honestly include hits
  // with a discovered date that actually falls inside the window.
  const hits = (bucket.start && range !== 'all')
    ? allHits.filter(h => rwDiscoveredInRange(h.discovered, bucket.start, bucket.end))
    : allHits;
  const tier1 = hits.filter(h => h.tier !== 2);
  const tier2 = hits.filter(h => h.tier === 2);
  tier1Tbody.innerHTML = tier1.map(rwWatchlistRow).join('') || '<tr><td colspan="4" class="py-2 text-gray-600">No hits yet.</td></tr>';
  tier2Tbody.innerHTML = tier2.map(rwWatchlistRow).join('') || '<tr><td colspan="4" class="py-2 text-gray-600">No hits yet.</td></tr>';
  tier2Toggle.textContent = `Tier 2 - ${tier2.length} hit${tier2.length === 1 ? '' : 's'} (noisy by design) - click to expand`;
  asOf.innerHTML = rwAsOfLine(data, 'Watchlist');
}

async function loadRwWatchlist() {
  const data = await rwFetch('/api/ransomware/watchlist');
  if (!data) return;
  _rwData.watchlist = data;
  renderRwWatchlist(data, currentRwRange());
}

(function wireRwWatchlistTier2Toggle() {
  const btn = document.getElementById('rw-watchlist-tier2-toggle');
  const wrap = document.getElementById('rw-watchlist-tier2-wrap');
  if (!btn || !wrap) return;
  btn.addEventListener('click', () => wrap.classList.toggle('hidden'));
})();

// Range-change handler: re-renders every already-fetched panel against the
// newly selected range. Deliberately does NOT call rwFetch anywhere - the
// panels' load*() functions (called once by loadRansomwareTab below) are
// the only place that talks to the network.
function rwApplyRange(range) {
  if (_rwData.pulse) renderRwPulse(_rwData.pulse, range);
  if (_rwData.map) renderRwMap(_rwData.map, range);
  if (_rwData.phsea) renderRwPhSea(_rwData.phsea, range);
  if (_rwData.latest) renderRwLatest(_rwData.latest, range);
  if (_rwData.watchlist) renderRwWatchlist(_rwData.watchlist, range);
}

var _rwLastLoadedAt = 0;
function loadRansomwareTab() {
  const now = Date.now();
  if (now - _rwLastLoadedAt < 2 * 60 * 1000) return; // avoid refetch spam on rapid tab switching
  _rwLastLoadedAt = now;
  loadRwStatusBanner();
  loadRwPulse();
  loadRwMap();
  loadRwPhSea();
  loadRwLatest();
  loadRwGroups();
  loadRwMirrors();
  loadRwWatchlist();
}

// ---- PDF export ----

function downloadRansomwarePdf() {
  try {
    if (!fePdfReady()) { alert('PDF library did not load, reload the page and try again.'); return; }
    const st = fePdfNew();
    const stamp = fePdfUtcStamp();
    feBrandHeader(st, 'Ransomware Watch Report', [
      'Generated ' + stamp,
      'Every entry below is a claim posted by a ransomware group, not a confirmed fact. Verify independently before acting.',
    ]);

    const range = currentRwRange();
    const rangeLabel = RW_RANGE_LABELS[range] || range;

    const pulse = _rwData.pulse;
    if (pulse && pulse.state !== 'not_yet_collected') {
      const bucket = (pulse.ranges && pulse.ranges[range]) || {};
      feHeading(st, 'Global Pulse (' + rangeLabel + (bucket.start ? ', ' + bucket.start + ' to ' + bucket.end : '') + ')');
      feKeyVal(st, 'Victims', bucket.victims);
      feKeyVal(st, 'Active groups', bucket.active_groups);
      feKeyVal(st, 'Countries hit', bucket.countries_hit);
      feKeyVal(st, 'All tracked victims, ' + (pulse.data_start || '?') + ' to ' + (pulse.as_of_date || '?'), pulse.total_victims_tracked);
      if (pulse.infostealer_sample_line) feKeyVal(st, 'Credential exposure', pulse.infostealer_sample_line);
    }

    const phsea = _rwData.phsea;
    const phseaBucket = phsea && phsea.ranges ? phsea.ranges[range] : null;
    if (phsea && phsea.state !== 'not_yet_collected' && phseaBucket && (phseaBucket.counts || []).length) {
      feHeading(st, 'Philippines and Southeast Asia (' + rangeLabel + ', ' + phseaBucket.start + ' to ' + phseaBucket.end + ')');
      for (const c of phseaBucket.counts) feKeyVal(st, c.country, String(c.count));
    }

    const latest = _rwData.latest;
    const latestBucket = latest && latest.ranges ? latest.ranges[range] : null;
    const latestVictims = latest && latestBucket && latestBucket.start
      ? (latest.victims || []).filter(v => rwDiscoveredInRange(v.discovered, latestBucket.start, latestBucket.end))
      : (latest ? (latest.victims || []) : []);
    if (latest && latest.state !== 'not_yet_collected' && latestVictims.length) {
      feHeading(st, 'Latest Victims (claims, not confirmed) - ' + rangeLabel);
      for (const v of latestVictims.slice(0, 25)) {
        const line = (v.victim_name || 'unknown') + ' - ' + (v.group_name || 'unknown group') + ' - ' +
          (v.country || '?') + ' - ' + (v.discovered || '').slice(0, 10) +
          (v.corroborated ? ' [corroborated]' : ' [single-source]');
        feText(st, line, { size: 8.5, mono: true });
      }
    }

    const groups = _rwData.groups;
    if (groups && (groups.groups_7d || []).length) {
      feHeading(st, 'Group Activity, 7 days');
      for (const g of groups.groups_7d.slice(0, 15)) feKeyVal(st, g.group_name, String(g.post_count));
    }

    feFooterAll(st, [
      'Victim/group/press data: ransomware.live (non-commercial attribution). Mirror/activity/watchlist data: RansomLook, CC BY 4.0.',
      'Generated by FalconEye - ' + (FE_CONFIG.siteOrigin || 'FalconEye').replace(/^https?:\/\//, '') + ' - ' + stamp,
    ]);

    st.doc.save('falconeye-ransomware-watch-' + fePdfDate() + '.pdf');
  } catch (e) {
    console.error('Ransomware Watch PDF failed:', e);
    alert('Could not generate the PDF: ' + e.message);
  }
}

(function wireRansomwarePdfButton() {
  const btn = document.getElementById('rw-pdf-btn');
  if (btn) btn.addEventListener('click', downloadRansomwarePdf);
})();

// ============================================================================
//  v3.17.0: company search + country lookup. Both call live FalconEye
//  endpoints that themselves call ransomware.live PRO on demand (guarded,
//  cached, rate-limited server-side) - unlike every panel above, which is
//  collector-only. Both render through the SAME rwVictimCard()/rwPhSeaRow()
//  used elsewhere - no new card/row variants (Part 3 of the brief).
// ============================================================================

function rwDebounce(fn, ms) {
  var t = null;
  return function () {
    var args = arguments;
    clearTimeout(t);
    t = setTimeout(function () { fn.apply(null, args); }, ms);
  };
}

// ---- Company search ----

async function runRwSearch(q) {
  const statusEl = document.getElementById('rw-search-status');
  const resultsEl = document.getElementById('rw-search-results');
  const trimmed = (q || '').trim();
  if (trimmed.length < 3) {
    statusEl.textContent = '';
    resultsEl.innerHTML = '';
    return;
  }
  statusEl.textContent = 'Searching ransomware.live…';
  const data = await rwFetch('/api/ransomware/search?q=' + encodeURIComponent(trimmed));
  if (!data) {
    statusEl.innerHTML = '<span class="text-red-400">Search failed. Try again.</span>';
    resultsEl.innerHTML = '';
    return;
  }
  if (data.rate_limited) {
    statusEl.innerHTML = '<span class="text-amber-500">Search rate limit reached. Wait a moment and try again.</span>';
    resultsEl.innerHTML = '';
    return;
  }
  let statusHtml = '';
  if (data.degraded) {
    statusHtml = '<span class="text-amber-500">' + escapeHtml(data.degraded_note || 'ransomware.live is unavailable; showing local partial cache.') + '</span>';
  } else if (data.cache_hit) {
    statusHtml = '<span class="text-gray-600">Cached result (searched again within the last hour).</span>';
  } else {
    statusHtml = '<span class="text-gray-600">Live result from ransomware.live.</span>';
  }
  if (data.truncated) {
    statusHtml += ' <span class="text-gray-600">Showing first 100 results.</span>';
  }
  statusEl.innerHTML = statusHtml;

  if (data.zero_result_note) {
    resultsEl.innerHTML = '<p class="text-gray-500 text-sm">' + escapeHtml(data.zero_result_note) + '</p>';
    return;
  }
  resultsEl.innerHTML = (data.victims || []).map(rwVictimCard).join('');
}

(function wireRwSearch() {
  const input = document.getElementById('rw-search-input');
  if (!input) return;
  const debounced = rwDebounce(function () { runRwSearch(input.value); }, 400);
  input.addEventListener('input', debounced);
})();

// ---- Country lookup ----

function rwCountryProvenanceLine(data) {
  if (data.coverage_state === 'standing_scope') {
    return data.last_fetched
      ? '<span>Continuously collected · as of ' + rwTimeAgo(data.last_fetched) + '</span>'
      : '<span class="text-gray-600">Continuously collected · collector has not run yet</span>';
  }
  if (data.coverage_state === 'not_yet_queried') {
    let note = '<span class="text-gray-600">Not yet queried.</span>';
    if (data.rate_limited) note += ' <span class="text-amber-500">Rate limit reached, try again shortly.</span>';
    if (data.upstream_status === 'unavailable') note += ' <span class="text-amber-500">ransomware.live is currently unreachable.</span>';
    return note;
  }
  // cached | fetched_now
  const verb = data.coverage_state === 'fetched_now' ? 'Fetched just now, on demand' : 'Fetched on demand';
  let line = '<span>' + verb + (data.last_fetched ? (' · ' + rwTimeAgo(data.last_fetched)) : '') + '</span>';
  if (data.rate_limited) line += ' <span class="text-amber-500">(showing cached data, rate limit reached)</span>';
  if (data.upstream_status === 'unavailable') line += ' <span class="text-amber-500">(showing cached data, ransomware.live unavailable)</span>';
  return line;
}

async function runRwCountryLookup(cc) {
  const statusEl = document.getElementById('rw-country-status');
  const tbody = document.getElementById('rw-country-results-tbody');
  cc = (cc || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) {
    statusEl.innerHTML = '<span class="text-red-400">Enter a 2-letter ISO country code.</span>';
    return;
  }
  statusEl.textContent = 'Checking ' + cc + '…';
  tbody.innerHTML = '';
  const data = await rwFetch('/api/ransomware/country/' + encodeURIComponent(cc));
  if (!data) {
    statusEl.innerHTML = '<span class="text-red-400">Lookup failed. Try again.</span>';
    return;
  }
  statusEl.innerHTML = rwCountryProvenanceLine(data);
  if (!data.victims || !data.victims.length) {
    const emptyMsg = data.coverage_state === 'not_yet_queried' ? 'Not yet queried.' : 'Checked, zero victims found.';
    tbody.innerHTML = '<tr><td colspan="7" class="py-2 text-gray-600">' + escapeHtml(emptyMsg) + '</td></tr>';
    return;
  }
  tbody.innerHTML = data.victims.map(rwPhSeaRow).join('');
}

// v3.19.0: single <select> replaces the old quick-buttons + text input +
// Check button. Two <optgroup>s (Continuously monitored / All countries),
// ISO code plus name; selecting fires the lookup immediately. Names are
// pulled from the same vendored topojson the World Map already uses (via
// RW_ISO_NUMERIC_TO_ALPHA2) rather than hand-maintaining a second country
// list - falls back to the code alone if the topojson fetch ever fails, so
// the monitored group (the one item 4 requires to always work) still
// degrades to something usable.
var RW_SEA_COUNTRY_FALLBACK_NAMES = {
  PH: 'Philippines', SG: 'Singapore', MY: 'Malaysia', ID: 'Indonesia',
  TH: 'Thailand', VN: 'Vietnam', HK: 'Hong Kong', TW: 'Taiwan',
};

async function rwEnsureTopoLoaded() {
  if (_rwTopoCache) return _rwTopoCache;
  try {
    const resp = await fetch('/static/lib/world-countries-50m.json');
    _rwTopoCache = await resp.json();
  } catch (e) { /* leave null - callers degrade gracefully */ }
  return _rwTopoCache;
}

async function rwBuildCountrySelectOptions() {
  const select = document.getElementById('rw-country-select');
  if (!select) return;
  const topo = await rwEnsureTopoLoaded();
  const names = {};
  if (topo && topo.objects && topo.objects.countries) {
    for (const geom of topo.objects.countries.geometries) {
      const a2 = RW_ISO_NUMERIC_TO_ALPHA2[String(geom.id).padStart(3, '0')];
      const name = geom.properties && geom.properties.name;
      if (a2 && name) names[a2] = name;
    }
  }
  const monitoredHtml = RW_SEA_COUNTRIES.map(cc =>
    `<option value="${cc}">${escapeHtml(cc)}, ${escapeHtml(names[cc] || RW_SEA_COUNTRY_FALLBACK_NAMES[cc] || cc)}</option>`
  ).join('');
  const otherCodes = Object.keys(names)
    .filter(cc => !RW_SEA_COUNTRIES.includes(cc))
    .sort((a, b) => names[a].localeCompare(names[b]));
  const othersHtml = otherCodes.map(cc =>
    `<option value="${cc}">${escapeHtml(cc)}, ${escapeHtml(names[cc])}</option>`
  ).join('');
  const current = select.value;
  select.innerHTML = '<option value="">Select a country&hellip;</option>' +
    `<optgroup label="Continuously monitored">${monitoredHtml}</optgroup>` +
    `<optgroup label="All countries">${othersHtml}</optgroup>`;
  if (current) select.value = current;
}

(function wireRwCountryLookup() {
  const select = document.getElementById('rw-country-select');
  if (!select) return;
  rwBuildCountrySelectOptions();
  select.addEventListener('change', () => {
    if (select.value) runRwCountryLookup(select.value);
  });
})();


// Render the reputation source notice once, on load, so it is visible before
// anyone runs a lookup rather than after an unexplained verdict.
(function showReputationSourceNotice() {
  const el = document.getElementById('ip-source-notice');
  if (el) el.innerHTML = renderReputationSourceNotice();
})();


// Refresh: re-query every source for this target, bypassing the cache and
// replacing the cached row. Delegated, because the controls live inside result
// markup that is rebuilt on every render.
//
// Each kind re-enters the tab's own lookup path rather than calling the API
// directly, so the refresh is rate limited, rendered and cached exactly like a
// fresh lookup. Needed in practice by a self-hoster who had just added API
// keys and was still being served the pre-key cached answer.
document.addEventListener('click', async (e) => {
  const btn = e.target.closest && e.target.closest('.fe-refresh-btn');
  if (!btn) return;
  const kind = btn.dataset.refreshKind;
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = 'Refreshing...';
  _feRefreshOnce = true;
  try {
    if (kind === 'ip') {
      await runIpLookup();
    } else if (kind === 'domain') {
      await runDomainLookup();
    } else if (kind === 'email') {
      document.getElementById('email-header-btn')?.click();
    }
  } catch (err) {
    console.error('Refresh failed:', err);
  } finally {
    // The card is usually replaced by now; restore only if this node survived.
    _feRefreshOnce = false;
    if (btn.isConnected) {
      btn.disabled = false;
      btn.innerHTML = original;
    }
  }
});

// ============================================================================
//  Route Map (v3.35.0)
//
//  Three ways to get a trace, one render. The primary path asks a RIPE Atlas
//  probe on the user's own network; the Advanced section below the result
//  takes a pasted trace or a trace the user ran themselves and piped to the
//  ingest endpoint. All three return the same per-hop shape from
//  /api/routemap/*, so everything below the fetch boundary is shared.
//
//  No map is drawn until an origin exists, because a path drawn from nowhere
//  is not the thing this tab is for. The origin comes from the browser's own
//  geolocation (rounded to about 10 km HERE, before it is sent), or from the
//  picker, and is remembered in localStorage so a returning visitor is not
//  asked again.
// ============================================================================

const RM = (id) => document.getElementById(id);
const RM_STORE_KEY = 'fe_routemap_origin';
// One colour per hop source the engine can emit (routemap_engine.geo SOURCE_*;
// tests/unit/test_routemap_ui_sources.py fails if the engine adds one this map,
// the legend or the Source help text does not know). anycast and neighbours
// arrived with engine 0.8.0 (v3.41.0).
const RM_SRC_COLOR = { hoiho: '#4ade80', 'site-code': '#a78bfa', 'ip-db': '#60a5fa',
                       anycast: '#f472b6', neighbours: '#2dd4bf',
                       local: '#9ca3af', unresolved: '#f87171', origin: '#fbbf24' };
// The map legend, on screen and in the PNG export: every source that draws a marker.
const RM_LEGEND = [
  ['origin', 'you'],
  ['hoiho', 'hostname (Hoiho)'],
  ['site-code', 'carrier site code'],
  ['ip-db', 'IP database'],
  ['anycast', 'anycast destination'],
  ['neighbours', 'inferred from neighbours'],
];
// Markers closer than this on screen become one numbered cluster. Collapsing by
// city name alone is not enough: Santa Clara and San Jose are different cities
// 20 km apart whose markers sit on top of each other at world zoom.
const RM_CLUSTER_PX = 14;

var _rmOrigin = null;
var _rmTopo = null;
var _rmLast = null;
var _rmPendingTarget = null;
var _rmPoll = null;
var _rmInit = false;
var _rmCurOs = 'windows';
var _rmCaps = null;

function rmShow(id) { RM(id) && RM(id).classList.remove('hidden'); }
function rmHide(id) { RM(id) && RM(id).classList.add('hidden'); }
function rmRound1(n) { return Math.round(n * 10) / 10; }

async function rmApi(path, options) {
  const resp = await fetch(path, options);
  let body = null;
  try { body = await resp.json(); } catch (e) { body = null; }
  if (!resp.ok) {
    const err = new Error('request failed');
    err.status = resp.status;
    err.detail = body && body.detail;
    throw err;
  }
  if (body && typeof body === 'object') body.__status = resp.status;
  return body;
}

// ---- origin ---------------------------------------------------------------

function rmSetOrigin(lat, lon, source, label) {
  const rLat = rmRound1(lat), rLon = rmRound1(lon);
  _rmOrigin = { lat: rLat, lon: rLon, source, label: label || `${rLat}, ${rLon}` };
  rmRenderOriginLine();
  rmHide('rm-loc-modal'); rmHide('rm-picker');
  try { localStorage.setItem(RM_STORE_KEY, JSON.stringify(_rmOrigin)); } catch (e) {}
  if (_rmPendingTarget) rmRunAtlas();
}

function rmRenderOriginLine() {
  if (!_rmOrigin) return;
  RM('rm-origin-city').textContent = _rmOrigin.label;
  RM('rm-origin-coords').textContent = `${_rmOrigin.lat}, ${_rmOrigin.lon}`;
  rmShow('rm-origin-line');
}

function rmRestoreOrigin() {
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(RM_STORE_KEY) || 'null'); } catch (e) {}
  if (!saved) return false;
  const { lat, lon, label, source } = saved;
  if (typeof lat !== 'number' || typeof lon !== 'number'
      || !isFinite(lat) || !isFinite(lon)
      || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
    try { localStorage.removeItem(RM_STORE_KEY); } catch (e) {}
    return false;
  }
  _rmOrigin = { lat, lon, label: label || `${lat}, ${lon}`,
                source: source || 'remembered from last time' };
  rmRenderOriginLine();
  return true;
}

function rmOpenPicker(reason) {
  ['rm-denied-note', 'rm-timeout-note', 'rm-unsupported-note'].forEach(rmHide);
  if (reason === 'denied') rmShow('rm-denied-note');
  if (reason === 'timeout') rmShow('rm-timeout-note');
  if (reason === 'unsupported') rmShow('rm-unsupported-note');
  rmHide('rm-loc-modal');
  rmShow('rm-picker');
  rmLoadGuess();
  rmDrawPickMap();
}

async function rmLoadGuess() {
  try {
    const guess = await rmApi('/api/routemap/origin-guess');
    if (!guess || !guess.available) { rmHide('rm-guess'); return; }
    RM('rm-guess-label').textContent = guess.display;
    RM('rm-guess-coords').textContent = `${guess.lat}, ${guess.lon}`;
    RM('rm-guess-use').onclick = () =>
      rmSetOrigin(guess.lat, guess.lon, 'from your IP address', guess.display);
    rmShow('rm-guess');
  } catch (e) { rmHide('rm-guess'); }
}

function rmAskBrowser() {
  if (!('geolocation' in navigator)) { rmOpenPicker('unsupported'); return; }
  const btn = RM('rm-allow-loc');
  btn.textContent = 'Asking the browser...';
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      btn.textContent = 'Allow location';
      // Rounded HERE, in the browser, before anything is sent anywhere.
      rmSetOrigin(pos.coords.latitude, pos.coords.longitude,
                  'from your browser location');
    },
    (err) => {
      btn.textContent = 'Allow location';
      rmOpenPicker(err && err.code === err.TIMEOUT ? 'timeout' : 'denied');
    },
    { timeout: 10000, maximumAge: 600000 }
  );
}

// ---- target ---------------------------------------------------------------

// A domain, a full URL or an IP, because that is what an investigator has in
// hand. A URL is reduced to its host so everything downstream sees a hostname.
function rmNormaliseTarget(raw) {
  let text = (raw || '').trim();
  if (!text) return { error: 'Enter a domain, website or IP address to trace to.' };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    try { text = new URL(text).hostname; }
    catch (e) { return { error: 'That does not look like a valid URL.' }; }
  }
  text = text.replace(/^\/+/, '').split('/')[0].split('?')[0].split('#')[0];
  if (text.includes('@')) text = text.split('@').pop();
  if (!/^[0-9a-f]*:[0-9a-f:]+$/i.test(text)) text = text.split(':')[0];
  text = text.replace(/\.$/, '');
  if (!text) return { error: 'Enter a domain, website or IP address to trace to.' };
  const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(text);
  const isIPv6 = /^[0-9a-f:]+$/i.test(text) && text.includes(':');
  const isHost = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i.test(text);
  if (!isIPv4 && !isIPv6 && !isHost) {
    return { error: 'The target must be a domain such as example.com, a full URL, or an IP address.' };
  }
  return { target: text.toLowerCase() };
}

// ---- Atlas ----------------------------------------------------------------

function rmResetAtlas() {
  rmHide('rm-atlas'); rmHide('rm-atlas-error'); rmHide('rm-result');
  rmHide('rm-atlas-step2');
  RM('rm-atlas-spin1').classList.remove('hidden'); RM('rm-atlas-tick1').classList.add('hidden');
  RM('rm-atlas-spin2').classList.remove('hidden'); RM('rm-atlas-tick2').classList.add('hidden');
}

async function rmRunAtlas() {
  const target = _rmPendingTarget;
  if (!target || !_rmOrigin) return;
  rmResetAtlas();
  rmShow('rm-atlas');
  try {
    // Returns 202 with a job as soon as the measurement is scheduled. Waiting
    // for the measurement itself happens on the server, in the background:
    // it is longer than nginx and gunicorn will hold a request open.
    const body = await rmApi('/api/routemap/trace', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, origin_lat: _rmOrigin.lat, origin_lon: _rmOrigin.lon }),
    });
    RM('rm-atlas-spin1').classList.add('hidden');
    RM('rm-atlas-tick1').classList.remove('hidden');
    const probe = body.probe || {};
    RM('rm-atlas-probe').textContent =
      `#${probe.id}${probe.asn ? `, AS${probe.asn}` : ''}${probe.city ? `, ${probe.city}` : ''}`;
    rmShow('rm-atlas-step2');
    _rmPollKey = body.poll_key;
    rmStartPolling(body.token, () => {
      RM('rm-atlas-spin2').classList.add('hidden');
      RM('rm-atlas-tick2').classList.remove('hidden');
    });
  } catch (err) {
    const detail = err.detail || {};
    rmAtlasFail(detail.kind || 'failed', detail.message
      || 'The Atlas measurement could not be run.');
  } finally {
    _rmPendingTarget = null;
  }
}

// The one yellow banner. Every message goes through here, so the preview of an
// unreadable upload is never left sitting under an unrelated message.
function rmBanner(title, body, received, formats) {
  RM('rm-atlas-error-title').textContent = title;
  RM('rm-atlas-error-body').textContent = body || '';
  const lines = (received || []).slice(0, 3);
  RM('rm-atlas-error-received').textContent = lines.join('\n');
  RM('rm-atlas-error-received-wrap').classList.toggle('hidden', !lines.length);
  RM('rm-atlas-error-formats').textContent = formats || '';
  RM('rm-atlas-error-formats').classList.toggle('hidden', !formats);
  rmShow('rm-atlas-error');
}

const RM_SUPPORTED_FORMATS = 'Supported: Windows tracert (with or without -d), '
  + 'Unix traceroute (with or without -n), and mtr --report / --report-wide.';

// The first non-blank lines of a trace, capped the way the server caps them.
function rmFirstLines(text, n) {
  return (text || '').split(/\r?\n/)
    .map(l => l.replace(/\s+$/, '')).filter(l => l.trim())
    .slice(0, n || 3).map(l => l.slice(0, 200));
}

/* Text arrived but is not a trace. Usually it is a tool's own error, such as
   mtr refusing to run without root on macOS, so the banner shows what was
   received rather than blaming an Atlas measurement that never ran. */
function rmUnreadableTrace(source, message, received) {
  rmHide('rm-atlas'); rmHide('rm-result');
  // The engine's message ends with its own list of formats. It is split off so
  // the formats line is always shown, and shown once.
  let text = (message || '').trim();
  const cut = text.indexOf('Supported:');
  if (cut >= 0) text = text.slice(0, cut).trim();
  text = text ? text[0].toUpperCase() + text.slice(1) : 'That is not traceroute output.';
  rmBanner(source === 'paste' ? 'Could not read the pasted trace'
                              : 'Could not read the uploaded trace',
           text, received, RM_SUPPORTED_FORMATS);
  RM('rm-advanced').open = true;
}

function rmAtlasFail(kind, message) {
  rmHide('rm-atlas');
  const titles = {
    disabled: 'Atlas tracing is switched off on this instance.',
    credits: 'Tracing is temporarily unavailable.',
    auth: 'Tracing is temporarily unavailable.',
    noprobe: 'No RIPE Atlas probe was available near you.',
    failed: 'The Atlas measurement did not complete.',
  };
  const title = titles[kind] || titles.failed;
  // The server's message is often the same sentence as the title (an instance
  // with Atlas off says exactly that), so it is only added when it says
  // something the title did not.
  const detail = (message && message.trim() !== title.trim()) ? message + ' ' : '';
  rmBanner(title, detail + 'You can still run the trace yourself below.');
  // Open Advanced with the target carried over, so the fallback costs no retyping.
  RM('rm-advanced').open = true;
  const target = RM('rm-main-target').value.trim();
  if (target) RM('rm-target').value = target;
  // Fall back to whichever path this instance can actually complete.
  rmSetMode(_rmUploadAvailable ? 'run' : 'paste');
}

// ---- the map --------------------------------------------------------------

async function rmTopo() {
  if (!_rmTopo) _rmTopo = await (await fetch('/static/lib/world-countries-50m.json')).json();
  return _rmTopo;
}

// Where to cut the world. A Natural Earth projection splits the globe at 180
// degrees by default, straight through the Pacific, so a Manila to California
// path is drawn leaving one edge and re-entering the other: correct and
// unreadable. The cut is moved behind the route by centring on the circular
// mean of the points' longitudes (circular, because averaging 170 and -170
// arithmetically gives 0, the exact wrong answer).
function rmCentreLongitude(points) {
  if (!points || !points.length) return 0;
  let x = 0, y = 0;
  for (const p of points) {
    const r = p.lon * Math.PI / 180;
    x += Math.cos(r); y += Math.sin(r);
  }
  if (Math.abs(x) < 1e-9 && Math.abs(y) < 1e-9) return 0;
  return Math.atan2(y, x) * 180 / Math.PI;
}

/* Build a map into a container. One builder for the on-screen map, the origin
   picker and the export, so what you export is what you were looking at, drawn
   at a size that fits the whole route.

   `fit` picks the framing:
     "world"  the whole globe, which is the familiar default view
     "route"  tight around every placed marker, which is what an export wants
              regardless of where the user has panned to. */
async function rmBaseMap(containerId, height, centreLon, opts) {
  const el = typeof containerId === 'string' ? RM(containerId) : containerId;
  if (!el || !window.d3 || !window.topojson) return null;
  opts = opts || {};
  const t = await rmTopo();
  const geo = topojson.feature(t, t.objects.countries);
  const w = opts.width || el.clientWidth || 800;
  const h = height || opts.height || el.clientHeight || 420;
  el.innerHTML = '';
  const svg = d3.select(el).append('svg')
    .attr('viewBox', `0 0 ${w} ${h}`)
    .attr('width', opts.width || '100%')
    .attr('height', opts.height || '100%');

  const projection = d3.geoNaturalEarth1().rotate([-(centreLon || 0), 0]);
  if (opts.fitTo) {
    // Frame the route itself, with padding so markers are not on the edge.
    const pad = opts.pad == null ? 48 : opts.pad;
    // The export draws its legend and credits over the bottom of the map, so
    // it asks for more room there than on the other sides.
    const padBottom = opts.padBottom == null ? pad : opts.padBottom;
    projection.fitExtent([[pad, pad], [w - pad, h - padBottom]], opts.fitTo);
    // A single-point route (everything in one city) fits to an absurd scale.
    const maxScale = (opts.maxScale == null ? 900 : opts.maxScale);
    if (projection.scale() > maxScale) {
      const centre = d3.geoCentroid(opts.fitTo);
      projection.scale(maxScale).translate([w / 2, h / 2]).center(centre);
    }
  } else {
    projection.fitSize([w, h], geo);
  }

  svg.append('rect').attr('width', w).attr('height', h).attr('fill', '#0f172a');
  // Everything that moves under zoom lives in this group.
  const root = svg.append('g').attr('class', 'rm-zoom-root');
  root.append('g').selectAll('path').data(geo.features).join('path')
    .attr('d', d3.geoPath(projection)).attr('fill', '#1f2937')
    .attr('stroke', '#0a0a0a').attr('stroke-width', 0.4);
  return { svg, root, projection, el, w, h, geo };
}

async function rmDrawPickMap() {
  const base = await rmBaseMap('rm-pick-map', 240, 0);
  if (!base) return;
  const { svg, root, projection } = base;
  svg.style('cursor', 'crosshair');
  const marker = root.append('circle').attr('r', 5).attr('fill', '#fbbf24')
    .attr('stroke', '#0a0a0a').attr('stroke-width', 1.5).style('display', 'none');
  svg.on('click', function (event) {
    const [x, y] = d3.pointer(event, this);
    const inv = projection.invert([x, y]);
    if (!inv) return;
    const lon = rmRound1(inv[0]), lat = rmRound1(inv[1]);
    marker.attr('cx', x).attr('cy', y).style('display', null);
    RM('rm-pick-readout').innerHTML =
      `Selected <span class="text-white font-bold">${lat}, ${lon}</span> ` +
      `<button id="rm-pick-use" class="ml-2 bg-amber-400 text-gray-950 font-bold px-3 py-1 rounded text-xs">Use this point</button>`;
    RM('rm-pick-use').onclick = () => rmSetOrigin(lat, lon, 'point you clicked');
  });
}

function rmCollapse(hops) {
  const out = [];
  for (const h of hops) {
    if (h.lat == null || h.lon == null) continue;
    const prev = out[out.length - 1];
    const key = h.place || `${h.lat},${h.lon}`;
    if (prev && prev.key === key) { prev.hops.push(h); continue; }
    out.push({ key, place: h.place, lat: h.lat, lon: h.lon, source: h.source, hops: [h] });
  }
  return out;
}

function rmClusterOnScreen(points, projection, radiusPx) {
  const limit = radiusPx == null ? RM_CLUSTER_PX : radiusPx;
  const clusters = [];
  for (const p of points) {
    const [x, y] = projection([p.lon, p.lat]);
    const near = clusters.find(c =>
      Math.hypot(c.x - x, c.y - y) <= limit && !c.isOrigin && !p.isOrigin);
    if (near) { near.members.push(p); continue; }
    clusters.push({ x, y, members: [p], isOrigin: !!p.isOrigin });
  }
  return clusters;
}

/* The ordered markers of a route: the origin first, then each placed hop,
   consecutive hops in one place collapsed into one marker. */
function rmRoutePoints(data) {
  const origin = data.origin || {};
  const markers = rmCollapse(data.hops || []);
  if (origin.lat == null) return markers;
  const originMarker = { key: '__origin', place: origin.label, lat: origin.lat,
                         lon: origin.lon, source: 'origin', hops: [], isOrigin: true };
  return [originMarker, ...markers.filter(m =>
    !(Math.abs(m.lat - origin.lat) < 0.2 && Math.abs(m.lon - origin.lon) < 0.2))];
}

function rmRouteGeoJson(points) {
  return { type: 'MultiPoint', coordinates: points.map(p => [p.lon, p.lat]) };
}

/* Paint the route onto a prepared base map. Shared by the screen and the
   export, so they cannot drift. */
function rmPaintRoute(base, data, points, opts) {
  opts = opts || {};
  const { root, projection, el } = base;
  const scale = opts.scale || 1;

  root.append('path')
    .datum({ type: 'LineString', coordinates: points.map(p => [p.lon, p.lat]) })
    .attr('d', d3.geoPath(projection))
    .attr('fill', 'none').attr('stroke', '#fbbf24')
    .attr('stroke-width', 1.6 * scale).attr('stroke-opacity', 0.85);

  const clusters = rmClusterOnScreen(points, projection, RM_CLUSTER_PX * scale);
  const g = root.append('g');
  let tip = null;
  if (!opts.static) {
    tip = d3.select(el).append('div')
      .style('position', 'absolute').style('pointer-events', 'none').style('opacity', 0)
      .style('background', '#111827').style('color', '#f3f4f6')
      .style('border', '1px solid #374151').style('border-radius', '4px')
      .style('padding', '5px 8px').style('font-size', '11px').style('z-index', 10)
      .style('max-width', '280px');
  }

  const drawn = [];
  clusters.forEach((c, i) => {
    // On the globe a marker on the far side is not drawn; numbering still
    // counts it, so a marker keeps its number in both views.
    if (opts.isVisible && !opts.isVisible(c)) return;
    const multi = c.members.length > 1;
    const circle = g.append('circle')
      .attr('cx', c.x).attr('cy', c.y)
      .attr('r', (c.isOrigin ? 6 : (multi ? 7 : 4.5)) * scale)
      .attr('fill', c.isOrigin ? RM_SRC_COLOR.origin : (RM_SRC_COLOR[c.members[0].source] || '#9ca3af'))
      .attr('stroke', '#0a0a0a').attr('stroke-width', 1.5 * scale);
    if (tip) {
      circle
        .on('mousemove', function (event) {
          const r = el.getBoundingClientRect();
          const html = c.isOrigin
            ? `<strong>${escapeHtml(c.members[0].place || 'your location')}</strong><br>where you are`
            : c.members.map(m =>
                `<strong>${escapeHtml(m.place || 'unknown')}</strong> ` +
                `<span style="color:${RM_SRC_COLOR[m.source] || '#9ca3af'}">${escapeHtml(m.source)}</span><br>` +
                `hop ${m.hops.map(x => x.hop).join(', ')}`).join('<hr style="border-color:#374151;margin:3px 0">');
          tip.style('opacity', 1).html(html)
            .style('left', (event.clientX - r.left + 12) + 'px')
            .style('top', (event.clientY - r.top + 12) + 'px');
        })
        .on('mouseleave', () => tip.style('opacity', 0));
    }
    if (opts.onSelect && !c.isOrigin) {
      const hopsHere = c.members.flatMap(m => m.hops.map(x => x.hop));
      circle.style('cursor', 'pointer')
        .on('click', (event) => { event.stopPropagation(); opts.onSelect(hopsHere[hopsHere.length - 1]); });
    }
    drawn.push({ c, i, multi, r: (c.isOrigin ? 6 : (multi ? 7 : 4.5)) * scale });
  });

  // Labels go on in a second pass, over every marker, so no marker drawn later
  // can cover part of one (v3.42.1 left a stray "-" where a hop number sat
  // under a cluster badge). A cluster's count sits inside its own badge; any
  // other label takes the first spot beside its marker that touches no marker,
  // and is left out when there is none (the number is in the tooltip and the
  // table).
  const circles = drawn.map(d => ({ x: d.c.x, y: d.c.y, r: d.r }));
  for (const d of drawn) {
    const { c, i, multi } = d;
    const text = c.isOrigin ? 'you' : (multi ? String(c.members.length) : String(i));
    const size = (multi ? 8 : 9) * scale;
    const spot = multi ? { x: c.x, y: c.y + 3 * scale, anchor: 'middle' }
      : rmLabelSpot(c, circles.filter(o => o.x !== c.x || o.y !== c.y), text, size, scale);
    if (!spot) continue;
    g.append('text')
      .attr('x', spot.x).attr('y', spot.y)
      .attr('text-anchor', spot.anchor)
      .attr('fill', multi ? '#0a0a0a' : '#e5e7eb')
      .attr('font-size', size + 'px')
      .attr('font-family', 'ui-monospace, Menlo, monospace')
      .attr('font-weight', multi ? 'bold' : 'normal')
      .text(text);
  }
  return clusters;
}

/* Where a marker's label goes: above right, below right, above left or below
 * left of the marker, the first whose box touches none of `others` (circles
 * {x, y, r}); null when all four do. The box is estimated from the monospace
 * advance (0.6 em) and the font size. */
function rmLabelSpot(c, others, text, size, scale) {
  const w = text.length * size * 0.6, asc = size * 0.8, desc = size * 0.25;
  const spots = [
    { x: c.x + 7 * scale, y: c.y - 6 * scale, anchor: 'start' },
    { x: c.x + 7 * scale, y: c.y + 6 * scale + asc, anchor: 'start' },
    { x: c.x - 7 * scale, y: c.y - 6 * scale, anchor: 'end' },
    { x: c.x - 7 * scale, y: c.y + 6 * scale + asc, anchor: 'end' },
  ];
  for (const s of spots) {
    const x0 = s.anchor === 'start' ? s.x : s.x - w, x1 = x0 + w;
    const y0 = s.y - asc, y1 = s.y + desc;
    const hit = others.some(o => {
      const nx = Math.max(x0, Math.min(o.x, x1)), ny = Math.max(y0, Math.min(o.y, y1));
      return (nx - o.x) ** 2 + (ny - o.y) ** 2 < (o.r + 1 * scale) ** 2;
    });
    if (!hit) return s;
  }
  return null;
}

/* "1 marker", "2 markers", "0 hops": the count and its noun, singular only for one. */
function rmCount(n, noun) {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

function rmLegendHtml(clusters, data) {
  const clustered = clusters.filter(c => c.members.length > 1).length;
  return `
    ${RM_LEGEND.map(([src, label]) => `<span class="flex items-center gap-1"><span class="inline-block w-2.5 h-2.5 rounded-full" style="background:${RM_SRC_COLOR[src]}"></span>${label}</span>`).join('\n    ')}
    <span class="text-gray-600">${rmCount(clusters.length - 1, 'marker')}, ${rmCount(data.hops.length, 'hop')}${clustered ? `, ${clustered} clustered` : ''}</span>`;
}

var _rmZoom = null;
var _rmZoomRoot = null;
var _rmFitTransform = null;
// Whole map at 1 (the projection already fits the world); about city level at 200.
const RM_ZOOM_EXTENT = [1, 200];

/* What a wheel event means. Browsers report a mouse notch as a whole step
   (deltaMode lines, or about 100 pixels with no sideways part) and a trackpad
   as small pixel deltas, often with a sideways part; a pinch arrives as
   Ctrl+wheel. Returns ['zoom', factor] or ['pan', dx, dy]. */
function rmWheelAction(e) {
  if (e.ctrlKey || e.metaKey) return ['zoom', Math.pow(2, -e.deltaY * (e.deltaMode ? 0.05 : 0.01))];
  const lines = e.deltaMode === 1 ? 16 : (e.deltaMode === 2 ? 400 : 1);
  const dx = e.deltaX * lines, dy = e.deltaY * lines;
  const notch = e.deltaMode !== 0 ||
    (dx === 0 && Math.abs(dy) >= 50 && Number.isInteger(dy));
  if (notch) return ['zoom', Math.pow(1.25, -dy / 100)];
  return ['pan', -dx, -dy];
}

/* Wheel, Safari pinch and keys for a map whose zoom behaviour is getZoom().
   preventDefault on everything handled, so the page itself never zooms or
   scrolls while the pointer is over the map. */
function rmWireMapInput(svg, getZoom, getFit) {
  const node = svg.node();
  const point = (e) => d3.pointer(e, node);
  node.addEventListener('wheel', (e) => {
    e.preventDefault();
    const zoom = getZoom();
    const act = rmWheelAction(e);
    if (act[0] === 'zoom') {
      svg.call(zoom.scaleBy, act[1], point(e));
    } else {
      const k = d3.zoomTransform(node).k;
      svg.call(zoom.translateBy, act[1] / k, act[2] / k);
    }
  }, { passive: false });
  let gestureK = 1;
  node.addEventListener('gesturestart', (e) => {
    e.preventDefault();
    gestureK = d3.zoomTransform(node).k;
  });
  node.addEventListener('gesturechange', (e) => {
    e.preventDefault();
    svg.call(getZoom().scaleTo, gestureK * e.scale, point(e));
  });
  node.addEventListener('gestureend', (e) => e.preventDefault());
  node.addEventListener('keydown', (e) => {
    const zoom = getZoom();
    const k = d3.zoomTransform(node).k;
    const step = 60 / k;
    const keys = {
      // Instant, like the wheel: a transition would also stall in a hidden tab.
      '+': () => svg.call(zoom.scaleBy, 1.4),
      '=': () => svg.call(zoom.scaleBy, 1.4),
      '-': () => svg.call(zoom.scaleBy, 1 / 1.4),
      '0': () => getFit() && svg.call(zoom.transform, getFit()),
      ArrowLeft: () => svg.call(zoom.translateBy, step, 0),
      ArrowRight: () => svg.call(zoom.translateBy, -step, 0),
      ArrowUp: () => svg.call(zoom.translateBy, 0, step),
      ArrowDown: () => svg.call(zoom.translateBy, 0, -step),
    };
    if (keys[e.key] && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      keys[e.key]();
    }
  });
}

async function rmDrawMap(data) {
  if (_rmView === 'globe') return rmDrawGlobe(data);
  const points = rmRoutePoints(data);
  if (!points.length) return;

  const base = await rmBaseMap('rm-map-container', null, rmCentreLongitude(points));
  if (!base) {
    RM('rm-map-container').innerHTML =
      '<p class="text-gray-500 text-sm p-4">Map library did not load.</p>';
    return;
  }
  const clusters = rmPaintRoute(base, data, points, { onSelect: rmSelectHop });
  RM('rm-map-legend').innerHTML = rmLegendHtml(clusters, data);

  // ---- zoom and pan, using d3's own behaviour. No new dependency.
  // d3 handles drag, double-click and touch. The wheel is ours: a mouse wheel
  // zooms, a trackpad's two-finger scroll pans, and a pinch (Ctrl+wheel in
  // Chrome, Edge and Firefox; gesture events in Safari) zooms the map, never
  // the page. Lines and markers keep their on-screen size at every zoom.
  const { svg, root, projection, w, h } = base;
  _rmZoomRoot = root;
  root.selectAll('path').attr('vector-effect', 'non-scaling-stroke');
  _rmZoom = d3.zoom()
    .scaleExtent(RM_ZOOM_EXTENT)
    // Keep the map inside its frame rather than letting it be dragged away.
    .translateExtent([[0, 0], [w, h]])
    .filter((event) => event.type !== 'wheel' && !event.button)
    .on('zoom', (event) => {
      const k = event.transform.k;
      root.attr('transform', event.transform);
      // Counter-scale the furniture so zooming moves the map, not the markers.
      root.selectAll('circle')
        .attr('stroke-width', 1.5 / k)
        .attr('r', function () {
          const base = +this.getAttribute('data-r') ||
            (this.setAttribute('data-r', this.getAttribute('r')),
             +this.getAttribute('r'));
          return base / k;
        });
      root.selectAll('text')
        .attr('font-size', function () {
          const base = +this.getAttribute('data-fs') ||
            (this.setAttribute('data-fs', parseFloat(this.getAttribute('font-size'))),
             parseFloat(this.getAttribute('font-size')));
          return (base / k) + 'px';
        });
    });
  svg.call(_rmZoom).style('cursor', 'grab').style('touch-action', 'none')
    .attr('tabindex', 0).attr('role', 'application')
    .attr('aria-label', 'Route map: drag or scroll to pan, wheel or pinch to zoom, + and - keys zoom, 0 fits the route');
  svg.on('mousedown.cursor', () => svg.style('cursor', 'grabbing'));
  svg.on('mouseup.cursor', () => svg.style('cursor', 'grab'));
  rmWireMapInput(svg, () => _rmZoom, () => _rmFitTransform);

  // The transform that frames the route, precomputed so "fit route" is instant
  // and so the export can use exactly the same framing.
  const xs = points.map(p => projection([p.lon, p.lat])[0]);
  const ys = points.map(p => projection([p.lon, p.lat])[1]);
  const x0 = Math.min(...xs), x1 = Math.max(...xs);
  const y0 = Math.min(...ys), y1 = Math.max(...ys);
  const pad = 40;
  const k = Math.max(RM_ZOOM_EXTENT[0], Math.min(RM_ZOOM_EXTENT[1],
    0.9 / Math.max((x1 - x0 + pad) / w, (y1 - y0 + pad) / h)));
  _rmFitTransform = d3.zoomIdentity
    .translate(w / 2, h / 2).scale(k)
    .translate(-(x0 + x1) / 2, -(y0 + y1) / 2);

  const zoomBy = (factor) => svg.transition().duration(200).call(_rmZoom.scaleBy, factor);
  const wire = (id, fn) => { const b = RM(id); if (b) b.onclick = fn; };
  wire('rm-zoom-in', () => zoomBy(1.6));
  wire('rm-zoom-out', () => zoomBy(1 / 1.6));
  wire('rm-zoom-fit', () =>
    svg.transition().duration(350).call(_rmZoom.transform, _rmFitTransform));
  wire('rm-zoom-reset', () =>
    svg.transition().duration(350).call(_rmZoom.transform, d3.zoomIdentity));
}

/* ---- globe (v3.42.0) ------------------------------------------------------

   The same route on an orthographic globe: drag to turn it, the zoom buttons
   scale it, Fit and Reset turn it back to face the route. Markers, numbers,
   colours and the legend are the flat map's (rmPaintRoute), so the two views
   cannot disagree; a marker on the far side is not drawn. Exports stay on the
   flat map, which shows the whole route at once. */
var _rmView = 'flat';
var _rmGlobe = null;

function rmRouteCentre(points) {
  const lon = rmCentreLongitude(points);
  const lats = points.map(p => p.lat);
  const lat = lats.length ? (Math.min(...lats) + Math.max(...lats)) / 2 : 0;
  return [lon, Math.max(-60, Math.min(60, lat))];
}

async function rmDrawGlobe(data) {
  const el = RM('rm-map-container');
  const points = rmRoutePoints(data);
  if (!el || !points.length) return;
  if (!window.d3 || !window.topojson) {
    el.innerHTML = '<p class="text-gray-500 text-sm p-4">Map library did not load.</p>';
    return;
  }
  const t = await rmTopo();
  const land = topojson.feature(t, t.objects.land);
  const borders = topojson.mesh(t, t.objects.countries, (a, b) => a !== b);
  const w = el.clientWidth || 800;
  const h = el.clientHeight || 420;
  const centre = rmRouteCentre(points);
  const home = [-centre[0], -centre[1]];
  el.innerHTML = '';
  const svg = d3.select(el).append('svg')
    .attr('viewBox', `0 0 ${w} ${h}`).attr('width', '100%').attr('height', '100%')
    .attr('role', 'img').attr('aria-label', 'Route map on a globe: drag to turn it');
  svg.append('rect').attr('width', w).attr('height', h).attr('fill', '#0f172a');
  const projection = d3.geoOrthographic().rotate(home).clipAngle(90);
  projection.fitExtent([[12, 12], [w - 12, h - 12]], { type: 'Sphere' });
  const baseScale = projection.scale();
  const path = d3.geoPath(projection);
  const sphere = svg.append('path').datum({ type: 'Sphere' }).attr('fill', '#0b1220')
    .attr('stroke', '#374151').attr('stroke-width', 1);
  const grat = svg.append('path').datum(d3.geoGraticule10()).attr('fill', 'none')
    .attr('stroke', '#1f2937').attr('stroke-width', 0.5);
  const landPath = svg.append('path').datum(land).attr('fill', '#1f2937');
  const borderPath = svg.append('path').datum(borders).attr('fill', 'none')
    .attr('stroke', '#0a0a0a').attr('stroke-width', 0.4);
  const layer = svg.append('g');
  let clusters = [];
  const visible = (c) => {
    const r = projection.rotate();
    const ll = projection.invert([c.x, c.y]);
    const m = c.members[0];
    return d3.geoDistance([m.lon, m.lat], [-r[0], -r[1]]) < Math.PI / 2 - 0.01 && !!ll;
  };
  const paint = () => {
    [sphere, grat, landPath, borderPath].forEach(p => p.attr('d', path));
    layer.selectAll('*').remove();
    clusters = rmPaintRoute({ root: layer, projection, el }, data, points,
                            { isVisible: visible, onSelect: rmSelectHop });
  };
  paint();
  RM('rm-map-legend').innerHTML = rmLegendHtml(clusters, data);

  let pending = false;
  svg.style('cursor', 'grab').style('touch-action', 'none').call(d3.drag()
    .on('start', () => svg.style('cursor', 'grabbing'))
    .on('drag', (event) => {
      const k = 75 / projection.scale();
      const r = projection.rotate();
      projection.rotate([r[0] + event.dx * k, Math.max(-85, Math.min(85, r[1] - event.dy * k))]);
      if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; paint(); }); }
    })
    .on('end', () => svg.style('cursor', 'grab')));

  const scaleTo = (f) => {
    projection.scale(Math.max(baseScale, Math.min(baseScale * 8, projection.scale() * f)));
    paint();
  };
  const homeView = () => { projection.rotate(home).scale(baseScale); paint(); };
  const wire = (id, fn) => { const b = RM(id); if (b) b.onclick = fn; };
  wire('rm-zoom-in', () => scaleTo(1.4));
  wire('rm-zoom-out', () => scaleTo(1 / 1.4));
  wire('rm-zoom-fit', homeView);
  wire('rm-zoom-reset', homeView);
  _rmGlobe = { projection, paint };
}

function rmSetView(view) {
  _rmView = view === 'globe' ? 'globe' : 'flat';
  [['rm-view-flat', 'flat'], ['rm-view-globe', 'globe']].forEach(([id, v]) => {
    const b = RM(id);
    if (!b) return;
    const on = v === _rmView;
    b.setAttribute('aria-pressed', String(on));
    b.classList.toggle('text-amber-400', on);
    b.classList.toggle('text-gray-400', !on);
  });
  const hint = RM('rm-map-hint');
  if (hint) hint.textContent = _rmView === 'globe'
    ? 'Drag to turn the globe; + and - zoom, Fit faces the route. Exports use the flat map, which shows the whole route at once.'
    : 'Scroll or pinch to zoom, drag to pan. Exports always cover the whole route on the flat map, whatever is on screen.';
  if (_rmLast) rmDrawMap(_rmLast);
}

/* ---- route summary, RTT chart, hop details (v3.42.0) -----------------------

   Every value below comes from the network or a database file, so the
   renderers build DOM nodes and set textContent; none of them assigns
   innerHTML from data (tests/unit/test_routemap_escaping.py checks that). */

function rmEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = String(text);
  return e;
}

function rmCountryName(cc) {
  try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(String(cc)) || String(cc); }
  catch (e) { return String(cc); }
}

function rmHopRange(list) {
  const a = (list || []).filter(n => Number.isFinite(n));
  if (!a.length) return '';
  return a.length === 1 ? 'hop ' + a[0] : 'hops ' + a[0] + ' to ' + a[a.length - 1];
}

function rmShortOrg(org) {
  return String(org || '').split(/[ ,]/)[0];
}

function rmRenderSummary(data) {
  const ap = RM('rm-sum-aspath');
  if (ap) {
    ap.replaceChildren();
    const path = Array.isArray(data.as_path) ? data.as_path : [];
    if (!path.length) {
      ap.append(rmEl('span', 'text-gray-600', (data.databases && data.databases.asn)
        ? 'No hop had a public address the ASN database knows.'
        : 'The ASN database is not installed on this server, so there is no AS path.'));
    }
    path.forEach((p, i) => {
      if (i) ap.append(rmEl('span', 'text-gray-600', '>'));
      const chip = rmEl('span', 'inline-flex flex-col border border-gray-700 rounded px-1.5 py-0.5');
      chip.title = String(p.org || '');
      chip.append(rmEl('span', 'text-gray-200 font-bold', 'AS' + Number(p.asn)),
                  rmEl('span', 'text-[10px] text-gray-500', [rmShortOrg(p.org), rmHopRange(p.hops)].filter(Boolean).join(', ')));
      ap.append(chip);
    });
  }
  const cs = RM('rm-sum-countries');
  if (cs) {
    cs.replaceChildren();
    const list = Array.isArray(data.countries) ? data.countries : [];
    if (!list.length) cs.append(rmEl('span', 'text-gray-600', 'No public hop was placed.'));
    list.forEach((c, i) => {
      if (i) cs.append(rmEl('span', 'text-gray-600', '>'));
      const b = rmEl('span', 'border rounded px-1.5 py-0.5 ' + (c.country_only ? 'border-dashed border-gray-600' : 'border-gray-700'));
      b.append(rmEl('span', 'text-gray-200', rmCountryName(c.cc) + ' '), rmEl('span', 'text-[10px] text-gray-500', rmHopRange(c.hops)));
      if (c.country_only) b.title = 'placed to the country only, not a city';
      cs.append(b);
    });
  }
  const loss = RM('rm-sum-loss');
  if (loss) loss.textContent = (data.loss && data.loss.text) || 'No loss to report.';
  const any = RM('rm-sum-anycast');
  const anyWrap = RM('rm-sum-anycast-wrap');
  if (any && anyWrap) {
    any.textContent = data.anycast || '';
    anyWrap.classList.toggle('hidden', !data.anycast);
  }
  const db = data.databases || {};
  const note = RM('rm-db-note');
  if (note) {
    note.textContent = db.city ? '' : 'The DB-IP City database is not installed on this server, so IP database placements come from RIPEstat and may name only a country.';
    note.classList.toggle('hidden', !!db.city);
  }
  const attrib = RM('rm-attrib');
  if (attrib) {
    const used = !!(db.city || db.asn);
    attrib.classList.toggle('hidden', !used);
    const months = [db.city ? 'City ' + db.city : '', db.asn ? 'ASN ' + db.asn : ''].filter(Boolean).join(', ');
    const m = RM('rm-attrib-months');
    if (m) m.textContent = months ? ', Lite ' + months : '';
  }
}

/* RTT per hop against the physics floor. One drawing for the page and the
   PDF: `opts.print` swaps the theme-following colours for fixed ones, since
   an image rendered off the page cannot read CSS variables. */
function rmRttSvg(data, width, height, opts) {
  opts = opts || {};
  const hops = (data.hops || []).filter(h => Number.isFinite(h.hop));
  const answered = hops.filter(h => Number.isFinite(h.min_rtt_ms));
  if (!answered.length || !window.d3) return null;
  const c = opts.print
    ? { ink: '#111827', faint: '#6b7280', grid: '#e5e7eb', line: '#d97706', floor: '#4b5563', bg: '#ffffff', sel: '#111827' }
    : { ink: 'rgb(var(--g300))', faint: 'rgb(var(--g500))', grid: 'rgb(var(--g800))', line: 'rgb(var(--am400))', floor: 'rgb(var(--g400))', bg: 'none', sel: 'rgb(var(--wht))' };
  const lastHop = Math.max(...answered.map(h => h.hop));
  const floors = hops.filter(h => Number.isFinite(h.rtt_floor_ms));
  const top = Math.max(10, ...answered.map(h => h.min_rtt_ms), ...floors.map(h => h.rtt_floor_ms)) * 1.1;
  const m = { l: 44, r: 12, t: 10, b: 22 };
  const x = d3.scaleLinear().domain([1, Math.max(2, lastHop)]).range([m.l, width - m.r]);
  const y = d3.scaleLinear().domain([0, top]).nice(4).range([height - m.b, m.t]);
  const ns = 'http://www.w3.org/2000/svg';
  const svgNode = document.createElementNS(ns, 'svg');
  const svg = d3.select(svgNode).attr('xmlns', ns).attr('viewBox', `0 0 ${width} ${height}`)
    .attr('width', opts.print ? width : '100%').attr('height', opts.print ? height : null)
    .attr('role', 'img').attr('aria-label', 'Measured minimum RTT per hop against the lowest RTT each placement allows');
  if (opts.print) svg.append('rect').attr('width', width).attr('height', height).attr('fill', c.bg);
  const font = 'ui-monospace, Menlo, monospace';
  y.ticks(4).forEach(v => {
    svg.append('line').attr('x1', m.l).attr('x2', width - m.r).attr('y1', y(v)).attr('y2', y(v))
      .style('stroke', c.grid).attr('stroke-width', 1);
    svg.append('text').attr('x', m.l - 6).attr('y', y(v) + 3).attr('text-anchor', 'end')
      .attr('font-size', 10).attr('font-family', font).style('fill', c.faint).text(v + ' ms');
  });
  const xt = x.ticks(Math.min(10, lastHop)).filter(Number.isInteger);
  xt.forEach(v => svg.append('text').attr('x', x(v)).attr('y', height - 6).attr('text-anchor', 'middle')
    .attr('font-size', 10).attr('font-family', font).style('fill', c.faint).text(v === xt[0] ? 'hop ' + v : v));
  // Silent hops: a dotted bridge between the answering hops either side.
  for (let i = 1; i < answered.length; i++) {
    const a = answered[i - 1], b = answered[i];
    if (b.hop - a.hop > 1) {
      svg.append('line').attr('x1', x(a.hop)).attr('y1', y(a.min_rtt_ms)).attr('x2', x(b.hop)).attr('y2', y(b.min_rtt_ms))
        .style('stroke', c.faint).attr('stroke-width', 1).attr('stroke-dasharray', '1 3');
    }
  }
  const runs = [];
  answered.forEach((h, i) => {
    if (!i || h.hop - answered[i - 1].hop > 1) runs.push([]);
    runs[runs.length - 1].push(h);
  });
  const line = d3.line().x(h => x(h.hop)).y(h => y(h.min_rtt_ms));
  runs.forEach(r => svg.append('path').attr('d', line(r)).attr('fill', 'none').style('stroke', c.line).attr('stroke-width', 2));
  if (floors.length > 1) {
    svg.append('path').attr('d', d3.line().x(h => x(h.hop)).y(h => y(h.rtt_floor_ms))(floors))
      .attr('fill', 'none').style('stroke', c.floor).attr('stroke-width', 1.5).attr('stroke-dasharray', '5 4');
  }
  floors.forEach(h => svg.append('circle').attr('cx', x(h.hop)).attr('cy', y(h.rtt_floor_ms)).attr('r', 2)
    .style('fill', c.floor));
  answered.forEach(h => {
    const isSel = !opts.print && h.hop === _rmSelected;
    const dot = svg.append('circle').attr('cx', x(h.hop)).attr('cy', y(h.min_rtt_ms)).attr('r', isSel ? 5 : 3.2)
      .style('fill', isSel ? c.sel : c.line);
    dot.append('title').text('hop ' + h.hop + ': ' + h.min_rtt_ms.toFixed(1) + ' ms measured' +
      (Number.isFinite(h.rtt_floor_ms) ? ', floor ' + h.rtt_floor_ms.toFixed(1) + ' ms' : ''));
    if (!opts.print) dot.style('cursor', 'pointer').on('click', () => rmSelectHop(h.hop));
  });
  return svgNode;
}

function rmRenderRtt(data) {
  const box = RM('rm-rtt');
  if (!box) return;
  box.replaceChildren();
  const svg = rmRttSvg(data, Math.max(320, box.clientWidth || 800), 200);
  if (svg) box.append(svg);
  else box.append(rmEl('p', 'text-gray-600', 'No hop answered with a round-trip time.'));
}

var _rmSelected = null;

const RM_SOURCE_LABEL = {
  hoiho: 'router hostname rule (CAIDA Hoiho)', 'site-code': 'carrier site code in the hostname',
  'ip-db': 'IP database', anycast: 'anycast destination', neighbours: 'inferred from the hops either side',
  local: 'private, CGNAT or reserved address', unresolved: 'not placed',
};

function rmProviderLabel(h, db) {
  if (h.ip_provider === 'dbip') return 'DB-IP Lite City' + (db && db.city ? ' ' + db.city : '') + ', on this server';
  if (h.ip_provider === 'ripestat') return 'RIPEstat';
  return '';
}

function rmHopFacts(h, data) {
  const db = data.databases || {};
  const addrs = (h.addresses || []).join(', ') || h.address || 'no reply';
  const names = (h.hostnames || []).join(', ') || h.hostname || 'none';
  const placed = h.lat != null && h.source !== 'local'
    ? (h.place || '') + ' (' + Number(h.lat).toFixed(3) + ', ' + Number(h.lon).toFixed(3) + ')'
    : (h.place || 'not placed');
  const how = (RM_SOURCE_LABEL[h.source] || String(h.source || '')) +
    (rmProviderLabel(h, db) ? ', ' + rmProviderLabel(h, db) : '');
  const facts = [['Address', addrs], ['Hostname', names], ['Placed at', placed], ['How', how]];
  if (Number.isFinite(h.distance_km)) {
    facts.push(['Physics', Math.round(h.distance_km).toLocaleString('en-US') + ' km from the origin needs at least ' +
      (Number.isFinite(h.rtt_floor_ms) ? h.rtt_floor_ms.toFixed(1) : (h.distance_km / 100).toFixed(1)) + ' ms; measured ' +
      (Number.isFinite(h.min_rtt_ms) ? h.min_rtt_ms.toFixed(1) + ' ms' : 'nothing') +
      (Number.isFinite(h.rtt_budget_km) ? ', which allows up to ' + Math.round(h.rtt_budget_km).toLocaleString('en-US') + ' km' : '')]);
  }
  if (h.reason) facts.push(['Why', h.reason]);
  facts.push(['AS', h.asn ? 'AS' + Number(h.asn) + (h.as_org ? ' ' + h.as_org : '') : 'none known']);
  if (h.as_network) facts.push(['DB-IP range', h.as_network + ' (the database range, not the BGP prefix)']);
  return facts;
}

function rmHopText(h, data) {
  const lines = ['Hop ' + h.hop].concat(rmHopFacts(h, data).map(([k, v]) => k + ': ' + v));
  (h.candidates || []).forEach(c => lines.push('Asked ' + c.source + ': ' +
    (c.place || c.hostname || c.address || '') + ', ' + (c.accepted ? 'accepted' : 'rejected' + (c.why ? ' (' + c.why + ')' : ''))));
  if ((data.attribution || []).length) lines.push(...data.attribution);
  return lines.join('\n');
}

function rmRenderHopDetail(data) {
  const box = RM('rm-hop-detail');
  if (!box) return;
  const h = (data.hops || []).find(x => x.hop === _rmSelected);
  box.replaceChildren();
  if (!h) {
    box.append(rmEl('p', 'text-gray-600', 'Click a hop in the table or on the map to see where it was placed and why.'));
    return;
  }
  const head = rmEl('div', 'flex items-baseline justify-between gap-2 mb-2');
  head.append(rmEl('h4', 'text-gray-200 font-bold text-sm', 'Hop ' + h.hop));
  const copy = rmEl('button', 'bg-gray-800 text-gray-300 px-2 py-1 rounded text-[11px] hover:bg-gray-700', 'Copy');
  copy.type = 'button';
  copy.onclick = async () => {
    try { await navigator.clipboard.writeText(rmHopText(h, data)); copy.textContent = 'Copied'; }
    catch (e) { copy.textContent = 'Copy failed'; }
    setTimeout(() => { copy.textContent = 'Copy'; }, 1500);
  };
  head.append(copy);
  box.append(head);
  const cols = rmEl('div', 'grid grid-cols-1 lg:grid-cols-2 gap-x-6 gap-y-3');
  box.append(cols);
  const dl = rmEl('dl', 'grid gap-x-3 gap-y-1');
  dl.style.gridTemplateColumns = '6.5rem minmax(0, 1fr)';
  rmHopFacts(h, data).forEach(([k, v]) => {
    dl.append(rmEl('dt', 'text-gray-500', k));
    const dd = rmEl('dd', 'text-gray-300 break-words', v);
    dd.style.overflowWrap = 'anywhere';
    dl.append(dd);
  });
  cols.append(dl);
  const side = rmEl('div', '');
  cols.append(side);
  const cands = h.candidates || [];
  if (cands.length) {
    side.append(rmEl('div', 'text-[10px] text-gray-600 uppercase tracking-wider mb-1', 'Every source asked'));
    cands.forEach(c => {
      const row = rmEl('div', 'border-l-2 pl-2 mb-1 ' + (c.accepted ? 'border-green-700' : 'border-red-800'));
      row.append(rmEl('div', 'text-gray-300', String(c.source || '') + ': ' + (c.place || c.hostname || c.address || '')));
      row.append(rmEl('div', 'text-gray-500', c.accepted ? 'accepted' : (c.why || 'rejected')));
      row.style.overflowWrap = 'anywhere';
      side.append(row);
    });
  }
}

function rmSelectHop(n) {
  _rmSelected = n;
  document.querySelectorAll('#rm-table tr[data-hop]').forEach(tr =>
    tr.classList.toggle('bg-gray-800', Number(tr.dataset.hop) === n));
  if (_rmLast) { rmRenderHopDetail(_rmLast); rmRenderRtt(_rmLast); }
  const box = RM('rm-hop-detail');
  if (box && n != null && box.scrollIntoView) box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

/* ---- export -------------------------------------------------------------

   The exported image must show the whole route, not the viewport. Panning and
   zooming are for reading the map; an export is a record of the result, and a
   record that cuts off hops 1 and 2 because they happened to be off screen is
   not one. So the export renders a fresh map, off screen, at a larger size,
   with the projection fitted to every placed marker. */
const RM_EXPORT_W = 1600;
// The credit DB-IP's licence asks for (https://db-ip.com/db/lite.php), with the
// GeoNames credit its terms name (https://db-ip.com/tos.php). Fixed text.
const RM_DBIP_CREDIT = 'IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0. Includes data from GeoNames (https://www.geonames.org), CC BY 3.0.';
const RM_EXPORT_H = 900;

async function rmRenderExportSvg(data) {
  const points = rmRoutePoints(data);
  if (!points.length) return null;

  const holder = document.createElement('div');
  holder.style.position = 'absolute';
  holder.style.left = '-10000px';
  holder.style.top = '0';
  holder.style.width = RM_EXPORT_W + 'px';
  holder.style.height = RM_EXPORT_H + 'px';
  document.body.appendChild(holder);

  try {
    const base = await rmBaseMap(holder, RM_EXPORT_H, rmCentreLongitude(points), {
      width: RM_EXPORT_W, height: RM_EXPORT_H,
      fitTo: rmRouteGeoJson(points), pad: 70, padBottom: 120,
    });
    if (!base) return null;
    const scale = 1.8;
    const clusters = rmPaintRoute(base, data, points, { static: true, scale });

    // The legend and the provenance line are part of the record, so they are
    // drawn into the image rather than left on the page.
    const { svg } = base;
    const legend = svg.append('g');
    // The DB-IP licence wants its credit wherever its results are shown, and
    // this image travels without the page. Fixed text, never a value from data.
    const credit = (data.attribution || []).length ? RM_DBIP_CREDIT : '';
    const bar = credit ? 76 : 54;
    legend.append('rect')
      .attr('x', 0).attr('y', RM_EXPORT_H - bar)
      .attr('width', RM_EXPORT_W).attr('height', bar)
      .attr('fill', '#0a0a0a').attr('fill-opacity', 0.82);

    const entries = RM_LEGEND.map(([src, label]) => [label, RM_SRC_COLOR[src]]);
    let lx = 18;
    entries.forEach(([label, colour]) => {
      legend.append('circle').attr('cx', lx).attr('cy', RM_EXPORT_H - bar + 22)
        .attr('r', 5).attr('fill', colour);
      legend.append('text').attr('x', lx + 11).attr('y', RM_EXPORT_H - bar + 26)
        .attr('fill', '#9ca3af').attr('font-size', '13px')
        .attr('font-family', 'ui-monospace, Menlo, monospace').text(label);
      lx += 30 + label.length * 8.2;
    });

    const probe = data.probe || {};
    const from = probe.id
      ? `probe #${probe.id}${probe.asn ? ', AS' + probe.asn : ''}${probe.city ? ', ' + probe.city : ''}`
      : (data.source === 'upload' ? 'a trace you ran' : 'a pasted trace');
    const origin = (data.origin && data.origin.label) || 'unknown origin';
    legend.append('text')
      .attr('x', 18).attr('y', RM_EXPORT_H - bar + 43)
      .attr('fill', '#e5e7eb').attr('font-size', '13px')
      .attr('font-family', 'ui-monospace, Menlo, monospace')
      .text(`FalconEye Route Map  |  ${origin} to ${data.target || 'target'}  |  from ${from}`);
    if (credit) {
      legend.append('text')
        .attr('x', 18).attr('y', RM_EXPORT_H - 11)
        .attr('fill', '#9ca3af').attr('font-size', '12px')
        .attr('font-family', 'ui-monospace, Menlo, monospace')
        .text(credit);
    }

    const xml = new XMLSerializer().serializeToString(svg.node());
    return { xml, clusters };
  } finally {
    holder.remove();
  }
}

function rmSvgToPng(xml, width, height, scale) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const c = document.createElement('canvas');
      c.width = width * scale; c.height = height * scale;
      const ctx = c.getContext('2d');
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0);
      resolve(c.toDataURL('image/png'));
    };
    img.onerror = () => reject(new Error('the map image could not be rendered'));
    img.src = 'data:image/svg+xml;base64,' +
      btoa(unescape(encodeURIComponent(xml)));
  });
}

async function rmExportPng() {
  if (!_rmLast) return;
  const btn = RM('rm-export-png');
  const label = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Rendering...'; }
  try {
    const rendered = await rmRenderExportSvg(_rmLast);
    if (!rendered) return;
    const png = await rmSvgToPng(rendered.xml, RM_EXPORT_W, RM_EXPORT_H, 2);
    const a = document.createElement('a');
    a.href = png;
    a.download = 'falconeye-route-map-' +
      (_rmLast.target || 'trace').replace(/[^A-Za-z0-9.-]+/g, '-') + '.png';
    a.click();
  } catch (err) {
    console.error('route map PNG failed:', err);
    alert('The map image could not be rendered.');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

// ---- the result -----------------------------------------------------------

function rmRenderResult(data) {
  _rmLast = data;
  if (data.origin && data.origin.lat != null && data.origin.label) {
    _rmOrigin = Object.assign({}, _rmOrigin, { label: data.origin.label });
    rmRenderOriginLine();
  }
  rmShow('rm-result');

  const probe = data.probe || {};
  RM('rm-res-probe').textContent = probe.id
    ? `#${probe.id}${probe.asn ? `, AS${probe.asn}` : ''}${probe.city ? `, ${probe.city}` : ''}`
    : (data.source === 'upload' ? 'your own machine' : 'pasted trace');
  RM('rm-res-probedist').textContent =
    probe.distance_km != null ? `${probe.distance_km} km` : 'n/a';
  RM('rm-res-target').textContent = data.target || '(unnamed target)';
  RM('rm-res-parser').textContent = `parsed as ${data.parser_label}`;
  RM('rm-ruleset').textContent = data.hoiho_ruleset_date || 'unknown';

  const drawn = data.hops.filter(h => h.lat != null).length;
  const unlocated = data.hops.filter(h => h.lat == null);
  RM('rm-res-counts').textContent =
    `${rmCount(data.hops.length, 'hop')}, ${drawn} placed, ${unlocated.length} not placed`;

  RM('rm-unlocated').innerHTML = unlocated.length ? unlocated.map(h => `
    <div class="border-l-2 border-red-800 pl-2">
      <span class="text-gray-300 font-bold">hop ${h.hop}</span>
      <span class="text-gray-500">${escapeHtml(h.address || 'no reply')}</span>
      <div class="text-gray-600 mt-0.5">${escapeHtml(h.reason || 'not placed')}</div>
    </div>`).join('')
    : '<p class="text-gray-600">Every hop that answered was placed.</p>';

  const notes = [];
  data.hops.forEach(h => (h.annotation_details || []).forEach(d => notes.push({ hop: h.hop, d })));
  RM('rm-annotations').innerHTML = notes.length ? notes.map(n => `
    <div class="border-l-2 border-yellow-700 pl-2">
      <span class="text-gray-300 font-bold">hop ${n.hop}</span>
      <div class="text-gray-400 mt-0.5">${escapeHtml(n.d)}</div>
    </div>`).join('')
    : '<p class="text-gray-600">Nothing in this trace needs a caveat.</p>';

  RM('rm-table').innerHTML = data.hops.map(h => `
    <tr data-hop="${Number(h.hop)}" tabindex="0" class="border-b border-gray-800/60 hover:bg-gray-800/30 cursor-pointer">
      <td class="px-3 py-1.5 text-gray-400">${h.hop}</td>
      <td class="px-3 py-1.5 text-gray-200">${escapeHtml(h.address || '-')}</td>
      <td class="px-3 py-1.5 text-gray-400 max-w-[260px] truncate" title="${escapeAttr(h.hostname || '')}">${escapeHtml(h.hostname || '-')}</td>
      <td class="px-3 py-1.5 text-right text-gray-300">${h.min_rtt_ms == null ? '-' : h.min_rtt_ms.toFixed(1)}</td>
      <td class="px-3 py-1.5 text-right ${h.loss_pct ? 'text-yellow-400' : 'text-gray-500'}">${h.loss_pct == null ? '-' : h.loss_pct + '%'}</td>
      <td class="px-3 py-1.5 text-gray-300">${escapeHtml(h.place || '-')}</td>
      <td class="px-3 py-1.5 src-${escapeAttr(h.source)}">${escapeHtml(h.source)}${h.ip_provider === 'dbip' ? ' <span class="text-[10px] text-gray-500 border border-gray-700 rounded px-1 whitespace-nowrap">DB-IP</span>' : (h.ip_provider === 'ripestat' ? ' <span class="text-[10px] text-gray-500 border border-gray-700 rounded px-1 whitespace-nowrap">RIPEstat</span>' : '')}</td>
      <td class="px-3 py-1.5 text-gray-400" title="${escapeAttr(h.as_org || '')}">${h.asn ? 'AS' + escapeHtml(String(Number(h.asn))) : '-'}</td>
      <td class="px-3 py-1.5 text-gray-500">${(h.annotations || []).map(a => `<span class="inline-block mr-1 mb-0.5 px-1.5 py-0.5 rounded bg-gray-800 text-[10px]">${escapeHtml(a)}</span>`).join('') || '-'}</td>
    </tr>`).join('');
  RM('rm-table').querySelectorAll('tr[data-hop]').forEach(tr => {
    const n = Number(tr.dataset.hop);
    tr.addEventListener('click', () => rmSelectHop(n));
    tr.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); rmSelectHop(n); }
    });
  });

  // A new result starts with nothing selected unless the old selection exists.
  if (!data.hops.some(h => h.hop === _rmSelected)) _rmSelected = null;
  rmRenderSummary(data);
  rmRenderRtt(data);
  rmRenderHopDetail(data);
  rmDrawMap(data);
}

// ---- Advanced: paste, and run-it-yourself ---------------------------------

var _rmUploadAvailable = true;

function rmSetMode(mode) {
  const paste = mode === 'paste';
  const base = 'px-4 py-2 text-sm border-b-2 ';
  const on = 'border-amber-400 text-amber-400 font-bold';
  const off = 'border-transparent text-gray-400 hover:text-white';
  RM('rm-tab-paste').className = base + (paste ? on : off);
  // Assigning className wholesale drops every other class on the element,
  // which silently un-hid the upload tab on an instance that cannot broker an
  // upload. The hidden state is re-applied here rather than set once, because
  // this function runs again on every mode switch.
  RM('rm-tab-run').className = base + (!paste ? on : off)
    + (_rmUploadAvailable ? '' : ' hidden');
  RM('rm-pane-paste').classList.toggle('hidden', !paste);
  RM('rm-pane-run').classList.toggle('hidden', paste);
}

async function rmAnalysePaste() {
  const text = RM('rm-trace').value.trim();
  if (!text) return;
  const btn = RM('rm-analyze');
  btn.disabled = true; btn.textContent = 'Drawing...';
  try {
    const body = await rmApi('/api/routemap/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        trace_text: text,
        origin_lat: _rmOrigin ? _rmOrigin.lat : null,
        origin_lon: _rmOrigin ? _rmOrigin.lon : null,
      }),
    });
    rmHide('rm-atlas'); rmHide('rm-atlas-error');
    rmRenderResult(body);
  } catch (err) {
    rmHide('rm-result');
    const detail = typeof err.detail === 'string' ? err.detail : null;
    if (err.status === 400) {
      rmUnreadableTrace('paste', detail, rmFirstLines(text));
    } else {
      rmBanner('The trace could not be drawn.', detail || 'Try again in a moment.');
    }
  } finally {
    btn.disabled = false; btn.textContent = 'Draw the route';
  }
}

var _rmCommands = null;
var _rmPollKey = null;
// The target the visible command was generated for. The command embeds it, so
// once the field says something else the panel has to say so.
var _rmCmdTarget = null;

async function rmMakeCommand() {
  const { target, error } = rmNormaliseTarget(RM('rm-target').value);
  const box = RM('rm-target-error');
  if (error) { box.textContent = error; rmShow('rm-target-error'); rmHide('rm-cmd-block'); rmHide('rm-waiting'); return; }
  rmHide('rm-target-error');
  try {
    const body = await rmApi('/api/routemap/command', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target,
        // The shell that uploads knows nothing about where the page is, so the
        // origin is attached to the job now rather than raced in on a poll.
        origin_lat: _rmOrigin ? _rmOrigin.lat : null,
        origin_lon: _rmOrigin ? _rmOrigin.lon : null,
      }),
    });
    _rmCommands = body.commands;
    _rmPollKey = body.poll_key;
    _rmCmdTarget = target;
    RM('rm-cmd-target').textContent = target;
    rmCheckCmdStale();
    _rmCurOs = body.platform || 'unix';
    rmPaintOsButtons();
    rmShow('rm-cmd-block');
    RM('rm-expiry').textContent =
      `This link expires in ${Math.round((body.ttl_seconds || 600) / 60)} minutes.`;
    rmShow('rm-waiting');
    rmStartPolling(body.token);
  } catch (err) {
    box.textContent = (typeof err.detail === 'string' ? err.detail : null)
      || 'The upload link could not be created.';
    rmShow('rm-target-error');
  }
}

function rmPaintOsButtons() {
  document.querySelectorAll('.rm-os').forEach(b => {
    const on = b.dataset.os === _rmCurOs;
    b.className = 'rm-os px-3 py-1 rounded text-xs ' +
      (on ? 'bg-amber-500 text-gray-950 font-bold' : 'bg-gray-800 text-gray-300 hover:bg-gray-700');
  });
  const entry = (_rmCommands || []).find(c => c.key === _rmCurOs);
  RM('rm-cmd').textContent = entry ? entry.command : '';
  RM('rm-cmd-note').textContent = (entry && entry.note) || '';
  RM('rm-cmd-note').classList.toggle('hidden', !(entry && entry.note));
}

function rmCheckCmdStale() {
  const box = RM('rm-cmd-stale');
  const { target } = rmNormaliseTarget(RM('rm-target').value);
  const stale = !!(_rmCmdTarget && target && target !== _rmCmdTarget);
  box.textContent = stale
    ? `The target is now ${target}, but this command still traces to ${_rmCmdTarget}. `
      + 'Press Generate command for one that traces to the new target.'
    : '';
  box.classList.toggle('hidden', !stale);
}

function rmStopPolling() {
  if (_rmPoll) { clearInterval(_rmPoll); _rmPoll = null; }
}

/* The one poller, for an Atlas job and an uploaded trace alike.
   Every poll is a cheap status read on the server. Anything other than a
   normal status response ends the poll and SHOWS why: silently stopping is
   what made the v3.35.0 502 look like the page had simply forgotten about a
   trace that had in fact uploaded successfully. */
function rmStartPolling(token, onFirstProgress) {
  rmStopPolling();
  let progressed = false;
  let consecutiveErrors = 0;
  let originSent = false;

  const tick = async () => {
    let body;
    try {
      // The origin goes once, in a JSON body, never in a URL: until v3.39.0 it
      // rode on every poll's query string and so landed in the access logs.
      if (_rmOrigin && !originSent) {
        originSent = true;
        await rmApi(`/api/routemap/pending/${token}/origin`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key: _rmPollKey, origin_lat: _rmOrigin.lat, origin_lon: _rmOrigin.lon }),
        });
      }
      const params = new URLSearchParams({ key: _rmPollKey });
      body = await rmApi(`/api/routemap/pending/${token}?${params}`);
    } catch (err) {
      // A 502/503/504 is usually the server restarting or briefly unwell. One
      // is worth riding out; a run of them is worth telling the user about,
      // because the trace is not coming.
      consecutiveErrors += 1;
      if (consecutiveErrors < 3 && (err.status === 502 || err.status === 503 || err.status === 504)) {
        return;
      }
      rmStopPolling(); rmHide('rm-waiting');
      rmPollFailed(err.status, typeof err.detail === 'string' ? err.detail : null);
      return;
    }
    consecutiveErrors = 0;

    if (body.status === 'waiting' || body.status === 'processing') {
      if (!progressed && body.status === 'processing' && onFirstProgress) {
        progressed = true;
        onFirstProgress();
      }
      return;
    }
    rmStopPolling();
    rmHide('rm-waiting');
    if (onFirstProgress) onFirstProgress();

    if (body.status === 'expired') {
      rmPollFailed(null, 'That link expired before the trace arrived. Start again.');
      return;
    }
    if (body.status === 'error') {
      if (body.kind === 'parse' && body.source !== 'atlas') {
        rmUnreadableTrace('upload', body.message, body.received);
        return;
      }
      rmAtlasFail(body.kind || 'failed',
        body.message || 'The trace could not be processed.');
      return;
    }
    rmHide('rm-atlas-error');
    rmRenderResult(body);
  };

  _rmPoll = setInterval(tick, 3000);
  tick();
}

function rmPollFailed(status, message) {
  rmHide('rm-atlas');
  rmBanner('The trace did not come back.',
    (message ? message + ' ' : '') +
    (status ? `The server answered ${status}. ` : '') +
    'Your trace may still have been received; generate a new link and try again, or paste the output below.');
  RM('rm-advanced').open = true;
}

// ---- exports --------------------------------------------------------------

function rmExportJson() {
  if (!_rmLast) return;
  const blob = new Blob([JSON.stringify(_rmLast, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'route-map.json';
  a.click();
  URL.revokeObjectURL(a.href);
}

/* The PDF report. Same jsPDF path as the IP Reputation and abuse reports:
   built in the browser, nothing written to disk on the server, and every
   string routed through the Latin-1 sanitiser in fePdfNew so no glyph renders
   as a blank gap. */
/* The PDF hop table. Widths come from the content (feFitColumns): an address,
 * an RTT, a loss figure, a source tag and an AS number never break; Location,
 * Source and Notes wrap only at spaces; a long hostname may wrap anywhere.
 * Up to v3.42.1 the widths were fixed and "AS16276" printed as "AS162 / 76". */
function rmPdfHopTable(st, data) {
  const rows = (data.hops || []).map(h => [
    String(h.hop),
    h.address || '-',
    h.hostname || '-',
    h.min_rtt_ms == null ? '-' : h.min_rtt_ms.toFixed(1) + ' ms',
    h.loss_pct == null ? '-' : h.loss_pct + '%',
    h.place || '-',
    h.source + (h.ip_provider === 'dbip' ? ' (DB-IP)' : (h.ip_provider === 'ripestat' ? ' (RIPEstat)' : '')),
    h.asn ? 'AS' + Number(h.asn) : '-',
    (h.annotations || []).join('; ') || '-',
  ]);
  const cols = [
    { title: 'Hop', kind: 'nowrap' },
    { title: 'IP', kind: 'nowrap', mono: true },
    { title: 'Hostname', kind: 'any', mono: true, min: 24 },
    { title: 'RTT', kind: 'nowrap' },
    { title: 'Loss', kind: 'nowrap' },
    { title: 'Location', kind: 'words' },
    { title: 'Source', kind: 'words' },
    { title: 'ASN', kind: 'nowrap' },
    { title: 'Notes', kind: 'words' },
  ];
  const fit = feFitColumns(st, cols, rows);
  feTable(st, cols, rows);
  return fit;
}

async function rmExportPdf() {
  if (!_rmLast) return;
  if (!fePdfReady()) { alert('PDF library did not load, reload the page and try again.'); return; }
  const btn = RM('rm-export-pdf');
  const label = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Building...'; }
  try {
    const data = _rmLast;
    const st = fePdfNew();
    const probe = data.probe || {};
    const origin = (data.origin && data.origin.label) || 'not specified';
    const from = probe.id
      ? 'RIPE Atlas probe #' + probe.id +
        (probe.asn ? ', AS' + probe.asn : '') + (probe.city ? ', ' + probe.city : '')
      : 'user-supplied trace';

    feBrandHeader(st, 'Route Map, ' + (data.target || 'trace'), [
      'Generated ' + fePdfUtcStamp(),
      'Hop locations are evidence to check, not confirmed fact. See the source column.',
    ]);

    feHeading(st, 'This trace');
    feKeyVal(st, 'Target', data.target || 'unknown', { mono: true });
    feKeyVal(st, 'Route starts at', origin);
    feKeyVal(st, 'Traced from', from);
    if (probe.distance_km != null) {
      feKeyVal(st, 'Probe distance from origin', probe.distance_km + ' km');
    }
    feKeyVal(st, 'Parsed as', data.parser_label || data.parser || 'unknown');
    if (data.hoiho_ruleset_date) feKeyVal(st, 'Hoiho ruleset', data.hoiho_ruleset_date);
    const dbs = data.databases || {};
    feKeyVal(st, 'IP databases', [dbs.city ? 'DB-IP Lite City ' + dbs.city : '', dbs.asn ? 'DB-IP Lite ASN ' + dbs.asn : '']
      .filter(Boolean).join(', ') || 'none on this server; IP placements from RIPEstat');
    const placed = data.hops.filter(h => h.lat != null).length;
    feKeyVal(st, 'Hops', data.hops.length + ' total, ' + placed + ' placed, ' +
             (data.hops.length - placed) + ' not placed');
    if (data.measurement_id) {
      feKeyVal(st, 'Atlas measurement', String(data.measurement_id), { mono: true });
      feText(st, 'https://atlas.ripe.net/measurements/' + data.measurement_id + '/',
             { size: 8.5, mono: true, color: FE_PDF.muted });
    }

    // The map, at full route extent rather than whatever the viewport showed.
    const rendered = await rmRenderExportSvg(data);
    if (rendered) {
      const png = await rmSvgToPng(rendered.xml, RM_EXPORT_W, RM_EXPORT_H, 2);
      const imgW = st.contentW;
      const imgH = imgW * (RM_EXPORT_H / RM_EXPORT_W);
      feEnsure(st, imgH + 8);
      feHeading(st, 'The path');
      st.doc.addImage(png, 'PNG', st.M, st.y, imgW, imgH, undefined, 'FAST');
      st.y += imgH + 4;
    }

    feHeading(st, 'Route summary');
    feKeyVal(st, 'AS path', (data.as_path || []).map(p =>
      'AS' + Number(p.asn) + (p.org ? ' ' + rmShortOrg(p.org) : '') + ' (' + rmHopRange(p.hops) + ')').join(' > ') ||
      'none known');
    feKeyVal(st, 'Countries', (data.countries || []).map(c =>
      rmCountryName(c.cc) + ' (' + rmHopRange(c.hops) + (c.country_only ? ', country only' : '') + ')').join(' > ') ||
      'no public hop was placed');
    feKeyVal(st, 'Loss', (data.loss && data.loss.text) || 'no loss to report');
    if (data.anycast) feKeyVal(st, 'Anycast', data.anycast);

    const rtt = rmRttSvg(data, 900, 260, { print: true });
    if (rtt) {
      const png = await rmSvgToPng(new XMLSerializer().serializeToString(rtt), 900, 260, 2);
      const imgW = st.contentW;
      const imgH = imgW * (260 / 900);
      feEnsure(st, imgH + 14);
      feHeading(st, 'RTT per hop and the physics floor');
      st.doc.addImage(png, 'PNG', st.M, st.y, imgW, imgH, undefined, 'FAST');
      st.y += imgH + 2;
      feText(st, 'Solid: measured minimum RTT. Dashed: the lowest RTT each placement allows, at 100 km per ms of round trip. Dotted: hops that did not answer.',
             { size: 8, color: FE_PDF.muted, gapAfter: 2 });
    }

    feHeading(st, 'Hops');
    rmPdfHopTable(st, data);

    const unlocated = data.hops.filter(h => h.lat == null);
    feHeading(st, 'Hops not drawn');
    if (unlocated.length) {
      feText(st, 'A hop is never dropped silently. Each one below says why it '
        + 'could not be placed.', { size: 9, color: FE_PDF.muted, gapAfter: 1 });
      for (const h of unlocated) {
        feKeyVal(st, 'hop ' + h.hop + (h.address ? ' (' + h.address + ')' : ''),
                 h.reason || 'not placed');
      }
    } else {
      feText(st, 'Every hop that answered was placed.', { size: 9 });
    }

    const notes = [];
    data.hops.forEach(h => (h.annotation_details || []).forEach(d =>
      notes.push('hop ' + h.hop + ': ' + d)));
    if (notes.length) {
      feHeading(st, 'Read this correctly');
      for (const n of notes) feText(st, n, { size: 9, gapAfter: 1 });
    }

    if ((data.attribution || []).length) {
      feHeading(st, 'Credits');
      feText(st, RM_DBIP_CREDIT, { size: 8.5, color: FE_PDF.muted });
    }

    feFooterAll(st, [
      'FalconEye Route Map, ' + (FE_CONFIG.siteOrigin || 'falconeye'),
      'Hop placement: router hostname first (CAIDA Hoiho, carrier site codes), IP geolocation as fallback, every placement checked against the measured round trip.',
    ]);
    st.doc.save('falconeye-route-map-' + feSanitizeName(data.target || 'trace') +
                '-' + fePdfDate() + '.pdf');
  } catch (err) {
    console.error('route map PDF failed:', err);
    alert('The PDF could not be built.');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

// ---- wiring ---------------------------------------------------------------

async function initRouteMap() {
  if (_rmInit) return;
  _rmInit = true;

  try { _rmCaps = await rmApi('/api/routemap/capabilities'); } catch (e) { _rmCaps = null; }

  // The upload handshake needs a store both the uploading shell's worker and
  // this page's worker can see. Where there is none, the tab does not offer a
  // command that would silently never come back; pasting still works.
  if (_rmCaps && _rmCaps.upload_enabled === false) {
    _rmUploadAvailable = false;
    RM('rm-tab-run').classList.add('hidden');
    const note = document.createElement('p');
    note.className = 'text-xs text-gray-600 mt-3';
    note.textContent = 'Uploading a trace is unavailable on this instance, so paste it here instead.';
    RM('rm-pane-paste').appendChild(note);
  }

  RM('rm-trace-btn').onclick = () => {
    const { target, error } = rmNormaliseTarget(RM('rm-main-target').value);
    const box = RM('rm-main-target-error');
    if (error) { box.textContent = error; rmShow('rm-main-target-error'); return; }
    rmHide('rm-main-target-error');
    _rmPendingTarget = target;
    // An instance without Atlas goes straight to the fallback rather than
    // making the user watch a spinner that was never going to finish.
    if (_rmCaps && _rmCaps.atlas_enabled === false) {
      if (!_rmOrigin) rmRestoreOrigin();
      rmAtlasFail('disabled', 'Atlas tracing is switched off on this instance.');
      _rmPendingTarget = null;
      return;
    }
    if (_rmOrigin || rmRestoreOrigin()) { rmRunAtlas(); return; }
    rmShow('rm-loc-modal');
  };
  RM('rm-main-target').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') RM('rm-trace-btn').click();
  });

  // Validate as the user types, so "amazon" is refused before Trace is pressed
  // rather than after, and so a URL shows the host it reduced to. The button is
  // disabled while the field cannot be traced.
  const liveCheck = () => {
    const raw = RM('rm-main-target').value.trim();
    const btn = RM('rm-trace-btn');
    // The main field is the target. The run-it-yourself field follows it, so
    // Generate command never quietly reuses whatever was traced last.
    RM('rm-target').value = raw;
    rmCheckCmdStale();
    if (!raw) {
      rmHide('rm-main-target-error'); rmHide('rm-main-target-ok');
      btn.disabled = false; btn.classList.remove('opacity-40', 'cursor-not-allowed');
      return;
    }
    const { target, error } = rmNormaliseTarget(raw);
    if (error) {
      RM('rm-main-target-error').textContent = error;
      rmShow('rm-main-target-error'); rmHide('rm-main-target-ok');
      btn.disabled = true; btn.classList.add('opacity-40', 'cursor-not-allowed');
      return;
    }
    rmHide('rm-main-target-error');
    btn.disabled = false; btn.classList.remove('opacity-40', 'cursor-not-allowed');
    // Only worth saying when the input was not already the bare host.
    if (target !== raw.toLowerCase()) {
      RM('rm-main-target-ok').textContent = `Will trace to ${target}`;
      rmShow('rm-main-target-ok');
    } else {
      rmHide('rm-main-target-ok');
    }
  };
  RM('rm-main-target').addEventListener('input', liveCheck);
  liveCheck();

  RM('rm-allow-loc').onclick = rmAskBrowser;
  RM('rm-manual-loc').onclick = () => rmOpenPicker('manual');
  RM('rm-picker-close').onclick = () => rmHide('rm-picker');
  RM('rm-origin-change').onclick = () => { _rmPendingTarget = null; rmOpenPicker('manual'); };

  RM('rm-use-coords').onclick = () => {
    const lat = parseFloat(RM('rm-lat').value), lon = parseFloat(RM('rm-lon').value);
    if (!isFinite(lat) || !isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
      RM('rm-pick-readout').textContent = 'Those are not valid coordinates.';
      return;
    }
    rmSetOrigin(lat, lon, 'coordinates you entered');
  };

  let citySearch = null;
  RM('rm-city-q').oninput = (e) => {
    const q = e.target.value.trim();
    clearTimeout(citySearch);
    const box = RM('rm-city-results');
    if (q.length < 2) { box.innerHTML = ''; return; }
    citySearch = setTimeout(async () => {
      let results = [];
      try {
        results = (await rmApi(`/api/routemap/cities?q=${encodeURIComponent(q)}`)).results || [];
      } catch (err) { results = []; }
      box.innerHTML = results.length ? results.map((c, i) => `
        <button data-city="${i}" class="rm-city w-full text-left px-3 py-2 rounded bg-gray-950 hover:bg-gray-800 border border-gray-800 flex items-center gap-3">
          <span class="text-sm text-white">${escapeHtml(c.display)}</span>
          <span class="text-[11px] text-gray-600">${c.lat}, ${c.lon}</span>
          <span class="text-[11px] text-gray-600 ml-auto">pop. ${(c.population || 0).toLocaleString()}</span>
        </button>`).join('')
        : '<p class="text-xs text-gray-600 px-1">No city in the bundled list matches that. Use coordinates or the map below.</p>';
      box.querySelectorAll('.rm-city').forEach(btn => btn.onclick = () => {
        const c = results[+btn.dataset.city];
        rmSetOrigin(c.lat, c.lon, 'city you selected', c.display);
      });
    }, 250);
  };

  RM('rm-tab-paste').onclick = () => rmSetMode('paste');
  RM('rm-tab-run').onclick = () => rmSetMode('run');
  RM('rm-analyze').onclick = rmAnalysePaste;
  RM('rm-clear').onclick = () => { RM('rm-trace').value = ''; rmHide('rm-result'); };
  RM('rm-make-cmd').onclick = rmMakeCommand;
  RM('rm-target').addEventListener('input', rmCheckCmdStale);
  RM('rm-cancel').onclick = () => { rmStopPolling(); rmHide('rm-waiting'); rmHide('rm-cmd-block'); };
  RM('rm-copy').onclick = () => {
    if (navigator.clipboard) navigator.clipboard.writeText(RM('rm-cmd').textContent);
    RM('rm-copy').textContent = 'Copied';
    setTimeout(() => { RM('rm-copy').textContent = 'Copy'; }, 1200);
  };
  document.querySelectorAll('.rm-os').forEach(b => b.onclick = () => {
    _rmCurOs = b.dataset.os;
    rmPaintOsButtons();
  });
  RM('rm-export-json').onclick = rmExportJson;
  if (RM('rm-view-flat')) RM('rm-view-flat').onclick = () => rmSetView('flat');
  if (RM('rm-view-globe')) RM('rm-view-globe').onclick = () => rmSetView('globe');
  RM('rm-export-png').onclick = rmExportPng;
  const pdfBtn = RM('rm-export-pdf');
  if (pdfBtn) pdfBtn.onclick = rmExportPdf;

  const sample = RM('rm-sample-heise');
  if (sample) sample.onclick = () => { RM('rm-trace').value = RM_SAMPLE; };

  const privacy = RM('rm-privacy-link');
  if (privacy) privacy.onclick = (e) => {
    e.preventDefault();
    const opener = document.getElementById('open-privacy-policy');
    if (opener) opener.click();
  };

  // A remembered origin is shown straight away, silently: the brief's rule is
  // that nothing is asked until Trace is pressed, and a returning visitor is
  // not asked again at all.
  rmRestoreOrigin();
  rmSetMode('paste');
}

const RM_SAMPLE = `traceroute to heise.de (193.99.144.80), 30 hops max, 60 byte packets
 1  router (192.0.2.1)  4.112 ms  3.741 ms  3.698 ms
 2  192.0.2.2 (192.0.2.2)  5.432 ms  5.802 ms  3.333 ms
 3  198.51.100.1 (198.51.100.1)  8.820 ms  8.442 ms  8.051 ms
 4  edge-46.isp.example.net (203.0.113.46)  8.323 ms  8.015 ms  6.227 ms
 5  edge-143.isp.example.net (203.0.113.143)  9.218 ms  10.291 ms  9.905 ms
 6  hnk-b4-link.ip.twelve99.net (62.115.209.158)  55.214 ms * *
 7  sng-b6-link.ip.twelve99.net (62.115.112.222)  58.331 ms  58.812 ms  59.004 ms
 8  mei-b6-link.ip.twelve99.net (62.115.140.54)  195.442 ms  195.881 ms  196.122 ms
 9  prs-bb2-link.ip.twelve99.net (62.115.136.234)  239.118 ms  239.664 ms  240.002 ms
10  ffm-bb2-link.ip.twelve99.net (62.115.122.139)  228.447 ms  228.902 ms  229.331 ms
11  ffm-b16-link.ip.twelve99.net (62.115.132.229)  211.332 ms  211.884 ms *
12  plusline-ic-323934.ip.twelve99-cust.net (62.115.153.153)  257.119 ms  257.664 ms  258.001 ms
13  te2-2.c301.f.de.plusline.net (82.98.102.1)  258.221 ms  258.774 ms  259.118 ms
14  82.98.103.3 (82.98.103.3)  258.443 ms  258.919 ms  259.337 ms
15  212.19.61.13 (212.19.61.13)  256.118 ms  256.662 ms  257.004 ms
16  heise.de (193.99.144.80)  255.337 ms  255.881 ms  256.223 ms`;


// ===ASM_START===
// Attack Surface Management tab. Verified-ownership scanning, background jobs
// with polling, operator mode at an unlinked hash, and a watermarked PDF export.
// No em dashes in this block (a test enforces it).
const ASM = { domain: '', scanId: '', poll: null, lastData: null };

function asmResult() { return document.getElementById('asm-result'); }

function asmShow(html) {
  const el = asmResult();
  if (!el) return;
  el.innerHTML = html;
  el.classList.remove('hidden');
}

function initAttackSurface() {
  const btn = document.getElementById('asm-begin-btn');
  const input = document.getElementById('asm-input');
  if (btn && !btn._asmWired) {
    btn._asmWired = true;
    btn.addEventListener('click', asmBegin);
    if (input) input.addEventListener('keydown', e => { if (e.key === 'Enter') asmBegin(); });
  }
  asmMaybeOperator();
  window.addEventListener('hashchange', asmMaybeOperator);
}

function asmMaybeOperator() {
  const cfg = window.FALCONEYE_CONFIG || {};
  const panel = document.getElementById('asm-operator-panel');
  if (!panel) return;
  if (cfg.asmOperatorConfigured && location.hash === '#asm-operator') {
    panel.classList.remove('hidden');
    asmRenderOperatorUnlock();
  } else {
    panel.classList.add('hidden');
  }
}

async function asmBegin() {
  if (!(window.FALCONEYE_CONFIG || {}).asmEnabled) {
    asmShow('<p class="text-gray-400 text-sm">Attack Surface Management is not configured on this server.</p>');
    return;
  }
  const domain = (document.getElementById('asm-input').value || '').trim().toLowerCase();
  if (!domain) { asmShow('<p class="text-red-400 text-sm">Enter a domain.</p>'); return; }
  ASM.domain = domain;
  asmShow('<p class="text-gray-400 text-sm animate-pulse">Checking...</p>');
  try {
    const res = await fetch('/api/asm/session?domain=' + encodeURIComponent(domain));
    const data = await res.json();
    if (data.operator) { asmRenderHome(domain, data, true); return; }
    if (data.verified) { asmRenderHome(domain, data, false); return; }
    asmRenderGate(domain);
  } catch (e) {
    asmShow('<p class="text-red-400 text-sm">Request failed: ' + escapeHtml(e.message) + '</p>');
  }
}

function asmRenderGate(domain) {
  const d = escapeHtml(domain);
  // The operator card is shown only when operator mode is configured on this
  // instance (asmOperatorConfigured). When it is not configured the card is
  // absent and nothing hints the feature exists.
  const opConfigured = !!(window.FALCONEYE_CONFIG || {}).asmOperatorConfigured;
  const grid = opConfigured ? 'md:grid-cols-3' : 'md:grid-cols-2';
  const opCard = opConfigured ?
    ('<div class="bg-gray-900 border border-amber-800 rounded p-4">' +
     '<h3 class="font-bold mb-1 text-amber-400">Operator key</h3>' +
     '<p class="text-gray-400 text-sm mb-3">Authorised engagements only. Unlock with the operator key and a code, then scan without verifying.</p>' +
     '<button id="asm-m-op" class="bg-gray-800 text-amber-400 border border-amber-800 font-bold px-4 py-2 rounded text-sm hover:bg-gray-800 transition">Use operator key</button></div>') : '';
  asmShow(
    '<div class="bg-amber-950 border border-amber-800 rounded p-3 mb-4 text-sm text-amber-200">' +
    'Ownership of <span class="font-mono">' + d + '</span> is not verified. Prove control to scan it.</div>' +
    '<div class="grid gap-3 ' + grid + '">' +
    '<div class="bg-gray-900 border border-gray-800 rounded p-4">' +
    '<h3 class="font-bold mb-1">DNS TXT record</h3>' +
    '<p class="text-gray-400 text-sm mb-3">Publish a one-time token on the apex. Fastest if you manage DNS.</p>' +
    '<button id="asm-m-dns" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300 transition">Use DNS</button></div>' +
    '<div class="bg-gray-900 border border-gray-800 rounded p-4">' +
    '<h3 class="font-bold mb-1">Email a role address</h3>' +
    '<p class="text-gray-400 text-sm mb-3">We mail a one-time link to a fixed role inbox at the domain.</p>' +
    '<button id="asm-m-email" class="bg-gray-800 text-gray-100 font-bold px-4 py-2 rounded text-sm hover:bg-gray-700 transition">Use email</button></div>' +
    opCard +
    '</div><div id="asm-method"></div>'
  );
  document.getElementById('asm-m-dns').addEventListener('click', () => asmStartDns(domain));
  document.getElementById('asm-m-email').addEventListener('click', () => asmRenderEmail(domain));
  if (opConfigured) {
    document.getElementById('asm-m-op').addEventListener('click', () => asmGateOperator(domain));
  }
}

// Operator unlock in place on the gate, then scan the entered domain (still
// requiring an engagement reference). Wrong key and wrong code give one message.
function asmGateOperator(domain) {
  const box = document.getElementById('asm-method');
  box.innerHTML =
    '<div class="mt-4 bg-gray-900 border border-amber-800 rounded p-4 space-y-2">' +
    '<p class="text-sm text-gray-300">Unlock operator mode to scan <span class="font-mono">' + escapeHtml(domain) + '</span> without verification.</p>' +
    '<input id="asm-gop-key" type="password" placeholder="Operator key" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm">' +
    '<input id="asm-gop-code" placeholder="Authenticator code" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm font-mono" style="max-width:200px">' +
    '<button id="asm-gop-unlock" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300">Unlock</button>' +
    '<div id="asm-gop-msg" class="text-sm"></div></div>';
  document.getElementById('asm-gop-unlock').addEventListener('click', async () => {
    const key = document.getElementById('asm-gop-key').value;
    const code = document.getElementById('asm-gop-code').value;
    const msg = document.getElementById('asm-gop-msg');
    msg.innerHTML = '<span class="text-gray-400 animate-pulse">Unlocking...</span>';
    try {
      const res = await fetch('/api/asm/operator/unlock', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: key, code: code }),
      });
      const data = await res.json();
      if (!res.ok) { msg.innerHTML = '<span class="text-red-400">' + escapeHtml(data.error || 'Unlock failed.') + '</span>'; return; }
      // Unlocked: the session cookie is set. Collect the engagement and scan the
      // domain that was entered.
      box.innerHTML =
        '<div class="mt-4 bg-gray-900 border border-amber-800 rounded p-4 space-y-2">' +
        '<p class="text-sm text-green-400">Operator session active. Scanning <span class="font-mono">' + escapeHtml(domain) + '</span>.</p>' +
        '<input id="asm-gop-eng" placeholder="Engagement reference (required)" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm">' +
        '<button id="asm-gop-scan" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300">Run operator scan</button>' +
        '<div id="asm-scan-area"></div></div>';
      document.getElementById('asm-gop-scan').addEventListener('click', () => {
        const eng = (document.getElementById('asm-gop-eng').value || '').trim();
        asmRunScan(domain, true, eng);
      });
    } catch (e) { msg.innerHTML = '<span class="text-red-400">Request failed.</span>'; }
  });
}

async function asmStartDns(domain) {
  const box = document.getElementById('asm-method');
  box.innerHTML = '<p class="text-gray-400 text-sm animate-pulse mt-4">Creating token...</p>';
  try {
    const res = await fetch('/api/asm/verify/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: domain, method: 'dns' }),
    });
    const data = await res.json();
    if (data.assessable === false) { asmShow('<p class="text-red-400 text-sm">' + escapeHtml(data.message) + '</p>'); return; }
    if (!res.ok) { box.innerHTML = '<p class="text-red-400 text-sm mt-4">' + escapeHtml(data.error || 'failed') + '</p>'; return; }
    box.innerHTML =
      '<div class="mt-4 bg-gray-900 border border-gray-800 rounded p-4 space-y-3">' +
      '<p class="text-sm text-gray-300">Add either record, then check. The record is re-checked before every scan.</p>' +
      '<div class="bg-gray-950 border border-gray-700 rounded p-2 font-mono text-xs text-amber-400 break-all">' +
      escapeHtml(data.apex_record.name) + '  IN TXT  "' + escapeHtml(data.apex_record.value) + '"</div>' +
      '<div class="bg-gray-950 border border-gray-700 rounded p-2 font-mono text-xs text-amber-400 break-all">' +
      escapeHtml(data.under_record.name) + '  IN TXT  "' + escapeHtml(data.under_record.value) + '"</div>' +
      '<button id="asm-check" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300 transition">Check DNS now</button>' +
      '<div id="asm-check-msg" class="text-sm"></div></div>';
    document.getElementById('asm-check').addEventListener('click', () => asmCheckDns(domain));
  } catch (e) {
    box.innerHTML = '<p class="text-red-400 text-sm mt-4">Request failed: ' + escapeHtml(e.message) + '</p>';
  }
}

async function asmCheckDns(domain) {
  const msg = document.getElementById('asm-check-msg');
  msg.innerHTML = '<span class="text-gray-400 animate-pulse">Querying DNS...</span>';
  try {
    const res = await fetch('/api/asm/verify/check-dns', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: domain }),
    });
    const data = await res.json();
    if (data.verified) { asmBegin(); return; }
    msg.innerHTML = '<span class="text-amber-300">' + escapeHtml(data.message || data.error || 'Not found yet.') + '</span>';
  } catch (e) {
    msg.innerHTML = '<span class="text-red-400">Request failed.</span>';
  }
}

function asmRenderEmail(domain) {
  const box = document.getElementById('asm-method');
  const roles = ['security', 'postmaster', 'hostmaster', 'admin', 'administrator', 'webmaster'];
  box.innerHTML =
    '<div class="mt-4 bg-gray-900 border border-gray-800 rounded p-4 space-y-3">' +
    '<label class="block text-sm text-gray-400">Role address at ' + escapeHtml(domain) + '</label>' +
    '<select id="asm-role" class="bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm font-mono">' +
    roles.map(r => '<option value="' + r + '">' + r + '@' + escapeHtml(domain) + '</option>').join('') +
    '</select><div><button id="asm-send" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300 transition">Send authorisation link</button></div>' +
    '<div id="asm-send-msg" class="text-sm"></div></div>';
  document.getElementById('asm-send').addEventListener('click', () => asmStartEmail(domain));
}

async function asmStartEmail(domain) {
  const role = document.getElementById('asm-role').value;
  const msg = document.getElementById('asm-send-msg');
  msg.innerHTML = '<span class="text-gray-400 animate-pulse">Sending...</span>';
  try {
    const res = await fetch('/api/asm/verify/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: domain, method: 'email', role: role }),
    });
    const data = await res.json();
    if (data.assessable === false) { asmShow('<p class="text-red-400 text-sm">' + escapeHtml(data.message) + '</p>'); return; }
    if (!res.ok) { msg.innerHTML = '<span class="text-red-400">' + escapeHtml(data.error || 'failed') + '</span>'; return; }
    msg.innerHTML = '<span class="text-green-400">Link sent to ' + escapeHtml(data.sent_to) +
      '. Open it in the browser you want to scan from and press the button.</span>';
  } catch (e) {
    msg.innerHTML = '<span class="text-red-400">Request failed.</span>';
  }
}

function asmRenderHome(domain, session, isOperator) {
  const d = escapeHtml(domain);
  const mon = session.monitor || {};
  const monEnabled = session.monitoring_enabled;
  let html =
    '<div class="bg-green-950 border border-green-800 rounded p-3 mb-4 text-sm text-green-300">' +
    (isOperator ? 'Operator session active.' : 'Ownership verified (' + escapeHtml(session.method || 'dns') + ').') +
    ' Scans run as background jobs; this view polls for progress.</div>' +
    '<div class="bg-gray-900 border border-gray-800 rounded p-4 mb-3">' +
    '<h3 class="font-bold mb-2">On-demand scan</h3>' +
    (isOperator ? '<input id="asm-eng" placeholder="Engagement reference (required)" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2">' : '') +
    '<button id="asm-run" class="bg-amber-400 text-gray-950 font-bold px-5 py-2 rounded text-sm hover:bg-amber-300 transition">Run scan now</button></div>';
  if (!isOperator) {
    html += '<div class="bg-gray-900 border border-gray-800 rounded p-4 mb-3">' +
      '<h3 class="font-bold mb-2">Access</h3>' +
      '<p class="text-gray-400 text-sm mb-2">FalconEye keeps no scan results. The only lasting access is this browser grant' +
      (session.method === 'email' ? ', and a revoke link was emailed to the confirmed address. You can revoke here or from that link.' : '. You can revoke it here.') +
      ' Revoking deletes every record FalconEye holds for this domain, immediately: the grants, the verification records, the record of each scan and its audit entry, any result not yet downloaded and the per-domain rate-limit counters.</p>' +
      '<button id="asm-revoke" class="bg-gray-800 text-gray-100 px-3 py-2 rounded text-xs hover:bg-gray-700">Revoke and delete every record</button>' +
      '<div id="asm-manage-msg" class="text-sm mt-2"></div></div>';
  }
  html += '<div id="asm-scan-area"></div>';
  asmShow(html);
  document.getElementById('asm-run').addEventListener('click', () => {
    const eng = isOperator ? (document.getElementById('asm-eng').value || '').trim() : undefined;
    asmRunScan(domain, isOperator, eng);
  });
  if (!isOperator) {
    document.getElementById('asm-revoke').addEventListener('click', () => asmManage(domain, 'revoke'));
  }
}

async function asmRunScan(domain, isOperator, engagement, confirmDomain) {
  const area = document.getElementById('asm-scan-area');
  area.innerHTML = '<p class="text-gray-400 text-sm animate-pulse mt-2">Submitting scan...</p>';
  const body = { domain: domain };
  if (engagement) body.engagement = engagement;
  if (confirmDomain) body.confirm_domain = confirmDomain;
  try {
    const res = await fetch('/api/asm/scan', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    const data = await res.json();
    if (res.status === 409 && data.needs_confirmation) {
      area.innerHTML = '<div class="mt-2 bg-amber-950 border border-amber-800 rounded p-3 text-sm text-amber-200">' +
        escapeHtml(data.message) + '<div class="mt-2"><input id="asm-confirm" class="bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm font-mono" placeholder="' + escapeHtml(domain) + '">' +
        '<button id="asm-confirm-btn" class="ml-2 bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm">Confirm</button></div></div>';
      document.getElementById('asm-confirm-btn').addEventListener('click', () =>
        asmRunScan(domain, isOperator, engagement, document.getElementById('asm-confirm').value.trim()));
      return;
    }
    if (!res.ok) { area.innerHTML = '<p class="text-red-400 text-sm mt-2">' + escapeHtml(data.error || 'failed') + '</p>'; return; }
    ASM.scanId = data.scan_id;
    asmPoll(data.scan_id);
  } catch (e) {
    area.innerHTML = '<p class="text-red-400 text-sm mt-2">Request failed: ' + escapeHtml(e.message) + '</p>';
  }
}

function asmPoll(scanId) {
  const area = document.getElementById('asm-scan-area');
  if (ASM.poll) clearTimeout(ASM.poll);
  const tick = async () => {
    try {
      const res = await fetch('/api/asm/scan/' + encodeURIComponent(scanId));
      const data = await res.json();
      if (res.status === 404) { area.innerHTML = '<p class="text-red-400 text-sm mt-2">Scan not found.</p>'; return; }
      if (data.state === 'queued' || data.state === 'running') {
        const cap = data.capacity || {};
        const label = data.state === 'queued'
          ? ('Queued (' + (cap.active || 0) + ' running, ' + (cap.queued || 0) + ' waiting)...')
          : 'Scanning...';
        area.innerHTML = '<p class="text-gray-400 text-sm mt-2 animate-pulse">' + label + '</p>';
        ASM.poll = setTimeout(tick, 2500);
        return;
      }
      if (data.state === 'error') { area.innerHTML = '<p class="text-red-400 text-sm mt-2">Scan error: ' + escapeHtml(data.error || 'unknown') + '</p>'; return; }
      if (data.state === 'expired') { area.innerHTML = '<p class="text-gray-400 text-sm mt-2">' + escapeHtml(data.message || 'Results are not kept. Run a new scan.') + '</p>'; return; }
      ASM.lastData = data;
      asmRenderReport(data);
    } catch (e) {
      area.innerHTML = '<p class="text-red-400 text-sm mt-2">Polling failed.</p>';
    }
  };
  tick();
}

function asmSev(sev) {
  const map = { critical: 'bg-red-950 text-red-400', high: 'bg-orange-950 text-orange-400',
    medium: 'bg-amber-950 text-amber-400', low: 'bg-sky-950 text-sky-400', info: 'bg-gray-800 text-gray-400' };
  return '<span class="px-2 py-0.5 rounded text-xs font-mono ' + (map[sev] || map.info) + '">' + escapeHtml(sev) + '</span>';
}

// Shared one-time result chrome, used by ASM and Hunt report views.
function asmOneTimeNotice() {
  return '<div class="bg-amber-950 border border-amber-800 rounded p-3 mb-3 text-sm text-amber-200 font-semibold">' +
    'Results are not kept. Download the PDF now. This page is deleted when the PDF download completes, or otherwise by the sweep that runs every 15 minutes once the result is an hour old (at most about 75 minutes after the run).</div>';
}
function asmSourceStatusHtml(data) {
  const ss = data.source_status || [];
  if (!ss.length) return '';
  const titleCase = w => String(w || '').replace(/\b\w/g, m => m.toUpperCase());
  const chip = s => {
    const c = s.status === 'answered' ? 'text-green-400' : (s.status === 'failed' ? 'text-red-400' : 'text-gray-500');
    const note = s.note ? ' <span class="text-gray-600">(' + escapeHtml(s.note) + ')</span>' : '';
    return '<span class="text-xs font-mono ' + c + '">' + escapeHtml(s.source) + ': ' + escapeHtml(titleCase(s.status)) + note + '</span>';
  };
  let h = '';
  if (data.incomplete) {
    h += '<div class="bg-red-950 border border-red-800 rounded p-2 mb-2 text-xs text-red-300">INCOMPLETE run: a discovery source did not answer, so a missing result is not a clean zero.</div>';
  }
  h += '<div class="flex flex-wrap gap-x-4 gap-y-1 mb-3">' + ss.map(chip).join('') + '</div>';
  return h;
}
async function asmDownloadPdf(urlBase, id, label) {
  const btn = document.getElementById(label);
  const prev = btn ? btn.textContent : '';
  if (btn) { btn.textContent = 'Preparing...'; btn.disabled = true; }
  try {
    const res = await fetch(urlBase + '/' + encodeURIComponent(id) + '/report.pdf');
    if (!res.ok) { if (btn) { btn.textContent = 'Not available'; } return; }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'falconeye-report-' + id + '.pdf';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    if (btn) { btn.textContent = 'Downloaded (purged)'; }
  } catch (e) { if (btn) { btn.textContent = prev || 'Download PDF'; btn.disabled = false; } }
}

function asmRenderReport(data) {
  const area = document.getElementById('asm-scan-area');
  const sc = data.severity_counts || {};
  let html = '<div class="mt-3 bg-gray-900 border border-gray-800 rounded p-4">';
  html += '<div class="flex justify-between items-center mb-3 flex-wrap gap-2">' +
    '<h3 class="font-bold">Report: ' + escapeHtml(data.title || data.domain || '') + '</h3></div>';
  html += asmOneTimeNotice();
  html += asmSourceStatusHtml(data);
  html += '<div class="grid grid-cols-2 md:grid-cols-4 gap-2 mb-4">' +
    asmTile(sc.critical || 0, 'Critical', 'text-red-400') +
    asmTile(sc.high || 0, 'High', 'text-orange-400') +
    asmTile(sc.medium || 0, 'Medium', 'text-amber-400') +
    asmTile(data.in_scope || 0, 'Hosts in scope', 'text-gray-100') + '</div>';
  html += '<h4 class="text-xs uppercase tracking-wide text-gray-500 font-mono mb-2">Findings</h4>';
  if ((data.findings || []).length) {
    html += '<div class="space-y-2 mb-4">' + data.findings.map(f =>
      '<div class="bg-gray-950 border border-gray-800 rounded p-2 text-sm"><div class="flex gap-2 items-center">' +
      asmSev(f.severity) + '<span class="font-semibold">' + escapeHtml(f.title) + '</span></div>' +
      '<div class="text-gray-400 font-mono text-xs mt-1 break-all">' + escapeHtml(f.detail || '') + '</div></div>').join('') + '</div>';
  } else { html += '<p class="text-gray-500 text-sm mb-4">No findings.</p>'; }
  html += '<h4 class="text-xs uppercase tracking-wide text-gray-500 font-mono mb-2">Hosts</h4>';
  html += '<div class="overflow-x-auto"><table class="w-full text-xs"><thead><tr class="text-gray-500 border-b border-gray-800">' +
    '<th class="text-left py-1">Host</th><th class="text-left py-1">IP</th><th class="text-left py-1">Ports</th><th class="text-left py-1">Server</th></tr></thead><tbody>';
  (data.hosts || []).forEach(h => {
    const ports = h.kind === 'own' ? ((h.ports || []).join(', ') || 'none')
      : (h.kind === 'cdn' ? ('<span class="text-sky-400">behind CDN (' + escapeHtml(h.cdn || 'CDN') + '), ports not scanned</span>')
        : ('<span class="text-sky-400">reference only: CNAME ' + escapeHtml(h.cname || '') + '</span>'));
    html += '<tr class="border-b border-gray-900"><td class="py-1 font-mono">' + escapeHtml(h.host) + '</td>' +
      '<td class="py-1 font-mono">' + escapeHtml((h.resolved_ips || []).join(', ') || 'n/a') + '</td>' +
      '<td class="py-1 font-mono">' + ports + '</td>' +
      '<td class="py-1 font-mono">' + escapeHtml(h.server || 'n/a') + '</td></tr>';
  });
  html += '</tbody></table></div>';
  html += '<div class="flex gap-2 mt-4 flex-wrap items-center">' +
    '<button id="asm-dl-pdf" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300">Download PDF</button>' +
    '<button id="asm-ex-json" class="bg-gray-800 text-gray-100 px-3 py-1 rounded text-xs hover:bg-gray-700">JSON</button>' +
    '<button id="asm-ex-csv" class="bg-gray-800 text-gray-100 px-3 py-1 rounded text-xs hover:bg-gray-700">CSV</button></div>';
  html += '</div>';
  area.innerHTML = html;
  document.getElementById('asm-dl-pdf').addEventListener('click', () => asmDownloadPdf('/api/asm/scan', data.scan_id, 'asm-dl-pdf'));
  document.getElementById('asm-ex-json').addEventListener('click', () => asmExport('/api/asm/scan', data.scan_id, 'json'));
  document.getElementById('asm-ex-csv').addEventListener('click', () => asmExport('/api/asm/scan', data.scan_id, 'csv'));
}

function asmTile(n, label, color) {
  return '<div class="bg-gray-950 border border-gray-800 rounded p-3"><div class="text-2xl font-bold ' + color + '">' +
    n + '</div><div class="text-xs text-gray-500 uppercase">' + escapeHtml(label) + '</div></div>';
}

async function asmExport(urlBase, scanId, fmt) {
  try {
    const res = await fetch(urlBase + '/' + encodeURIComponent(scanId) + '/export.' + fmt);
    if (!res.ok) return;
    const text = await res.text();
    const blob = new Blob([text], { type: fmt === 'csv' ? 'text/csv;charset=utf-8' : 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'falconeye-report-' + scanId + '.' + fmt;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  } catch (e) { /* ignore */ }
}

async function asmManage(domain, action) {
  const msg = document.getElementById('asm-manage-msg');
  msg.innerHTML = '<span class="text-gray-400 animate-pulse">Working...</span>';
  try {
    const res = await fetch('/api/asm/manage/' + action, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: domain }),
    });
    const data = await res.json();
    if (!res.ok) { msg.innerHTML = '<span class="text-red-400">' + escapeHtml(data.error || 'failed') + '</span>'; return; }
    if (action === 'revoke') { asmShow('<p class="text-sm text-gray-300">Access revoked and every record for this domain deleted.</p>'); return; }
    msg.innerHTML = '<span class="text-green-400">Done.</span>';
  } catch (e) { msg.innerHTML = '<span class="text-red-400">Request failed.</span>'; }
}

// ---- Operator mode (unlinked, only when configured) ----
function asmRenderOperatorUnlock() {
  const panel = document.getElementById('asm-operator-panel');
  panel.innerHTML =
    '<div class="bg-gray-900 border border-amber-800 rounded p-4 mt-4">' +
    '<h3 class="font-bold mb-2 text-amber-400">Operator unlock</h3>' +
    '<p class="text-gray-400 text-sm mb-3">Verification is skipped in operator mode. Each scan needs an engagement reference.</p>' +
    '<input id="asm-op-key" type="password" placeholder="Operator key" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2">' +
    '<input id="asm-op-code" placeholder="Authenticator code" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2 font-mono" style="max-width:200px">' +
    '<button id="asm-op-unlock" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300">Unlock</button>' +
    '<div id="asm-op-msg" class="text-sm mt-2"></div></div>';
  document.getElementById('asm-op-unlock').addEventListener('click', asmOperatorUnlock);
}

async function asmOperatorUnlock() {
  const key = document.getElementById('asm-op-key').value;
  const code = document.getElementById('asm-op-code').value;
  const msg = document.getElementById('asm-op-msg');
  msg.innerHTML = '<span class="text-gray-400 animate-pulse">Unlocking...</span>';
  try {
    const res = await fetch('/api/asm/operator/unlock', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: key, code: code }),
    });
    const data = await res.json();
    if (!res.ok) { msg.innerHTML = '<span class="text-red-400">' + escapeHtml(data.error || 'Unlock failed.') + '</span>'; return; }
    asmRenderOperatorScan();
  } catch (e) { msg.innerHTML = '<span class="text-red-400">Request failed.</span>'; }
}

function asmRenderOperatorScan() {
  const panel = document.getElementById('asm-operator-panel');
  panel.innerHTML =
    '<div class="bg-gray-900 border border-amber-800 rounded p-4 mt-4">' +
    '<div class="flex justify-between items-center mb-2"><h3 class="font-bold text-amber-400">Operator scan</h3>' +
    '<button id="asm-op-lock" class="text-xs text-gray-400 hover:text-amber-400">Lock</button></div>' +
    '<input id="asm-op-domain" placeholder="domain" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2 font-mono">' +
    '<input id="asm-op-eng" placeholder="Engagement reference (required)" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2">' +
    '<button id="asm-op-scan" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300">Run operator scan</button>' +
    '<div id="asm-scan-area"></div></div>';
  document.getElementById('asm-op-lock').addEventListener('click', asmOperatorLock);
  document.getElementById('asm-op-scan').addEventListener('click', () => {
    const domain = document.getElementById('asm-op-domain').value.trim().toLowerCase();
    const eng = document.getElementById('asm-op-eng').value.trim();
    ASM.domain = domain;
    asmRunScan(domain, true, eng);
  });
}

async function asmOperatorLock() {
  try { await fetch('/api/asm/operator/lock', { method: 'POST' }); } catch (e) { /* ignore */ }
  asmRenderOperatorUnlock();
}

function downloadAsmPdf(data) {
  if (!fePdfReady()) return;
  const st = fePdfNew();
  const s = data.summary || {};
  const sc = s.severity_counts || {};
  const sub = ['Attack surface report', 'Generated ' + (s.generated || fePdfUtcStamp())];
  if (data.operator && data.engagement) sub.push('Engagement: ' + data.engagement);
  feBrandHeader(st, data.domain + ' attack surface', sub);
  feHeading(st, 'Summary');
  feKeyVal(st, 'Hosts in scope', String(s.in_scope || 0));
  feKeyVal(st, 'Behind CDN', String(s.behind_cdn || 0));
  feKeyVal(st, 'References', String(s.references || 0));
  feKeyVal(st, 'Findings', (sc.critical || 0) + ' critical, ' + (sc.high || 0) + ' high, ' +
    (sc.medium || 0) + ' medium, ' + (sc.low || 0) + ' low');
  feHeading(st, 'Findings');
  const frows = (data.findings || []).map(f => [f.severity, f.host || 'n/a', f.title, f.detail || 'n/a']);
  if (frows.length) {
    feTable(st, [{ title: 'Severity', kind: 'nowrap' }, { title: 'Host', kind: 'any', mono: true },
      { title: 'Finding', kind: 'words' }, { title: 'Detail', kind: 'words' }], frows);
  } else { feText(st, 'No findings.'); }
  feHeading(st, 'Hosts');
  const hrows = (data.hosts || []).map(h => [h.host, h.kind,
    (h.resolved_ips || []).length ? h.resolved_ips : 'n/a',
    h.kind === 'own' ? ((h.ports || []).join(' ') || 'none') : 'not scanned',
    h.server || 'n/a']);
  if (hrows.length) {
    feTable(st, [{ title: 'Host', kind: 'any', mono: true }, { title: 'Kind', kind: 'nowrap' },
      { title: 'IPs', kind: 'nowrap', mono: true }, { title: 'Ports', kind: 'words', mono: true },
      { title: 'Server', kind: 'words' }], hrows);
  }
  feHeading(st, 'Sources');
  (s.attribution || []).forEach(a => feText(st, a, { size: 8, color: FE_PDF.muted }));
  feWatermark(st, data.domain);
  const footer = data.domain + ' / generated ' + (s.generated || fePdfUtcStamp()) +
    (data.operator && data.engagement ? (' / engagement ' + data.engagement) : '');
  feFooterAll(st, [footer, (FE_CONFIG.siteOrigin || 'FalconEye').replace(/^https?:\/\//, '')]);
  st.doc.save('falconeye-asm-' + feSanitizeName(data.domain) + '-' + fePdfDate() + '.pdf');
}
// ===ASM_END===


// ===HUNT_START===
// Phishing Domain Hunt tab. Public and ungated. One-time results plus a
// server-side PDF. No em dashes in this block (a test enforces it).
const HUNT = { poll: null };

function huntEl(id) { return document.getElementById(id); }
function huntResult() { return huntEl('hunt-result'); }
function huntShow(html) { const el = huntResult(); if (el) { el.innerHTML = html; el.classList.remove('hidden'); } }

function initPhishingHunt() {
  const btn = huntEl('hunt-btn');
  if (btn && !btn._wired) {
    btn._wired = true;
    btn.addEventListener('click', huntRun);
    const kw = huntEl('hunt-keyword');
    if (kw) kw.addEventListener('keydown', e => { if (e.key === 'Enter') huntRun(); });
  }
  huntOperatorInit();
}

// Operator key on the Hunt tab. Shares the Attack Surface operator session (same
// unlock endpoint and cookie), so unlocking or locking here does the same there.
async function huntOperatorInit() {
  const box = huntEl('hunt-operator');
  if (!box || !((window.FALCONEYE_CONFIG || {}).asmOperatorConfigured)) return;
  let active = false;
  try {
    const r = await fetch('/api/asm/session');
    active = !!(await r.json()).operator;
  } catch (e) { active = false; }
  HUNT.operator = active;
  if (active) {
    box.innerHTML = '<div class="bg-amber-950 border border-amber-800 rounded p-3 text-sm flex items-center justify-between gap-2 flex-wrap">' +
      '<span class="text-amber-200">Operator mode active. Hunts bypass the public daily cap and use the operator caps.</span>' +
      '<input id="hunt-op-engagement" placeholder="Engagement reference (optional)" class="bg-gray-950 border border-gray-700 rounded px-3 py-1 text-xs font-mono" style="max-width:260px">' +
      '<button id="hunt-op-lock" class="bg-gray-800 text-gray-100 px-3 py-1 rounded text-xs hover:bg-gray-700">Lock</button></div>';
    huntEl('hunt-op-lock').addEventListener('click', huntOperatorLock);
  } else {
    box.innerHTML = '<details class="text-xs"><summary class="text-gray-500 cursor-pointer">Operator key</summary>' +
      '<div class="bg-gray-900 border border-gray-800 rounded p-3 mt-2">' +
      '<input id="hunt-op-key" type="password" placeholder="Operator key" class="block w-full bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2">' +
      '<input id="hunt-op-code" placeholder="Authenticator code" class="block bg-gray-950 border border-gray-700 rounded px-3 py-2 text-sm mb-2 font-mono" style="max-width:200px">' +
      '<button id="hunt-op-unlock" class="bg-amber-400 text-gray-950 font-bold px-4 py-1.5 rounded text-sm hover:bg-amber-300">Unlock</button>' +
      '<div id="hunt-op-msg" class="mt-2"></div></div></details>';
    huntEl('hunt-op-unlock').addEventListener('click', huntOperatorUnlock);
  }
}

async function huntOperatorUnlock() {
  const key = (huntEl('hunt-op-key').value || '');
  const code = (huntEl('hunt-op-code').value || '').trim();
  const msg = huntEl('hunt-op-msg');
  try {
    const r = await fetch('/api/asm/operator/unlock', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: key, code: code }),
    });
    const data = await r.json();
    if (!r.ok) { msg.innerHTML = '<span class="text-red-400">' + escapeHtml(data.error || 'Unlock failed.') + '</span>'; return; }
    huntOperatorInit();
  } catch (e) { msg.innerHTML = '<span class="text-red-400">Request failed.</span>'; }
}

async function huntOperatorLock() {
  try { await fetch('/api/asm/operator/lock', { method: 'POST' }); } catch (e) {}
  huntOperatorInit();
}

async function huntRun() {
  if (!((window.FALCONEYE_CONFIG || {}).huntEnabled)) {
    huntShow('<p class="text-gray-400 text-sm">The Phishing Hunt is not enabled on this server.</p>');
    return;
  }
  const keyword = (huntEl('hunt-keyword').value || '').trim().toLowerCase();
  const legit = (huntEl('hunt-legit').value || '').trim().toLowerCase();
  if (keyword.length < 3 || /[*%]/.test(keyword)) {
    huntShow('<p class="text-red-400 text-sm">Enter a brand keyword of at least 3 characters, no wildcards.</p>');
    return;
  }
  huntShow('<p class="text-gray-400 text-sm animate-pulse">Submitting hunt...</p>');
  const engEl = huntEl('hunt-op-engagement');
  const engagement = (engEl && engEl.value || '').trim();
  try {
    const res = await fetch('/api/hunt', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keyword: keyword, legit_domain: legit, engagement: engagement }),
    });
    const data = await res.json();
    if (!res.ok) { huntShow('<p class="text-red-400 text-sm">' + escapeHtml(data.error || 'failed') + '</p>'); return; }
    huntPoll(data.scan_id);
  } catch (e) { huntShow('<p class="text-red-400 text-sm">Request failed: ' + escapeHtml(e.message) + '</p>'); }
}

function huntPoll(id) {
  if (HUNT.poll) clearTimeout(HUNT.poll);
  const tick = async () => {
    try {
      const res = await fetch('/api/hunt/' + encodeURIComponent(id));
      const data = await res.json();
      if (res.status === 404) { huntShow('<p class="text-red-400 text-sm">Hunt not found.</p>'); return; }
      if (data.state === 'queued' || data.state === 'running') {
        const cap = data.capacity || {};
        huntShow('<p class="text-gray-400 text-sm animate-pulse">' +
          (data.state === 'queued' ? ('Queued (' + (cap.active || 0) + ' running)...') : 'Hunting...') + '</p>');
        HUNT.poll = setTimeout(tick, 2500);
        return;
      }
      if (data.state === 'error') { huntShow('<p class="text-red-400 text-sm">Hunt error: ' + escapeHtml(data.error || 'unknown') + '</p>'); return; }
      if (data.state === 'expired') { huntShow('<p class="text-gray-400 text-sm">' + escapeHtml(data.message || 'Results are not kept. Run a new hunt.') + '</p>'); return; }
      huntRenderResults(data);
    } catch (e) { huntShow('<p class="text-red-400 text-sm">Polling failed.</p>'); }
  };
  tick();
}

function huntVerdict(v) {
  const map = { 'likely phishing': 'bg-red-950 text-red-400', 'brand abuse': 'bg-purple-950 text-purple-300',
    'suspicious': 'bg-orange-950 text-orange-400',
    'brand-referencing': 'bg-sky-950 text-sky-300', 'parked': 'bg-gray-800 text-gray-400',
    'unknown': 'bg-gray-800 text-gray-300', 'unrelated': 'bg-sky-950 text-sky-400' };
  const label = String(v || 'unrelated').replace(/\b\w/g, m => m.toUpperCase());
  return '<span class="px-2 py-0.5 rounded text-xs font-mono ' + (map[v] || map.unrelated) + '">' + escapeHtml(label) + '</span>';
}

function huntRenderResults(data) {
  const sc = data.severity_counts || {};
  let html = '<div class="bg-gray-900 border border-gray-800 rounded p-4">';
  html += '<div class="flex justify-between items-center mb-3 flex-wrap gap-2">' +
    '<h3 class="font-bold">Hunt: ' + escapeHtml(data.title || '') +
    (data.legit_domain ? ' <span class="text-gray-500 text-sm font-mono">vs ' + escapeHtml(data.legit_domain) + '</span>' : '') + '</h3></div>';
  html += asmOneTimeNotice();
  html += asmSourceStatusHtml(data);
  if (data.nrd_off) {
    html += '<div class="bg-gray-950 border border-gray-800 rounded p-2 mb-3 text-xs text-gray-400">Newly registered domain feed is not configured, so brand-new registrations may be missed.</div>';
  }
  html += '<div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-7 gap-2 mb-3">' +
    asmTile(sc['likely phishing'] || 0, 'Likely phishing', 'text-red-400') +
    asmTile(sc['brand abuse'] || 0, 'Brand abuse', 'text-purple-300') +
    asmTile(sc['suspicious'] || 0, 'Suspicious', 'text-orange-400') +
    asmTile(sc['brand-referencing'] || 0, 'Brand-referencing', 'text-sky-300') +
    asmTile(sc['parked'] || 0, 'Parked', 'text-gray-300') +
    asmTile(sc['unknown'] || 0, 'Unknown', 'text-gray-300') +
    asmTile(sc['unrelated'] || 0, 'Unrelated', 'text-sky-400') + '</div>';
  const pp = data.pipeline || {};
  html += '<div class="text-xs text-gray-400 mb-3 font-mono">' +
    (pp.discovered || 0) + ' discovered &middot; ' + (pp.considered || 0) + ' considered &middot; ' +
    (pp.resolved || 0) + ' registered &middot; ' + (pp.taken_down || 0) + ' possibly taken down &middot; ' +
    (pp.wildcard || 0) + ' wildcard &middot; ' + (pp.irrelevant || 0) + ' irrelevant dropped &middot; ' +
    (pp.not_registered || 0) + ' not registered &middot; ' + (pp.fetched || 0) + ' fetched &middot; ' +
    (pp.keyword_hits || 0) + ' keyword hits</div>';
  const groupBlock = (cm, label, cls, titleCls) => {
    const w = cm.window || {};
    const win = w.first ? (escapeHtml(w.first) + ' to ' + escapeHtml(w.last || w.first)) : 'dates not published';
    const meta = [];
    if ((cm.corroboration || []).length) meta.push('corroboration: ' + escapeHtml(cm.corroboration.join('; ')));
    if ((cm.registrars || []).length) meta.push('registrars seen: ' + escapeHtml(cm.registrars.join(', ')));
    if ((cm.tlds || []).length) meta.push('TLDs: ' + escapeHtml(cm.tlds.join(', ')));
    if (cm.abuse) meta.push('registrar abuse: ' + escapeHtml(cm.abuse));
    // Per-domain registrar data from RDAP, not a single inferred value.
    const rows = (cm.member_rows && cm.member_rows.length)
      ? cm.member_rows : (cm.members || []).map(d => ({ domain: d }));
    const mrows = rows.map(m =>
      '<tr><td class="pr-3 py-0.5 font-mono break-all">' + escapeHtml(m.domain) + '</td>' +
      '<td class="pr-3 py-0.5">' + escapeHtml(m.registrar || 'unknown') + '</td>' +
      '<td class="py-0.5 font-mono">' + escapeHtml(m.reg_date || 'n/a') + '</td></tr>').join('');
    // By registrar with the RDAP abuse email, for one report per registrar.
    const groups = cm.registrar_groups || [];
    const grows = groups.map(g =>
      '<tr><td class="pr-3 py-0.5 align-top">' + escapeHtml(g.registrar || 'unknown') + '</td>' +
      '<td class="pr-3 py-0.5 align-top font-mono">' + escapeHtml(g.abuse || 'no abuse email published') + '</td>' +
      '<td class="py-0.5 font-mono break-all">' + escapeHtml((g.domains || []).join(', ')) + '</td></tr>').join('');
    const groupTable = groups.length
      ? '<div class="text-xs text-gray-500 mt-2 mb-1">By registrar (for abuse reports):</div>' +
        '<table class="text-xs text-gray-300 w-full"><thead><tr class="text-gray-500">' +
        '<th class="text-left font-normal pr-3">Registrar</th><th class="text-left font-normal pr-3">Abuse email (RDAP)</th>' +
        '<th class="text-left font-normal">Domains</th></tr></thead><tbody>' + grows + '</tbody></table>'
      : '';
    // Members registered outside the burst that share no distinctive attribute.
    const outs = cm.outliers_related || [];
    const outTable = outs.length
      ? '<div class="text-xs text-gray-500 mt-2 mb-1">Related, outside the burst (scored on their own, not part of the campaign):</div>' +
        '<table class="text-xs text-gray-300 w-full"><thead><tr class="text-gray-500">' +
        '<th class="text-left font-normal pr-3">Domain</th><th class="text-left font-normal pr-3">Registrar</th>' +
        '<th class="text-left font-normal">Registered</th></tr></thead><tbody>' +
        outs.map(o => '<tr><td class="pr-3 py-0.5 font-mono break-all">' + escapeHtml(o.domain) + '</td>' +
          '<td class="pr-3 py-0.5">' + escapeHtml(o.registrar || 'unknown') + '</td>' +
          '<td class="py-0.5 font-mono">' + escapeHtml(o.reg_date || 'n/a') + '</td></tr>').join('') +
        '</tbody></table>'
      : '';
    return '<div class="' + cls + ' rounded p-3 mb-3">' +
      '<div class="font-bold ' + titleCls + ' text-sm mb-1">' + label + ': ' + escapeHtml(cm.theme || 'brand lookalikes') +
      ' <span class="font-normal text-gray-400">(' + (cm.count || 0) + ' domains, ' + win + ')</span></div>' +
      (meta.length ? '<div class="text-xs text-gray-400 mb-1">' + meta.join(' &middot; ') + '</div>' : '') +
      '<table class="text-xs text-gray-300 w-full"><thead><tr class="text-gray-500">' +
      '<th class="text-left font-normal pr-3">Domain</th><th class="text-left font-normal pr-3">Registrar (RDAP)</th>' +
      '<th class="text-left font-normal">Registered</th></tr></thead><tbody>' + mrows + '</tbody></table>' +
      groupTable + outTable + '</div>';
  };
  (data.campaigns || []).forEach(cm => {
    html += groupBlock(cm, 'Campaign', 'bg-red-950 border border-red-800', 'text-red-300');
  });
  (data.related_groups || []).forEach(cm => {
    html += groupBlock(cm, 'Related brand-themed', 'bg-gray-900 border border-gray-800', 'text-sky-300');
  });
  html += '<div class="overflow-x-auto"><table class="w-full text-xs"><thead><tr class="text-gray-500 border-b border-gray-800">' +
    '<th class="text-left py-1">Candidate</th><th class="text-left py-1">Source</th><th class="text-left py-1">Verdict</th><th class="text-left py-1">Score</th>' +
    '<th class="text-left py-1">Evidence</th><th class="text-left py-1">Actions</th></tr></thead><tbody>';
  // Wrap long domains at dots and hyphens (zero-width break), not mid-label.
  const wbrDom = d => escapeHtml(String(d || '')).replace(/([.-])/g, '$1<wbr>');
  (data.candidates || []).forEach(c => {
    let ev = (c.evidence || []).map(x => escapeHtml(x)).join('; ');
    if (c.urlscan_result) {
      ev += ' <a href="' + escapeAttr(c.urlscan_result) + '" target="_blank" rel="noopener" class="text-amber-400">urlscan result</a>';
    }
    const ageStr = (typeof c.age_days === 'number' && c.age_days >= 0) ? ' (' + c.age_days + 'd)' : '';
    const regLines = [];
    if (c.registered) regLines.push('reg ' + escapeHtml(c.registered) + ageStr);
    else if (c.reg_note) regLines.push(escapeHtml(c.reg_note));
    if (c.ct_first_seen) regLines.push('first live (CT) ' + escapeHtml(c.ct_first_seen) + (c.registered ? '' : ageStr));
    if (c.urlscan_first_seen) regLines.push('urlscan first seen ' + escapeHtml(c.urlscan_first_seen));
    const reg = regLines.join('<br>');
    const camp = c.campaign_id ? ' <span class="text-red-400" title="campaign member">&#9733;</span>' : '';
    const acts = '<a href="' + escapeAttr(c.gsb_url || '#') + '" target="_blank" rel="noopener" class="text-amber-400 mr-2">Safe Browsing</a>' +
      '<a href="#" class="text-amber-400 mr-2" data-piv-domain="' + escapeAttr(c.domain) + '">Domain Intel</a>' +
      '<a href="#" class="text-amber-400" data-piv-kit="' + escapeAttr(c.domain) + '">Deep Kit</a>';
    html += '<tr class="border-b border-gray-900 align-top">' +
      '<td class="py-1 font-mono" style="word-break:normal;overflow-wrap:anywhere">' + wbrDom(c.domain) + camp + (reg ? '<div class="text-gray-600">' + reg + '</div>' : '') + '</td>' +
      '<td class="py-1 text-gray-500 font-mono">' + escapeHtml(c.source || 'dnstwist') + '</td>' +
      '<td class="py-1">' + huntVerdict(c.verdict) + '</td>' +
      '<td class="py-1 font-mono">' + (c.score || 0) + '</td>' +
      '<td class="py-1 text-gray-400 break-words">' + (ev || 'n/a') + '</td>' +
      '<td class="py-1">' + acts + '</td></tr>';
  });
  html += '</tbody></table></div>';
  html += '<div class="flex gap-2 mt-4 flex-wrap items-center">' +
    '<button id="hunt-dl-pdf" class="bg-amber-400 text-gray-950 font-bold px-4 py-2 rounded text-sm hover:bg-amber-300">Download PDF</button>' +
    '<button id="hunt-ex-json" class="bg-gray-800 text-gray-100 px-3 py-1 rounded text-xs hover:bg-gray-700">JSON</button></div>';
  html += '<p class="text-gray-600 text-xs mt-3">Verdicts are automated assessments from public data, not determinations; verify before acting. Sources: urlscan.io, dnstwist, crt.sh, WHOISDS newly registered domains, RDAP and whois, Cert Spotter, RIPEstat, and URLhaus when configured.</p>';
  html += '</div>';
  huntShow(html);
  huntEl('hunt-dl-pdf').addEventListener('click', () => asmDownloadPdf('/api/hunt', data.scan_id, 'hunt-dl-pdf'));
  huntEl('hunt-ex-json').addEventListener('click', () => asmExport('/api/hunt', data.scan_id, 'json'));
  huntResult().querySelectorAll('[data-piv-domain]').forEach(a => a.addEventListener('click', e => {
    e.preventDefault(); huntPivot('domain', a.getAttribute('data-piv-domain'));
  }));
  huntResult().querySelectorAll('[data-piv-kit]').forEach(a => a.addEventListener('click', e => {
    e.preventDefault(); huntPivot('scanner', a.getAttribute('data-piv-kit'));
  }));
}

function huntPivot(tab, value) {
  const ids = { domain: 'domain-input', scanner: 'scan-url' };
  showTab(tab);
  setTimeout(() => {
    const inp = document.getElementById(ids[tab]);
    if (inp) {
      inp.value = tab === 'scanner' ? ('https://' + value + '/') : value;
      inp.focus();
    }
  }, 50);
}
// ===HUNT_END===
