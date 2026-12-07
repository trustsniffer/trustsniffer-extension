// TrustSniffer extension: background service worker.
//
// What runs here and why:
//   · Context menus: "Check this wallet" on a selected address, "Check this site" on a page.
//   · Long operations (a website analysis, a full AML report build) run HERE, not in the popup, so
//     closing the popup does not cancel them. Their state lives in chrome.storage.session.
//   · Two opt-in features, each behind an OPTIONAL permission the user grants from the settings page:
//       - warnings on sites TrustSniffer rates Critical Risk ("tabs"): the Critical list is downloaded
//         and matched in the browser, so the sites you visit are never sent anywhere;
//       - a notification when new confirmed freezes land ("notifications").
import * as api from './lib/api.js';
import { hostOf, hostChain, parseAddress } from './lib/parse.js';
import { pageSnapshot, fetchSitePages } from './lib/capture.js';
import { selectSitePages } from './lib/sitePages.js';

const RISK_ALARM = 'risk-refresh';
const FREEZE_ALARM = 'freeze-poll';
const DEFAULTS = { warnRisky: false, freezeAlerts: false };
const RUN_POLL_MS = 3000;
const RUN_MAX_MS = 6 * 60_000;
const REPORT_MAX_MS = 20 * 60_000;   // the page waits as long as the dashboard does (a busy wallet took 4 min 14 s on 2026-12-04)

// ── settings ───────────────────────────────────────────────────────────────────────────────────
async function settings() {
  const { settings: s } = await chrome.storage.local.get('settings');
  return { ...DEFAULTS, ...(s || {}) };
}
async function hasPermission(permission) {
  try { return await chrome.permissions.contains({ permissions: [permission] }); } catch { return false; }
}

/** Keep the alarms exactly in line with what the user enabled and granted. */
async function syncSchedules() {
  const s = await settings();
  if (s.warnRisky && await hasPermission('tabs')) {
    await chrome.alarms.create(RISK_ALARM, { delayInMinutes: 0.1, periodInMinutes: 720 });
  } else {
    await chrome.alarms.clear(RISK_ALARM);
    riskSet = null;
    await chrome.storage.local.remove('riskList');
  }
  if (s.freezeAlerts && await hasPermission('notifications')) {
    await chrome.alarms.create(FREEZE_ALARM, { delayInMinutes: 1, periodInMinutes: 15 });
  } else {
    await chrome.alarms.clear(FREEZE_ALARM);
  }
}

// ── install / startup ──────────────────────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(async () => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'ts-check-wallet', title: 'Check this wallet with TrustSniffer', contexts: ['selection'] });
    chrome.contextMenus.create({ id: 'ts-check-site', title: 'Check this site with TrustSniffer', contexts: ['page'] });
  });
  const { settings: s } = await chrome.storage.local.get('settings');
  if (!s) await chrome.storage.local.set({ settings: DEFAULTS });
  await syncSchedules();
});
chrome.runtime.onStartup.addListener(syncSchedules);
chrome.permissions.onAdded.addListener(syncSchedules);
chrome.permissions.onRemoved.addListener(syncSchedules);
chrome.storage.onChanged.addListener((changes, area) => { if (area === 'local' && changes.settings) syncSchedules(); });

// ── context menus ──────────────────────────────────────────────────────────────────────────────
async function openPopupOr(fallbackUrl) {
  try { await chrome.action.openPopup(); } catch { await chrome.tabs.create({ url: fallbackUrl }); }
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId === 'ts-check-wallet') {
    const parsed = parseAddress(info.selectionText);
    await chrome.storage.session.set({ pending: { tab: 'wallet', address: parsed?.address || null, raw: parsed ? null : String(info.selectionText || '').slice(0, 80) } });
    return openPopupOr(`${api.BASE}/on-chain-risk`);
  }
  if (info.menuItemId === 'ts-check-site') {
    await chrome.storage.session.set({ pending: { tab: 'site' } });
    const host = hostOf(info.pageUrl);
    return openPopupOr(host ? `${api.BASE}/report/${encodeURIComponent(host)}` : `${api.BASE}/web-intelligence`);
  }
});

// ── long operations ────────────────────────────────────────────────────────────────────────────
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const runKey = (host) => `run:${host}`;
const reportKey = (addr) => `report:${addr}`;
async function put(key, value) { await chrome.storage.session.set({ [key]: { ...value, updated_at: Date.now() } }); }
async function get(key) { return (await chrome.storage.session.get(key))[key] || null; }

const DONE = new Set(['PUBLISHED', 'CACHED', 'FRESH_REPORT_REUSED', 'NEW_ANALYSIS_STARTED']);
const CUT_CONNECTION = new Set([0, 499, 502, 503, 504, 520, 521, 522, 523, 524]);

/**
 * A website analysis, exactly as the home page runs one: POST /api/run with a status poll beside it,
 * because the analysis finishes on the server even if the long request is cut.
 */
async function runSite(host, pageUrl) {
  const key = runKey(host);
  const current = await get(key);
  if (current?.state === 'running' && Date.now() - current.started_at < RUN_MAX_MS) return;
  let baseline = null;
  try { baseline = (await api.runStatusByDomain(host))?.run_id || null; } catch { /* no prior run */ }
  const started = Date.now();
  // The baseline travels with the state, so the POPUP can also tell when this run finished: Chrome
  // may stop this service worker mid-run, and a watcher that dies must not leave a spinner behind.
  await put(key, { state: 'running', started_at: started, baseline });

  let settled = false;
  const finish = async (state, extra = {}) => {
    if (settled) return;
    settled = true;
    await put(key, { state, started_at: started, ...extra });
    await chrome.action.setBadgeText({ text: state === 'done' ? '✓' : '' }).catch(() => {});
    if (state === 'done') setTimeout(() => chrome.action.setBadgeText({ text: '' }).catch(() => {}), 8000);
    if (state === 'done' && await hasPermission('notifications')) {
      chrome.notifications.create(`done:${host}`, { type: 'basic', iconUrl: 'icons/icon128.png', title: 'TrustSniffer report ready', message: `The analysis of ${host} is finished.` });
    }
  };

  let origin;
  try { origin = new URL(pageUrl).origin; } catch { origin = `https://${host}`; }
  api.startAnalysis(origin).then(({ data }) => {
    if (data && data.ok !== false && (DONE.has(String(data.status)) || data.report_id || data.report_ref)) {
      return finish('done', { subject: data.subject || data.domain || data.canonical_domain || host });
    }
    return null;
  }).catch((err) => {
    // A cut connection is not a failure: the analysis continues on the server and the poll finds it.
    // That includes the CDN giving up on a long request (Cloudflare 520-524; flickr.com answered 524
    // after 100 s on 2026-10-03 and finished on the server a minute later) and our own timeout (0).
    if (err.status && !CUT_CONNECTION.has(err.status)) finish('failed', { status: err.status, body: err.body, message: err.message });
  });

  while (!settled && Date.now() - started < RUN_MAX_MS) {
    await sleep(RUN_POLL_MS);
    if (settled) break;
    try {
      const s = await api.runStatusByDomain(host);
      await put(key, { state: 'running', started_at: started, baseline, progress: { done: s?.modules_completed ?? null, total: s?.modules_total ?? null } });
      if (s?.report_ready && s.run_id && s.run_id !== baseline) await finish('done', { subject: s.canonical_domain || host });
    } catch { /* keep polling */ }
  }
  if (!settled) await finish('timeout');
}

/** What the popup shows of a finished report: the server's own words, nothing computed here. */
function reportResult(data) {
  const text = (v, max) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);
  const cr = data && typeof data.counterparty_risk === 'object' ? data.counterparty_risk : null;
  return {
    band: text(data?.verdict?.band, 16),
    summary_line: text(data?.summary_line, 200),
    funds_note: text(data?.funds_note, 700),
    counterparty_state: text(cr?.state, 32),
    counterparty_reason: text(cr?.reason, 300),
    counterparty_findings: Number.isFinite(Number(cr?.findings_direct)) ? Number(cr.findings_direct) + Number(cr.findings_second_degree || 0) : null,
  };
}

/** A full AML report build: poll until ready, then open it. The server charges once per window. */
async function buildReport(address) {
  const key = reportKey(address);
  const current = await get(key);
  if (current?.state === 'running' && Date.now() - current.started_at < REPORT_MAX_MS) return;
  const started = Date.now();
  await put(key, { state: 'running', started_at: started });
  let pollUrl = null;
  while (Date.now() - started < REPORT_MAX_MS) {
    try {
      const { status, data } = await api.walletReport(address, pollUrl);
      if (status === 200) {
        // The report states TWO independent results (money flow, counterparties). The popup shows the same
        // one-line statement and the same money-flow sentence the report, the API and the dashboard show.
        await put(key, { state: 'done', started_at: started, result: reportResult(data) });
        await chrome.tabs.create({ url: api.walletReportHtmlUrl(address) });
        return;
      }
      pollUrl = data?.poll_url || pollUrl;
      await put(key, { state: 'running', started_at: started });
      await sleep(Math.min(Math.max(Number(data?.poll_after_ms) || 2000, 1500), 8000));
    } catch (err) {
      // A restart of the server (502/503/504) or a dropped connection is waited through, not a failure.
      if (err.status === 503 || err.status === 502 || err.status === 504 || !err.status) { await sleep(5000); continue; }
      await put(key, { state: 'failed', started_at: started, status: err.status, body: err.body, message: err.message });
      return;
    }
  }
  await put(key, { state: 'timeout', started_at: started });
}

const REFUSAL = {
  account_page: 'This looks like an account page, which is never captured. Open the site\'s public home page and try again.',
  signed_in: 'You appear to be signed in on this site, so the page is not captured. Open the site\'s public home page in a private window and try again.',
  not_a_web_page: 'Only public web pages can be analysed.',
};

const CAPTURE_MAX_BYTES = 3_200_000;   // under the server's 4 MB body limit for /api/extension/capture
const EXTRA_PAGE_HTML = 250_000; const EXTRA_PAGE_TEXT = 25_000;   // server/public/pageCapture.js EXTRA_PAGE_LIMITS
const utf8Bytes = (v) => new TextEncoder().encode(JSON.stringify(v)).length;

/**
 * The site's main public pages (home, about, contact, terms, privacy, FAQ, legal, disclosure), read the way the
 * server reads them for any site it can reach (2026-11-12, owner). Fetched in the visitor's tab, then each one
 * passes through pageSnapshot(html, url) in the same tab: a page that is refused there is simply not sent.
 */
async function readSitePages(tabId, snap) {
  const urls = selectSitePages(snap.links, snap.url).map((p) => p.url);
  if (!urls.length) return [];
  let fetched = [];
  try {
    const [r] = await chrome.scripting.executeScript({ target: { tabId }, func: fetchSitePages, args: [urls] });
    fetched = Array.isArray(r?.result) ? r.result : [];
  } catch { return []; }
  const pages = [];
  let bytes = utf8Bytes(snap);
  for (const f of fetched) {
    let s;
    try {
      const [r] = await chrome.scripting.executeScript({ target: { tabId }, func: pageSnapshot, args: [String(f?.html || ''), String(f?.url || '')] });
      s = r?.result;
    } catch { continue; }
    if (!s || s.refused || !s.url || hostOf(s.url) !== hostOf(snap.url)) continue;
    const page = { url: s.url, title: s.title, text: String(s.text || '').slice(0, EXTRA_PAGE_TEXT), html: String(s.html || '').slice(0, EXTRA_PAGE_HTML) };
    const size = utf8Bytes(page);
    if (bytes + size > CAPTURE_MAX_BYTES) break;
    bytes += size;
    pages.push(page);
  }
  return pages;
}

/**
 * Analyse the page as THIS browser shows it (signed in or not: the website's rules apply). The capture runs in the page (lib/capture.js),
 * strips everything private there, and only the result of that is sent. The server returns a result
 * for this account only.
 */
async function captureSite(host, tabId) {
  const key = runKey(host);
  const current = await get(key);
  if (current?.state === 'running' && Date.now() - current.started_at < RUN_MAX_MS) return;
  const started = Date.now();
  let baseline = null;
  try { baseline = (await api.runStatusByDomain(host))?.run_id || null; } catch { /* no prior run */ }
  await put(key, { state: 'running', started_at: started, mode: 'capture', baseline });
  let snap;
  try {
    const [injected] = await chrome.scripting.executeScript({ target: { tabId }, func: pageSnapshot });
    snap = injected?.result;
  } catch {
    await put(key, { state: 'failed', started_at: started, message: 'This page could not be read. Reload it and try again.' });
    return;
  }
  if (!snap || snap.refused) {
    await put(key, { state: 'failed', started_at: started, message: REFUSAL[snap?.refused] || 'This page could not be captured.' });
    return;
  }
  if (hostOf(snap.url) !== host) {
    await put(key, { state: 'failed', started_at: started, message: 'The page changed while it was being read. Please try again.' });
    return;
  }
  // The site's other main pages, so a blocked site is judged on as much as any other site, not on one page.
  await put(key, { state: 'running', started_at: started, mode: 'capture', stage: 'pages', baseline });
  const pages = await readSitePages(tabId, snap);
  const capture = pages.length ? { ...snap, schema: 'trustsniffer.page_capture/2', pages } : snap;
  const pagesRead = 1 + pages.length;
  // Keep the worker alive while the one long request is pending: an extension API call resets
  // Chrome's idle timer, and a stopped worker would lose the answer.
  const keepAlive = setInterval(() => { put(key, { state: 'running', started_at: started, mode: 'capture', stage: 'analysis', pages: pagesRead, baseline }).catch(() => {}); }, 20_000);
  await put(key, { state: 'running', started_at: started, mode: 'capture', stage: 'analysis', pages: pagesRead, baseline });
  try {
    const result = await api.submitCapture(capture);
    clearInterval(keepAlive);
    // An ordinary website analysis answer: the report is published like any other.
    await put(key, { state: 'done', started_at: started, mode: 'capture', pages: pagesRead, subject: result?.subject || host, result });
    if (await hasPermission('notifications')) {
      chrome.notifications.create(`done:${host}`, { type: 'basic', iconUrl: 'icons/icon128.png', title: 'TrustSniffer report ready', message: `The analysis of ${host} is finished.` });
    }
  } catch (err) {
    clearInterval(keepAlive);
    await put(key, { state: 'failed', started_at: started, status: err.status, body: err.body, message: err.message });
  }
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  if (msg?.type === 'site:capture' && msg.host && Number.isInteger(msg.tabId)) { captureSite(msg.host, msg.tabId); reply({ ok: true }); return false; }
  if (msg?.type === 'site:run' && msg.host) { runSite(msg.host, msg.url); reply({ ok: true }); return false; }
  if (msg?.type === 'wallet:report' && parseAddress(msg.address)) { buildReport(msg.address); reply({ ok: true }); return false; }
  return false;
});

// ── opt-in: warnings on Critical Risk sites, matched locally ───────────────────────────────────
let riskSet = null;
async function loadRiskSet() {
  if (riskSet) return riskSet;
  const { riskList } = await chrome.storage.local.get('riskList');
  riskSet = riskList?.domains ? new Set(riskList.domains) : null;
  return riskSet;
}
async function refreshRiskList() {
  try {
    const d = await api.riskDomains();
    if (d?.ok && Array.isArray(d.domains)) {
      await chrome.storage.local.set({ riskList: { generated_at: d.generated_at, domains: d.domains } });
      riskSet = new Set(d.domains);
    }
  } catch { /* keep the previous list */ }
}

async function markTab(tabId, url) {
  const s = await settings();
  if (!s.warnRisky) return;
  const host = hostOf(url);
  const set = host ? await loadRiskSet() : null;
  const hit = set ? hostChain(host).find((h) => set.has(h)) : null;
  await chrome.action.setBadgeText({ tabId, text: hit ? '!' : '' }).catch(() => {});
  if (hit) {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#f43f5e' }).catch(() => {});
    await chrome.action.setTitle({ tabId, title: `TrustSniffer rates ${hit} Critical Risk. Click for the report.` }).catch(() => {});
  } else {
    await chrome.action.setTitle({ tabId, title: 'TrustSniffer' }).catch(() => {});
  }
}
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === 'complete' && tab?.url) markTab(tabId, tab.url);
});

// ── opt-in: new confirmed freezes ──────────────────────────────────────────────────────────────
async function pollFreezes() {
  const s = await settings();
  if (!s.freezeAlerts || !await hasPermission('notifications')) return;
  try {
    const d = await api.freezeWatch(1);
    const frozen = Number(d?.overall?.frozen);
    if (!Number.isFinite(frozen)) return;
    const { lastFrozen } = await chrome.storage.local.get('lastFrozen');
    await chrome.storage.local.set({ lastFrozen: frozen });
    if (Number.isFinite(lastFrozen) && frozen > lastFrozen) {
      const n = frozen - lastFrozen;
      chrome.notifications.create('freezes', {
        type: 'basic', iconUrl: 'icons/icon128.png', title: 'New confirmed USDT freezes',
        message: `${n} wallet${n === 1 ? '' : 's'} TrustSniffer flagged in advance ${n === 1 ? 'was' : 'were'} just frozen.`,
      });
    }
  } catch { /* try again next time */ }
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === RISK_ALARM) refreshRiskList();
  if (a.name === FREEZE_ALARM) pollFreezes();
});

chrome.notifications?.onClicked?.addListener((id) => {
  const url = id === 'freezes' ? `${api.BASE}/usdt-freeze-tracker`
    : id.startsWith('done:') ? `${api.BASE}/report/${encodeURIComponent(id.slice(5))}` : null;
  if (url) chrome.tabs.create({ url });
  chrome.notifications.clear(id);
});
