// TrustSniffer extension: popup.
//
// Everything shown here is the website's own answer. Costs come from /api/public/energy-rules, the
// allowance from the user's own account (or the visitor's free-check counter), verdicts from the
// published reports. Nothing from the network is inserted as HTML: every value goes through
// textContent via el().
import * as api from '../lib/api.js';
import { hostOf, parseAddress, SITE_BAND, shortAddress, fmtLead, fmtUsd, fmtDate, explainRefusal } from '../lib/parse.js';

// ── tiny DOM helper: text only ─────────────────────────────────────────────────────────────────
function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
    else n.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat()) if (c != null && c !== false) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}
const $ = (id) => document.getElementById(id);
const openTab = (url) => chrome.tabs.create({ url });
const siteUrl = (path) => `${api.BASE}${path}`;
const SIGN_IN = siteUrl('/login.html?next=%2Fdashboard.html');
// Only a TrustSniffer page or a known block explorer is ever opened from data the server sent.
const EXPLORERS = new Set(['tronscan.org', 'etherscan.io']);
function safeExplorer(u) {
  try { const x = new URL(u); return x.protocol === 'https:' && EXPLORERS.has(x.hostname.replace(/^www\./, '')) ? x.href : null; } catch { return null; }
}
/** A site path from the server, kept on trustsniffer.com: never a protocol-relative or absolute URL. */
const sitePath = (p) => (typeof p === 'string' && p.startsWith('/') && !p.startsWith('//') ? p : '/');

const state = { account: { signedIn: false }, rules: null, allowance: null };

// ── header: who you are and what you have left today ───────────────────────────────────────────
async function loadAccount() {
  try { state.account = await api.account(); } catch { state.account = { signedIn: false, email: null, unknown: true }; }
  try { state.rules = await api.energyRules(); } catch { state.rules = null; }
  try { state.allowance = await api.allowance(state.account.signedIn); } catch { state.allowance = null; }
  renderHeader();
}

function renderHeader() {
  const acct = $('acct'); acct.replaceChildren();
  if (state.account.signedIn) acct.append(el('span', { title: state.account.email }, state.account.email));
  else acct.append(el('a', { href: '#', on: { click: (e) => { e.preventDefault(); openTab(SIGN_IN); } } }, 'Sign in'));
  const allow = $('allow'); allow.replaceChildren();
  const a = state.allowance; const r = state.rules;
  if (!a) return;
  if (a.kind === 'energy' && Number.isFinite(a.balance)) {
    // The balance can exceed the daily allowance (a signup bonus or a grant carries over), so "of 100"
    // would be wrong exactly when it matters: say what is available, and when the allowance resets.
    allow.append(`Available: ${a.balance} ⚡ · daily allowance ${r ? `${r.daily_allowance} ⚡, ` : ''}resets ${r?.resets || '00:00 UTC'}`);
  } else if (a.kind === 'free_checks' && Number.isFinite(a.limit)) {
    allow.append(`Free website checks today: ${a.remaining} of ${a.limit} left`);
    if (r) allow.append(el('span', { class: 'tiny' }, ` · sign in for ${r.daily_allowance} ⚡ a day, plus ${r.signup_bonus} on signup`));
  }
}

// ── tabs ───────────────────────────────────────────────────────────────────────────────────────
const TABS = ['site', 'wallet', 'freeze'];
function selectTab(name) {
  for (const t of TABS) {
    $(`tab-${t}`).setAttribute('aria-selected', String(t === name));
    $(`panel-${t}`).hidden = t !== name;
  }
  if (name === 'freeze') renderFreezes();
}
for (const t of TABS) $(`tab-${t}`).addEventListener('click', () => selectTab(t));

// ── this site ──────────────────────────────────────────────────────────────────────────────────
const RUN_LIMIT_MS = 6 * 60_000;
let watching = null;
/** While the popup is open, ask the server directly whether a server-side run has finished. */
function watchServerRun(host, run) {
  if (watching === host) return;
  watching = host;
  const tick = async () => {
    if (watching !== host) return;
    try {
      const s = await api.runStatusByDomain(host);
      if (s?.report_ready && s.run_id && s.run_id !== (run.baseline ?? null)) {
        await chrome.storage.session.set({ [`run:${host}`]: { ...run, state: 'done', subject: s.canonical_domain || host, updated_at: Date.now() } });
        watching = null;
        return;
      }
    } catch { /* keep checking */ }
    setTimeout(tick, 3000);
  };
  tick();
}
let current = { host: null, url: null, tabId: null };

function bar(progress) {
  const known = progress && Number.isFinite(progress.done) && Number.isFinite(progress.total) && progress.total > 0;
  const b = el('div', { class: `bar${known ? '' : ' indet'}`, role: 'progressbar', 'aria-label': 'Analysis progress',
    ...(known ? { 'aria-valuemin': 0, 'aria-valuemax': progress.total, 'aria-valuenow': progress.done } : {}) }, el('i'));
  if (known) b.firstChild.style.width = `${Math.max(5, Math.round((progress.done / progress.total) * 100))}%`;
  return b;
}

function verdictCard(v) {
  const band = SITE_BAND[v.band] || SITE_BAND.NEEDS_REVIEW;
  return el('div', { class: 'card' },
    el('div', { class: 'row' },
      el('div', {}, el('div', { class: 'host' }, v.domain),
        v.inherited ? el('div', { class: 'tiny' }, `Verdict for ${v.matched_domain}`) : null),
      el('span', { class: `pill tone-${band.tone}` }, band.label)),
    v.score != null ? el('div', { class: 'score' }, String(v.score), el('small', {}, ' / 100 trust')) : null,
    v.summary ? el('div', { class: 'sub' }, v.summary) : null,
    el('div', { class: 'tiny' }, `Assessed ${fmtDate(v.assessed_at) || 'by TrustSniffer'} · 100 is the most trusted`),
    el('div', { class: 'actions' },
      el('button', { class: 'btn primary', on: { click: () => openTab(siteUrl(sitePath(v.report_url))) } }, 'Open full report')));
}

function resultCard(host, body) {
  const score = body?.score || {};
  const needsReview = body?.needs_review === true || score.band === 'NEEDS_REVIEW';
  const band = SITE_BAND[needsReview ? 'NEEDS_REVIEW' : score.band] || SITE_BAND.NEEDS_REVIEW;
  const subject = body?.subject || host;
  return el('div', { class: 'card' },
    el('div', { class: 'row' }, el('div', { class: 'host' }, host), el('span', { class: `pill tone-${band.tone}` }, band.label)),
    needsReview
      ? el('div', { class: 'sub' }, 'Even the page your browser shows had too little content to judge, so no score was given. Nothing was charged.')
      : el('div', { class: 'score' }, String(Number.isFinite(Number(score.trust_score)) ? Math.round(Number(score.trust_score)) : 'n/a'), el('small', {}, ' / 100 trust')),
    el('div', { class: 'tiny' }, 'Analyzed from the page your browser showed, because this site blocks TrustSniffer’s automated check. Every other check ran on TrustSniffer’s servers.'),
    el('div', { class: 'actions' },
      el('button', { class: 'btn primary', on: { click: () => openTab(siteUrl(`/report/${encodeURIComponent(subject)}`)) } }, 'Open the full report'),
      el('button', { class: 'btn', on: { click: async () => { await chrome.storage.session.remove(`run:${host}`); renderSite(); } } }, 'Done')));
}

function analyseCard(host) {
  const r = state.rules; const a = state.allowance;
  let costLine = ''; let allowed = true; let extra = null;
  if (state.account.signedIn) {
    const cost = r?.costs?.website_analysis;
    costLine = cost != null ? `Costs ${cost} ⚡${a && Number.isFinite(a.balance) ? ` · you have ${a.balance} ⚡ today` : ''}` : '';
    if (cost != null && a && Number.isFinite(a.balance) && a.balance < cost) { allowed = false; costLine = `Needs ${cost} ⚡; you have ${a.balance} ⚡ today. It resets at 00:00 UTC.`; }
  } else if (a?.kind === 'free_checks' && Number.isFinite(a.remaining)) {
    costLine = `Uses 1 of your ${a.limit} free checks today (${a.remaining} left).`;
    if (a.remaining <= 0) {
      allowed = false;
      costLine = "You have used today's free checks.";
      extra = el('button', { class: 'btn link', on: { click: () => openTab(SIGN_IN) } }, 'Sign in to keep going');
    }
  }
  const msg = el('div', { class: 'msg err', role: 'alert' });
  // TrustSniffer ALWAYS analyses a site from its own servers first. The page as this browser shows it
  // is offered only after that check was blocked (Needs Review), never instead of it: a page supplied
  // by a browser can be edited by whoever controls that browser (security audit 2026-09-28).
  const btn = el('button', { class: 'btn primary', disabled: !allowed, on: { click: async () => {
    btn.disabled = true;
    const res = await chrome.runtime.sendMessage({ type: 'site:run', host, url: current.url }).catch(() => null);
    if (!res?.ok) { msg.textContent = 'The analysis could not be started. Please try again.'; btn.disabled = false; return; }
    renderSite();
  } } }, 'Analyze this site');
  return el('div', { class: 'card' },
    el('div', { class: 'host' }, host),
    el('div', { class: 'sub' }, 'No published TrustSniffer report for this site yet.'),
    el('div', { class: 'actions' }, btn, extra),
    costLine ? el('div', { class: 'cost' }, costLine) : null,
    el('div', { class: 'tiny' }, 'The site address is sent to TrustSniffer only when you press Analyze. If the site blocks TrustSniffer, you can then analyze it from the page your browser shows.'),
    msg);
}

async function renderSite() {
  const panel = $('panel-site');
  if (!current.host) {
    panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'sub' }, 'Open a website in this tab to check it.'),
      el('div', { class: 'tiny' }, 'Browser pages, local addresses and files cannot be checked.')));
    return;
  }
  const run = (await chrome.storage.session.get(`run:${current.host}`))[`run:${current.host}`];
  if (run?.state === 'running') {
    // Never trust a "running" flag on its own: the background worker that set it can be stopped by
    // Chrome. A flag past the time limit is expired, and while the popup is open it checks the
    // server itself.
    if (Date.now() - (run.started_at || 0) > RUN_LIMIT_MS) {
      await chrome.storage.session.remove(`run:${current.host}`);
      return renderSite();
    }
    panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'host' }, current.host),
      el('div', { class: 'sub' }, run.mode !== 'capture' ? 'Analyzing on TrustSniffer’s servers…'
        : run.stage === 'pages' ? 'Reading the site’s main pages in your browser…'
          : run.pages > 1 ? `Analyzing ${run.pages} pages of the site from your browser…` : 'Analyzing the page from your browser…'), bar(run.progress),
      el('div', { class: 'tiny' }, 'You can close this window. The analysis keeps running and the result appears here when it is ready.')));
    // Whoever started it, the server knows when it finished: watch it directly.
    watchServerRun(current.host, run);
    return;
  }
  if (run?.state === 'done' && run.mode === 'capture' && run.result) {
    // A reused report (FRESH_REPORT_REUSED) answers with its id, not its score: never read that as
    // "no score". Look the published verdict up instead, and fall back to a plain link.
    const hasScore = run.result?.score && (run.result.score.trust_score != null || run.result.score.band);
    if (!hasScore && run.result?.needs_review !== true) {
      let v = null;
      try { v = await api.siteVerdict(current.host, { noStore: true }); } catch { v = null; }
      if (v?.found) { panel.replaceChildren(verdictCard(v)); return; }
      panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'host' }, current.host),
        el('div', { class: 'sub' }, 'Your report is ready.'),
        el('div', { class: 'actions' }, el('button', { class: 'btn primary', on: { click: () => openTab(siteUrl(`/report/${encodeURIComponent(run.result?.subject || run.subject || current.host)}`)) } }, 'Open the full report'))));
      return;
    }
    panel.replaceChildren(resultCard(current.host, run.result));
    return;
  }
  if (run?.state === 'failed') {
    const err = { status: run.status, body: run.body, message: run.message, code: run.body?.error };
    panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'host' }, current.host),
      el('div', { class: 'msg err', role: 'alert' }, explainRefusal(err, state.account)),
      el('div', { class: 'actions' }, el('button', { class: 'btn', on: { click: async () => { await chrome.storage.session.remove(`run:${current.host}`); await loadAccount(); renderSite(); } } }, 'OK'))));
    return;
  }
  panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'host' }, current.host), bar(null)));
  try {
    // Always fresh: one request per popup open, and a cached verdict outlived the user's own new report.
    const v = await api.siteVerdict(current.host, { noStore: true });
    if (v?.self) {
      panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'host' }, current.host), el('div', { class: 'sub' }, v.message)));
      return;
    }
    if (v?.found && v.band === 'NEEDS_REVIEW' && Number.isInteger(current.tabId)) {
      // TrustSniffer's own check was blocked: this is the one case the browser's page is used for.
      const card = verdictCard(v);
      card.append(el('div', { class: 'tiny' }, 'This site blocked TrustSniffer’s automated check. You can analyze it from your browser: the page you have open plus the site’s main public pages (home, about, contact, terms, privacy). Account pages are never read, and private details are removed in your browser before anything is sent.'),
        el('div', { class: 'actions' }, el('button', { class: 'btn primary', on: { click: async () => {
          await chrome.runtime.sendMessage({ type: 'site:capture', host: current.host, tabId: current.tabId }).catch(() => null);
          renderSite();
        } } }, 'Analyze this page')));
      panel.replaceChildren(card);
      return;
    }
    if (v?.found && v.browser_capture_offer === true && Number.isInteger(current.tabId)) {
      // The published report read a single page (owner, 2026-11-23: avatrade.com). If the site blocks TrustSniffer's own
      // check today, the server accepts a fuller analysis from this browser; it decides that, not the extension.
      const card = verdictCard(v);
      card.append(el('div', { class: 'tiny' }, 'This report read only one page of the site. If the site blocks TrustSniffer’s automated check, you can analyze it again from your browser: the page you have open plus the site’s main public pages (home, about, contact, terms, privacy). Account pages are never read, and private details are removed in your browser before anything is sent.'),
        el('div', { class: 'actions' }, el('button', { class: 'btn', on: { click: async () => {
          await chrome.runtime.sendMessage({ type: 'site:capture', host: current.host, tabId: current.tabId }).catch(() => null);
          renderSite();
        } } }, 'Analyze more pages from my browser')));
      panel.replaceChildren(card);
      return;
    }
    if (v?.found) { panel.replaceChildren(verdictCard(v)); return; }
    if (run?.state === 'done') {
      // The server finished but the verdict is not readable yet. A blocked check answers above as a
      // Needs Review verdict (the server reads the published report), so this is NOT "blocked":
      // saying so told a user vocabulary.com had blocked us minutes after it scored 100.
      panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'host' }, current.host),
        el('div', { class: 'sub' }, 'The analysis finished. The result is still being published.'),
        el('div', { class: 'actions' },
          el('button', { class: 'btn primary', on: { click: () => openTab(siteUrl(`/report/${encodeURIComponent(run.subject || current.host)}`)) } }, 'Open the report'),
          el('button', { class: 'btn', on: { click: () => renderSite() } }, 'Check again'))));
      return;
    }
    panel.replaceChildren(analyseCard(current.host));
  } catch (err) {
    panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'msg err', role: 'alert' }, explainRefusal(err, state.account))));
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'session') return;
  if (current.host && changes[`run:${current.host}`]) { loadAccount().then(renderSite); }
  const addr = parseAddress($('walletInput').value)?.address;
  if (addr && changes[`report:${addr}`]) renderReportState(addr);
});

// ── wallet ─────────────────────────────────────────────────────────────────────────────────────
const walletInput = $('walletInput');
walletInput.addEventListener('input', () => {
  const p = parseAddress(walletInput.value);
  $('walletHint').textContent = !walletInput.value.trim() ? '' : p ? (p.chain === 'tron' ? 'TRON address' : 'Ethereum address') : 'Not a supported Ethereum or TRON address.';
});

$('walletForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const p = parseAddress(walletInput.value);
  const out = $('walletResult');
  if (!p) { out.replaceChildren(el('div', { class: 'msg err', role: 'alert' }, 'Enter a full Ethereum (0x…) or TRON (T…) address.')); return; }
  out.replaceChildren(el('div', { class: 'card' }, bar(null)));
  try {
    const s = await api.walletSimple(p.address);
    const tone = s?.status === 'LISTED' ? 'bad' : 'neutral';
    const label = s?.status === 'LISTED' ? 'Listed' : s?.status === 'NOT_LISTED' ? 'Not listed' : 'Unknown';
    out.replaceChildren(
      el('div', { class: 'card' },
        el('div', { class: 'row' }, el('div', { class: 'mono' }, shortAddress(p.address)), el('span', { class: `pill tone-${tone}` }, label)),
        s?.meaning ? el('div', { class: 'sub' }, s.meaning) : null,
        el('div', { class: 'tiny' }, 'Quick check: issuer freezes, sanctions and scam reports TrustSniffer holds. Free.')),
      amlCard(p));
  } catch (err) {
    out.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'msg err', role: 'alert' }, explainRefusal(err, state.account))));
  }
});

// A WALLET HAS TWO ACTIONS, AND ONLY TWO (owner, 2026-12-02): the free quick check above and the
// full AML report. The second paid button that used to sit beside it is gone: it asked the user to
// choose between two paid checks they could not tell apart. The report is account-only, so signed out the button is
// disabled and the free quick check is the visitor's answer.
function amlCard(p) {
  const c = state.rules?.costs || {};
  const signedIn = state.account.signedIn;
  const msg = el('div', { class: 'msg', id: 'amlMsg', 'aria-live': 'polite' });
  const cost = c.wallet_aml_report;
  const daily = Number(state.rules?.daily_allowance);
  const oneADay = Number.isFinite(daily) && Number(cost) >= daily
    ? ' The full AML report costs your whole daily allowance: one a day.' : '';
  const reportBtn = el('button', { class: 'btn primary', disabled: !signedIn, on: { click: async () => {
    reportBtn.disabled = true;
    await chrome.runtime.sendMessage({ type: 'wallet:report', address: p.address }).catch(() => null);
    renderReportState(p.address);
  } } }, `Full AML report${cost != null ? ` · ${cost} ⚡` : ''}`);
  return el('div', { class: 'card' },
    el('div', { class: 'sub' }, 'Trace where this wallet\'s money came from and where it went'),
    el('div', { class: 'actions' }, reportBtn),
    el('div', { class: 'cost' }, signedIn ? `Energy is charged by TrustSniffer when the report exists, and not again for the same address within the hour.${oneADay}`
      : 'The full AML report needs a free account. Create one or sign in on TrustSniffer.'),
    signedIn ? null : el('div', { class: 'actions' }, el('button', { class: 'btn link', on: { click: () => openTab(SIGN_IN) } }, 'Create free account or sign in')),
    el('div', { id: 'reportState' }), msg);
}

// The finished report's two results, in the server's own words: money flow and counterparties are separate
// answers and neither changes the other. Nothing here is computed in the extension.
function reportSummary(res) {
  if (!res || !res.summary_line) return [];
  const cp = res.counterparty_state === 'HISTORICAL_EXPOSURE'
    ? `Counterparties: ${res.counterparty_findings || 'some'} earlier dealing${res.counterparty_findings === 1 ? '' : 's'} between this wallet's counterparties and flagged addresses. These are the counterparties' own transfers; the report lists them.`
    : res.counterparty_state === 'NONE' ? 'Counterparties: no dealing with a flagged address was found in the history on record.'
      : `Counterparties: not assessed.${res.counterparty_reason ? ` ${res.counterparty_reason.charAt(0).toUpperCase()}${res.counterparty_reason.slice(1)}.` : ''}`;
  return [
    el('div', { class: 'two-layers' }, res.summary_line),
    res.funds_note ? el('div', { class: 'sub' }, `Funds: ${res.funds_note}`) : null,
    el('div', { class: 'sub' }, cp),
  ].filter(Boolean);
}

async function renderReportState(address) {
  const slot = $('reportState'); if (!slot) return;
  const r = (await chrome.storage.session.get(`report:${address}`))[`report:${address}`];
  if (!r) { slot.replaceChildren(); return; }
  if (r.state === 'running') slot.replaceChildren(el('div', { class: 'sub' }, 'Building the full report… it opens in a new tab when ready.'), bar(null));
  else if (r.state === 'done') slot.replaceChildren(...reportSummary(r.result), el('div', { class: 'sub' }, 'Report opened in a new tab.'),
    el('div', { class: 'actions' }, el('button', { class: 'btn', on: { click: () => openTab(api.walletReportHtmlUrl(address)) } }, 'Open again')));
  else slot.replaceChildren(el('div', { class: 'msg err', role: 'alert' }, explainRefusal({ status: r.status, body: r.body, message: r.message, code: r.body?.error }, state.account)));
}

// ── freezes ────────────────────────────────────────────────────────────────────────────────────
let freezesLoaded = false;
async function renderFreezes() {
  if (freezesLoaded) return;
  const panel = $('panel-freeze');
  panel.replaceChildren(el('div', { class: 'card' }, bar(null)));
  try {
    const d = await api.freezeWatch(8);
    const o = d.overall || d.stats;
    const stat = (v, k) => el('div', { class: 'stat' }, el('b', {}, v), el('span', {}, k));
    const items = (d.items || []).slice(0, 8).map((r) => {
      const left = r.masked
        ? el('span', {}, el('span', { class: 'mono tone-warn' }, r.ref), el('span', { class: 'tiny' }, ` ${r.chain === 'tron' ? 'TRON' : 'Ethereum'} · pending · ${r.balance_band}`))
        : el('span', {}, el('a', { class: 'mono', href: '#', on: { click: (e) => { e.preventDefault(); const u = r.wallet_url ? siteUrl(sitePath(r.wallet_url)) : safeExplorer(r.explorer_url); if (u) openTab(u); } } }, shortAddress(r.address)),
          el('span', { class: 'tiny' }, ` ${r.chain === 'tron' ? 'TRON' : 'Ethereum'} · ${fmtUsd(r.balance_usd)}`));
      const right = el('span', { class: 'tiny' }, r.masked ? 'address withheld' : (r.lead_seconds > 0 ? `flagged ${fmtLead(r.lead_seconds)} early` : 'frozen'));
      return el('li', {}, left, right);
    });
    panel.replaceChildren(
      el('div', { class: 'sub' }, 'Wallets TrustSniffer flagged before a stablecoin issuer froze them. Live.'),
      el('div', { class: 'stats' },
        stat(o.hit_rate == null ? 'n/a' : `${(o.hit_rate * 100).toFixed(o.hit_rate === 1 ? 0 : 1)}%`, 'success rate'),
        stat(String(o.pending), 'pending now'),
        stat(fmtLead(o.median_lead_seconds) || 'n/a', 'median head start'),
        stat(fmtUsd(o.frozen_usd), 'value frozen')),
      el('div', { class: 'card' }, el('ul', { class: 'list' }, items)),
      el('div', { class: 'tiny' }, 'Pending freezes are shown without their address until the issuer executes them.'),
      el('div', { class: 'actions' }, el('button', { class: 'btn primary', on: { click: () => openTab(siteUrl('/usdt-freeze-tracker')) } }, 'Open the live tracker')));
    freezesLoaded = true;
  } catch (err) {
    panel.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'msg err', role: 'alert' }, explainRefusal(err, state.account))));
  }
}

// ── start ──────────────────────────────────────────────────────────────────────────────────────
$('openOptions').addEventListener('click', (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });

(async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true }).catch(() => []);
  current = { host: hostOf(tab?.url), url: tab?.url || null, tabId: Number.isInteger(tab?.id) ? tab.id : null };
  const { pending } = await chrome.storage.session.get('pending');
  if (pending) await chrome.storage.session.remove('pending');
  await loadAccount();
  if (pending?.tab === 'wallet') {
    selectTab('wallet');
    if (pending.address) { walletInput.value = pending.address; walletInput.dispatchEvent(new Event('input')); $('walletForm').requestSubmit(); }
    else if (pending.raw) { walletInput.value = pending.raw; walletInput.dispatchEvent(new Event('input')); }
  }
  renderSite();
}());
