// TrustSniffer extension: pure parsing helpers (no network, no chrome.* APIs), unit-tested.

const HOST_RE = /^(?=.{3,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** The checkable host of a tab URL, or null for anything that is not a public web page. */
export function hostOf(url) {
  let u;
  try { u = new URL(String(url || '')); } catch { return null; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  const h = u.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  if (!HOST_RE.test(h)) return null;
  if (/^(localhost|.*\.local|.*\.internal|.*\.test|.*\.example|.*\.invalid)$/.test(h)) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return null;
  return h;
}

/** Every parent of a host down to two labels, most specific first. */
export function hostChain(host) {
  const labels = String(host || '').split('.');
  const out = [];
  for (let i = 0; i <= labels.length - 2; i += 1) out.push(labels.slice(i).join('.'));
  return out;
}

const EVM_RE = /^0x[0-9a-fA-F]{40}$/;
const TRON_RE = /^T[1-9A-HJ-NP-Za-km-z]{33}$/;

/** { chain, address } for a supported wallet address in free text, or null. */
export function parseAddress(text) {
  const s = String(text || '').trim().replace(/^["'`(<\[]+|["'`)>\].,;:]+$/g, '');
  if (EVM_RE.test(s)) return { chain: 'ethereum', address: s };
  if (TRON_RE.test(s)) return { chain: 'tron', address: s };
  return null;
}

// Website bands (100 is the most trusted) and wallet bands (100 is the most risk) run in OPPOSITE
// directions, so each has its own palette and its own words. Never mix them.
export const SITE_BAND = Object.freeze({
  HIGH_TRUST: { label: 'High Trust', tone: 'good' },
  MODERATE_TRUST: { label: 'Moderate Trust', tone: 'fair' },
  LOW_TRUST: { label: 'Low Trust', tone: 'warn' },
  CRITICAL_TRUST: { label: 'Critical Risk', tone: 'bad' },
  NEEDS_REVIEW: { label: 'Needs Review', tone: 'neutral' },
});
export const WALLET_BAND = Object.freeze({
  CLEAR: { label: 'Clear', tone: 'good' },
  CAUTION: { label: 'Caution', tone: 'fair' },
  WARN: { label: 'Warning', tone: 'warn' },
  DANGER: { label: 'Danger', tone: 'bad' },
  BLOCK: { label: 'Block', tone: 'bad' },
  UNKNOWN: { label: 'Unknown', tone: 'neutral' },
});

export function shortAddress(a) {
  const s = String(a || '');
  return s.length > 18 ? `${s.slice(0, 8)}…${s.slice(-6)}` : s;
}

export function fmtLead(seconds) {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s < 0) return '';
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${(s / 3600).toFixed(1)} h`;
  return `${Math.round(s / 86400)} d`;
}

export function fmtUsd(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return '';
  if (n >= 1e9) return `$${(n / 1e9).toFixed(2)}B`;
  if (n >= 1e6) return `$${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `$${Math.round(n / 1e3)}K`;
  return `$${Math.round(n)}`;
}

export function fmtDate(iso) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '';
  return new Date(t).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' });
}

/** The server's refusal, in words a person can act on. Never invents a limit. */
export function explainRefusal(err, { signedIn }) {
  const b = err?.body || {};
  const code = String(err?.code || b.error || '');
  if (err?.status === 402 || /FREE_TRIAL|insufficient_energy|INSUFFICIENT_ENERGY/i.test(code)) {
    if (b.message) return b.message;
    return signedIn ? 'Not enough energy left today. Your allowance resets at 00:00 UTC.'
      : "You have used today's free checks. Sign in to keep going.";
  }
  if (err?.status === 401 || /UNAUTHENTICATED|unauthorized/i.test(code)) return 'Please sign in to TrustSniffer to use this.';
  // The analysis ran but could not be finished into a report (an update on TrustSniffer's side, or a
  // module that failed). Never a raw failure code: say what happened and that nothing was charged.
  if (b.status === 'ANALYSIS_NOT_PUBLISHABLE' || /NOT_PUBLISHABLE|IDENTITY_MISMATCH|RUN_WORKSPACE/.test(code + String(b.failure_code || ''))) {
    return 'The analysis could not be finished this time. Nothing was charged. Please try again in a minute.';
  }
  if (err?.status === 429) return b.message || 'Too many requests right now. Please try again shortly.';
  if (err?.status === 403) return 'TrustSniffer refused this request. Please update the extension or try again from the website.';
  if (err?.status >= 500 || err?.status === 0) return err.message || 'TrustSniffer is temporarily unavailable. Please try again.';
  return b.message || (typeof b.error === 'object' ? b.error?.message : null) || err?.message || 'Something went wrong.';
}
