// TrustSniffer extension: the only module that talks to the network.
//
// Every call goes to https://trustsniffer.com, the same endpoints the website uses, with the
// browser's own TrustSniffer session. The extension holds no quota, price or rule of its own: the
// server applies the website's free checks, daily energy and AML prices, and this module reports
// whatever the server answers.
export const BASE = 'https://trustsniffer.com';
const TIMEOUT_MS = 20_000;

export class ApiError extends Error {
  constructor(status, body, message) {
    const nested = body && typeof body.error === 'object' ? body.error?.message : null;
    super(message || (body && (body.message || nested || (typeof body.error === 'string' ? body.error : null))) || `HTTP ${status}`);
    this.status = status;
    this.body = body || null;
    this.code = (body && (body.error?.code || body.error || body.code)) || null;
  }
}

/** Fetch JSON from the site with the user's session. Never follows a redirect off-site. */
export async function call(path, { method = 'GET', body = null, timeoutMs = TIMEOUT_MS, noStore = false } = {}) {
  if (!path.startsWith('/')) throw new Error('relative site paths only');
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(`${BASE}${path}`, {
      method,
      credentials: 'include',
      cache: noStore ? 'no-store' : 'default',
      redirect: 'error',
      signal: ctl.signal,
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = null;
    const text = await res.text();
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!res.ok && res.status !== 202) throw new ApiError(res.status, data);
    return { status: res.status, data, headers: res.headers };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err?.name === 'AbortError') throw new ApiError(0, null, 'The request took too long. Please try again.');
    throw new ApiError(0, null, 'TrustSniffer could not be reached. Check your connection.');
  } finally {
    clearTimeout(timer);
  }
}

// ── account and allowance: the website's own answers ──────────────────────────────────────────

/** { signedIn, email } from /api/auth/me. */
export async function account() {
  try {
    const { data } = await call('/api/auth/me', { noStore: true });
    return { signedIn: Boolean(data?.ok && data.user?.email), email: data?.user?.email || null };
  } catch (err) {
    if (err.status === 401) return { signedIn: false, email: null };
    throw err;
  }
}

/** The website's energy rule (daily allowance, signup bonus, every cost). */
export async function energyRules() {
  return (await call('/api/public/energy-rules')).data;
}

/** Signed in: today's energy balance. Signed out: the free-check counter. */
export async function allowance(signedIn) {
  if (signedIn) {
    const { data } = await call('/api/energy/balance', { noStore: true });
    return { kind: 'energy', balance: Number(data?.balance) };
  }
  const { data } = await call('/api/public/trial', { noStore: true });
  return { kind: 'free_checks', limit: data?.limit, used: data?.used, remaining: data?.remaining, resetsAt: data?.resets_at || null };
}

// ── your API key: the same key the website's Settings shows ───────────────────────────────────

/** Signed in: your personal API key (masked; the full key is never readable again after creation). */
export async function apiKeys() {
  return (await call('/api/keys', { noStore: true })).data;
}

/** Create (or replace) your personal API key. The full key is in this one answer only. */
export async function createApiKey() {
  return (await call('/api/keys', { method: 'POST', body: {}, noStore: true })).data;
}

// ── websites ──────────────────────────────────────────────────────────────────────────────────

export async function siteVerdict(host, { noStore = false } = {}) {
  return (await call(`/api/public/site-verdict?domain=${encodeURIComponent(host)}`, { noStore })).data;
}

export async function runStatusByDomain(host) {
  return (await call(`/api/run-status?domain=${encodeURIComponent(host)}`, { noStore: true })).data;
}

/**
 * Start an analysis exactly as the website's home page does: POST /api/run. That is the route that
 * applies the free-check allowance to a signed-out visitor and energy to a signed-in one.
 */
export async function startAnalysis(url) {
  return call('/api/run', { method: 'POST', body: { url }, timeoutMs: 240_000 });
}

/**
 * Submit the privacy-stripped page this browser is showing (lib/capture.js), used when the site blocks
 * TrustSniffer's own capture. The server runs an ordinary website analysis on it, under the website's
 * rules (free checks signed out, energy signed in), and publishes the report like any other.
 */
export async function submitCapture(snapshot) {
  return (await call('/api/extension/capture', { method: 'POST', body: { snapshot }, timeoutMs: 240_000 })).data;
}

export async function riskDomains() {
  return (await call('/api/public/risk-domains', { noStore: true })).data;
}

// ── wallets ───────────────────────────────────────────────────────────────────────────────────

const enc = encodeURIComponent;
/** Free, unlimited: is this address frozen, sanctioned or scam-reported? */
export async function walletSimple(address) {
  return (await call(`/api/wallet-risk/${enc(address)}/simple`, { noStore: true })).data;
}
/** Full AML report: 202 while building, 200 when ready. */
export async function walletReport(address, pollUrl = null) {
  const path = pollUrl && pollUrl.startsWith('/') ? pollUrl : `/api/wallet-risk/${enc(address)}/report`;
  return call(path, { noStore: true, timeoutMs: 60_000 });
}
export function walletReportHtmlUrl(address) {
  return `${BASE}/api/wallet-risk/${enc(address)}/report?format=html`;
}
/** Signed in: the wallet price catalogue (tiered AML prices), exactly as the website reads it. */
export async function walletProducts() {
  return (await call('/api/v1/wallet-products', { noStore: true })).data;
}

// ── freeze tracker ────────────────────────────────────────────────────────────────────────────

export async function freezeWatch(limit = 8) {
  return (await call(`/api/public/freeze-watch?limit=${Number(limit) || 8}`, { noStore: true })).data;
}
