// TrustSniffer extension: which of the site's own pages to read beside the one the visitor has open (2026-11-12).
//
// WHY: when a site blocks TrustSniffer's server, the extension supplied ONE page, while the server reads the home page
// plus up to ten (about, contact, terms, privacy, FAQ, legal, disclosure). The operator's identity, licence and
// refund terms live on those pages, so a blocked site was judged on less than any other site.
//
// This mirrors the server's own selection (modules/page/src/page_analyzer.py URL_CATEGORY_KEYWORDS,
// URL_CATEGORY_PRIORITY, select_top_urls): the same categories and priorities, one page per category, the same
// page budget plus the disclosure budget. It never selects an account, login, sign-up or checkout page, a file,
// another site, or a URL with a query string (every URL is reduced to origin + path before it is used).
// PURE: no browser API, so it is tested in Node.

export const SITE_PAGE_BUDGET = 8;          // page_analyzer.py PAGE_SITE_MAX_PAGES
export const DISCLOSURE_BUDGET = 2;         // page_analyzer.py DISCLOSURE_EXTRA_PAGES

// [category, priority, path terms, link-text terms]; the first match wins, in this order (as on the server)
const CATEGORIES = [
  ['refund', 92, ['refund', 'refunds', 'refundpolicy', 'returns', 'return-policy', 'returnpolicy', 'returns-policy', 'cancellation', 'cancellations', 'money-back'], ['refund', 'returns']],
  ['licence', 93, ['license', 'licenses', 'licence', 'licences', 'licensing', 'regulation', 'regulations', 'regulatory', 'regulated', 'authorisation', 'authorization', 'kyc', 'aml', 'compliance', 'risk-disclosure', 'risk-warning', 'disclosures'], ['licence', 'license', 'regulation', 'compliance']],
  ['disclosure', 40, ['transparency', 'tokenomics', 'token-economics', 'contracts', 'smart-contract', 'smart-contracts', 'contract-addresses', 'whitepaper', 'white-paper', 'litepaper', 'audit', 'audits', 'proof-of-reserves'], ['transparency', 'tokenomics', 'whitepaper', 'audit']],
  ['privacy', 95, ['privacy', 'privacypolicy', 'privacy-policy', 'data-protection', 'gdpr', 'cookies', 'cookie-policy'], ['privacy']],
  ['terms', 95, ['terms', 'tos', 'conditions', 'terms-of-service', 'termsofservice', 'termsandconditions', 'terms-and-conditions', 'terms-of-use', 'user-agreement'], ['terms', 'conditions']],
  ['shipping', 60, ['shipping', 'delivery', 'shipping-policy'], ['shipping', 'delivery']],
  ['legal', 85, ['legal', 'policy', 'policies', 'imprint', 'impressum', 'legal-notice'], ['legal', 'imprint', 'impressum']],
  ['contact', 80, ['contact', 'contactus', 'contact-us', 'support', 'help', 'help-center', 'customer-service'], ['contact', 'support']],
  ['about', 75, ['about', 'aboutus', 'about-us', 'company', 'team', 'our-team', 'mission', 'our-story'], ['about', 'company', 'team']],
  ['pricing', 70, ['pricing', 'plans', 'subscription', 'fees', 'fee-schedule', 'commission', 'commissions', 'rates', 'tariffs'], ['pricing', 'fees']],
  ['faq', 50, ['faq', 'questions'], ['faq', 'questions']],
];
// never read, whatever the link says (the same spirit as the browser's ACCOUNT_PATH refusal in capture.js)
const NEVER = /(^|[/_.-])(account|accounts|settings|preferences|profile|dashboard|inbox|mail|messages|billing|payments?|checkout|cart|basket|orders|my|me|admin|user|users|security|password|login|log-in|signin|sign-in|sign_in|signup|sign-up|register|registration|auth|oauth|logout|signout|wallet|withdraw|deposit|cdn-cgi)([/_.-]|$)/i;
const FILE = /\.(pdf|zip|rar|7z|exe|dmg|apk|msi|jpg|jpeg|png|gif|webp|svg|mp4|mp3|avi|mov|xml|json|css|js|txt|csv|xls|xlsx|doc|docx|ppt|pptx)$/i;

const bareHost = (h) => String(h || '').toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
const hasTerm = (path, term) => new RegExp(`(?:^|[/_.\\-\\s])${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=$|[/_.\\-\\s])`).test(path);

/** The category of a same-site URL, by its path first and its link text second ('other' when neither matches). */
export function categoryOf(pathname, linkText = '') {
  let path = String(pathname || '').toLowerCase();
  try { path = decodeURIComponent(path); } catch { /* keep the raw path */ }
  for (const [cat, , terms] of CATEGORIES) if (terms.some((t) => hasTerm(path, t))) return cat;
  const text = String(linkText || '').toLowerCase().trim();
  if (text && text.length <= 40) for (const [cat, , , words] of CATEGORIES) if (words.some((w) => text.includes(w))) return cat;
  return 'other';
}

/**
 * The pages to read: the home page first when the visitor is elsewhere, then one page per category by the server's
 * priority within SITE_PAGE_BUDGET, then up to DISCLOSURE_BUDGET disclosure pages. `links` are the main capture's
 * already-cleaned links ([{href, text}]); `pageUrl` is the page the visitor has open.
 */
export function selectSitePages(links, pageUrl, { budget = SITE_PAGE_BUDGET, disclosureBudget = DISCLOSURE_BUDGET } = {}) {
  let main;
  try { main = new URL(pageUrl); } catch { return []; }
  const mainKey = `${bareHost(main.hostname)}${main.pathname.replace(/\/$/, '') || '/'}`;
  const chosen = [];
  const seen = new Set([mainKey]);
  const add = (url, category) => {
    const key = `${bareHost(url.hostname)}${url.pathname.replace(/\/$/, '') || '/'}`;
    if (seen.has(key)) return false;
    seen.add(key);
    chosen.push({ url: `${url.origin}${url.pathname}`, category });
    return true;
  };
  if (main.pathname !== '/' && main.pathname !== '') add(new URL('/', main.origin), 'home');

  const best = new Map();   // category -> {url, score}
  for (const l of Array.isArray(links) ? links : []) {
    let u;
    try { u = new URL(String(l?.href || ''), main.origin); } catch { continue; }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') continue;
    if (bareHost(u.hostname) !== bareHost(main.hostname)) continue;
    const path = u.pathname || '/';
    if (NEVER.test(path) || FILE.test(path) || path.length > 120 || path.split('/').filter(Boolean).length > 4) continue;
    if (path.split('/').some((seg) => /^\d+$/.test(seg))) continue;
    const category = categoryOf(path, l?.text);
    const entry = CATEGORIES.find(([c]) => c === category);
    if (!entry) continue;
    const depth = path.split('/').filter(Boolean).length;
    const score = entry[1] + (depth === 1 ? 6 : depth === 2 ? 2 : 0);
    const prev = best.get(category);
    if (!prev || score > prev.score) best.set(category, { url: new URL(`${u.origin}${u.pathname}`), score });
  }
  const ranked = [...best.entries()].filter(([c]) => c !== 'disclosure').sort((a, b) => b[1].score - a[1].score);
  for (const [category, { url }] of ranked) {
    if (chosen.length >= budget) break;
    add(url, category);
  }
  // disclosure pages ride on their own budget, transparency and tokenomics first (as on the server)
  const disclosures = (Array.isArray(links) ? links : []).map((l) => { try { return new URL(String(l?.href || ''), main.origin); } catch { return null; } })
    .filter((u) => u && bareHost(u.hostname) === bareHost(main.hostname) && categoryOf(u.pathname) === 'disclosure' && !NEVER.test(u.pathname) && !FILE.test(u.pathname))
    .sort((a, b) => rankDisclosure(a.pathname) - rankDisclosure(b.pathname));
  let d = 0;
  for (const u of disclosures) {
    if (d >= disclosureBudget) break;
    if (add(new URL(`${u.origin}${u.pathname}`), 'disclosure')) d += 1;
  }
  return chosen;
}

function rankDisclosure(path) {
  const p = String(path || '').toLowerCase();
  if (/transparency/.test(p)) return 0;
  if (/tokenomics|token-economics/.test(p)) return 1;
  if (/audit|proof-of-reserves/.test(p)) return 2;
  return 3;
}
