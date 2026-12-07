// TrustSniffer extension: the privacy-stripped page capture (owner decision 2026-09-28).
//
// WHY: a site behind Cloudflare blocks TrustSniffer's own capture ("Needs Review"), but it does not
// block the person who is already reading it. The extension can send what that person sees.
//
// THE PRIVACY RULE, enforced HERE, IN THE BROWSER, BEFORE ANYTHING IS SENT:
//   · never cookies, localStorage, sessionStorage or IndexedDB: this code does not touch them;
//   · never form values: inputs, textareas and selects are sent as their TYPE and NAME only;
//   · never hidden fields: `input[type=hidden]` is removed entirely, name and all;
//   · never account pages: a page whose path is an account area, or which shows a sign-out control
//     (the visitor is signed in), is refused and nothing is sent;
//   · never emails, tokens or card numbers: every text node and attribute passes through redact();
//   · never query strings or fragments: every URL is reduced to origin + path (tokens live there);
//   · no inline script bodies, no comments, no data-* attributes (where apps keep user state).
//
// `pageSnapshot` is injected with chrome.scripting.executeScript, which serialises the function, so
// it must be SELF-CONTAINED: it may not reference anything outside its own body. The same rules are
// re-applied on the server (server/public/pageCapture.js) as a second line, never as the first.
//
// MULTI-PAGE (2026-11-12, owner): a site that blocks TrustSniffer's server was judged on the one page the visitor had
// open, while every other site is judged on its home page plus its about, contact, terms, privacy, FAQ and legal pages.
// `pageSnapshot(html, url)` reads one of those pages, fetched by `fetchSitePages` in the same tab, under EXACTLY the
// same rules: an account path or a visible sign-out control refuses that page, and nothing of it is sent.

/* eslint-disable no-restricted-syntax */
export function pageSnapshot(suppliedHtml = null, suppliedUrl = null) {
  const parsed = typeof suppliedHtml === 'string';
  let loc;
  try { loc = new URL(parsed ? suppliedUrl : location.href); } catch { return { refused: 'not_a_web_page' }; }
  const doc = parsed ? new DOMParser().parseFromString(suppliedHtml, 'text/html') : document;
  const MAX_TEXT = 60000; const MAX_HTML = 600000; const MAX_LINKS = 400; const MAX_SCRIPTS = 200;
  const ACCOUNT_PATH = /(^|\/)(account|accounts|settings|preferences|profile|dashboard|inbox|mail|messages|billing|payments?|checkout|cart|orders|my|me|admin|user|users|security|password)(\/|$)/i;
  const SIGN_OUT = /\b(log\s?out|sign\s?out|logout|signout)\b/i;
  const EMAIL = /(?<![A-Z0-9._%+-])([A-Z0-9._%+-]+)@([A-Z0-9.-]+\.[A-Z]{2,})/gi;
  const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
  const LONG_HEX = /\b[a-f0-9]{32,}\b/gi;
  const LONG_B64 = /\b[A-Za-z0-9+/_-]{40,}={0,2}(?![A-Za-z0-9])/g;
  const CARD = /\b\d(?:[ -]?\d){12,18}\b/g;
  const IBAN = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g;
  const PHONE = /(?:\+|\b00)\d[\d\s().-]{7,17}\d\b/g;
  const EVM = /^0x[0-9a-fA-F]{40}$/; const TRON = /^T[1-9A-HJ-NP-Za-km-z]{33}$/;
  const luhn = (s) => { const d = s.replace(/\D/g, ''); let sum = 0; let alt = false; for (let i = d.length - 1; i >= 0; i -= 1) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } sum += n; alt = !alt; } return d.length >= 13 && sum % 10 === 0; };
  const redact = (t) => String(t || '')
    .replace(JWT, '[token]')
    .replace(EMAIL, (_m, _local, dom) => `[email]@${dom}`)
    .replace(LONG_HEX, (m) => (EVM.test(`0x${m}`) || m.length < 32 ? m : '[token]'))
    .replace(LONG_B64, (m) => (TRON.test(m) || EVM.test(m) || m.includes('/') || !/\d/.test(m) || !/[A-Za-z]/.test(m) ? m : '[token]'))
    .replace(CARD, (m) => (luhn(m) ? '[card]' : m))
    .replace(IBAN, '[iban]')
    .replace(PHONE, '[phone]');
  // A path segment that looks like a secret (reset, magic-link, invite token) becomes [token];
  // identical to server/public/pageCapture.js#redactPath (the parity test holds them together).
  const UUID_SEGMENT = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
  const TOKEN_RUN = /[A-Za-z0-9_]{20,}/g;
  const isSecretSegment = (s) => UUID_SEGMENT.test(s) || (s.match(TOKEN_RUN) || []).some((r) => /\d/.test(r) && /[A-Za-z]/.test(r));
  const redactPath = (p) => String(p || '/').split('/').map((s) => (isSecretSegment(s) ? '[token]' : s)).join('/');
  const cleanUrl = (u) => {
    try {
      const x = new URL(u, loc.href);
      if (x.protocol !== 'http:' && x.protocol !== 'https:') return null;
      return `${x.origin}${redactPath(x.pathname)}`;
    } catch { return null; }
  };
  // What a visitor TYPES is never page content: editable regions (a chat draft, a rich-text box)
  // are emptied in the copy and their text is removed from the visible text.
  const EDITABLE = '[contenteditable]:not([contenteditable="false" i])';

  const path = loc.pathname || '/';
  if (loc.protocol !== 'http:' && loc.protocol !== 'https:') return { refused: 'not_a_web_page' };
  if (ACCOUNT_PATH.test(path)) return { refused: 'account_page' };
  const controls = [...doc.querySelectorAll('a, button, [role="button"], [role="menuitem"]')];
  if (controls.some((c) => SIGN_OUT.test(`${c.textContent || ''} ${c.getAttribute('href') || ''} ${c.getAttribute('aria-label') || ''}`))) {
    return { refused: 'signed_in' };
  }

  const meta = {};
  for (const m of doc.querySelectorAll('meta[name], meta[property]')) {
    const k = (m.getAttribute('name') || m.getAttribute('property') || '').toLowerCase();
    if (/^(description|generator|robots|application-name|theme-color|keywords|author|og:title|og:description|og:site_name|og:type|og:url|twitter:site|twitter:title|twitter:description)$/.test(k)) {
      const v = k.endsWith('url') ? cleanUrl(m.getAttribute('content')) : redact(m.getAttribute('content')).slice(0, 500);
      if (v) meta[k] = v;
    }
  }
  const canonical = cleanUrl(doc.querySelector('link[rel="canonical"]')?.getAttribute('href'));
  const headings = [...doc.querySelectorAll('h1, h2, h3')].slice(0, 60).map((h) => ({ level: h.tagName.toLowerCase(), text: redact(h.textContent.trim()).slice(0, 200) })).filter((h) => h.text);
  const links = [];
  for (const a of doc.querySelectorAll('a[href]')) {
    if (links.length >= MAX_LINKS) break;
    const href = cleanUrl(a.getAttribute('href'));
    if (href) links.push({ href, text: redact((a.textContent || '').trim()).slice(0, 120), rel: (a.getAttribute('rel') || '').slice(0, 40) });
  }
  const forms = [...doc.querySelectorAll('form')].slice(0, 20).map((f) => ({
    action: cleanUrl(f.getAttribute('action') || loc.href),
    method: String(f.getAttribute('method') || 'get').toLowerCase().slice(0, 10),
    fields: [...f.querySelectorAll('input, select, textarea')]
      .filter((el) => String(el.getAttribute('type') || '').toLowerCase() !== 'hidden')
      .slice(0, 60)
      .map((el) => ({ tag: el.tagName.toLowerCase(), type: String(el.getAttribute('type') || '').toLowerCase().slice(0, 20), name: redact(el.getAttribute('name') || '').slice(0, 60), autocomplete: String(el.getAttribute('autocomplete') || '').slice(0, 40) })),
  }));
  const scripts = [...doc.querySelectorAll('script[src]')].slice(0, MAX_SCRIPTS).map((s) => cleanUrl(s.getAttribute('src'))).filter(Boolean);
  const inlineScripts = doc.querySelectorAll('script:not([src])').length;
  const iframes = [...doc.querySelectorAll('iframe[src]')].slice(0, 50).map((f) => cleanUrl(f.getAttribute('src'))).filter(Boolean);

  // The sanitised HTML: a clone, rebuilt under the same rules, with an attribute ALLOWLIST.
  const clone = doc.documentElement.cloneNode(true);
  for (const el of clone.querySelectorAll('input[type="hidden" i], template, noscript, object, embed')) el.remove();
  for (const el of clone.querySelectorAll('script')) { if (!el.getAttribute('src')) el.textContent = ''; }
  for (const el of clone.querySelectorAll('textarea')) el.textContent = '';
  for (const el of clone.querySelectorAll(EDITABLE)) el.textContent = '';
  for (const el of clone.querySelectorAll('option')) el.removeAttribute('selected');
  const URL_ATTR = new Set(['href', 'src', 'action', 'formaction', 'poster', 'cite']);
  const KEEP = new Set(['href', 'src', 'action', 'formaction', 'poster', 'cite', 'rel', 'type', 'name', 'id', 'class', 'alt', 'title', 'lang', 'role', 'method', 'target', 'charset', 'content', 'property', 'http-equiv', 'autocomplete', 'placeholder', 'for', 'width', 'height', 'integrity', 'crossorigin', 'aria-label']);
  const walker = doc.createTreeWalker(clone, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT | NodeFilter.SHOW_COMMENT);
  const drop = [];
  for (let n = walker.currentNode; n; n = walker.nextNode()) {
    if (n.nodeType === Node.COMMENT_NODE) { drop.push(n); continue; }
    if (n.nodeType === Node.TEXT_NODE) {
      if (n.parentNode && n.parentNode.nodeName !== 'SCRIPT' && n.parentNode.nodeName !== 'STYLE') n.nodeValue = redact(n.nodeValue);
      continue;
    }
    for (const attr of [...n.attributes]) {
      const name = attr.name.toLowerCase();
      if (!KEEP.has(name)) { n.removeAttribute(attr.name); continue; }
      if (name === 'value') { n.removeAttribute(attr.name); continue; }
      if (URL_ATTR.has(name)) { const u = cleanUrl(attr.value); if (u) n.setAttribute(attr.name, u); else n.removeAttribute(attr.name); continue; }
      n.setAttribute(attr.name, redact(attr.value).slice(0, 500));
    }
  }
  for (const c of drop) c.remove();
  // The visible text. A fetched page has no layout, so its text is read from a copy without scripts, styles or
  // editable regions; the open page uses innerText with what the visitor typed taken out.
  function visibleText() {
    if (parsed) {
      const body = doc.body ? doc.body.cloneNode(true) : null;
      if (!body) return '';
      for (const el of body.querySelectorAll(`script, style, noscript, template, textarea, ${EDITABLE}`)) el.remove();
      return (body.textContent || '').replace(/[ \t\r\f\v]+/g, ' ').replace(/\s*\n\s*/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
    }
    return [...doc.querySelectorAll(EDITABLE)]
      .reduce((all, ed) => { const typed = (ed.innerText || '').trim(); return typed ? all.split(typed).join(' ') : all; }, doc.body?.innerText || '')
      .replace(/\s+\n/g, '\n');
  }
  let html = `<!doctype html>\n${clone.outerHTML}`;
  if (html.length > MAX_HTML) html = html.slice(0, MAX_HTML);

  return {
    schema: 'trustsniffer.page_capture/1',
    url: cleanUrl(loc.href),
    host: loc.hostname.toLowerCase(),
    title: redact(doc.title).slice(0, 300),
    lang: (doc.documentElement.getAttribute('lang') || '').slice(0, 20),
    meta, canonical, headings, links, forms, scripts,
    inline_script_count: inlineScripts,
    iframes,
    images_count: doc.images.length,
    text: redact(visibleText()).slice(0, MAX_TEXT),
    html,
    captured_at: new Date().toISOString(),
  };
}

/**
 * Fetch the site's own public pages FROM THE TAB the visitor has open (2026-11-12, owner). Run with
 * chrome.scripting.executeScript, so it is SELF-CONTAINED like pageSnapshot. The request goes out exactly as the
 * visitor's own browser would send it (the site's challenge clearance included), which is why a site that blocks
 * TrustSniffer's server still answers. Returns [{url, html}] with the raw HTML; NOTHING here is sent anywhere:
 * each page then goes through pageSnapshot(html, url), which applies every privacy rule or refuses the page.
 * Only the same site (www or not), only text/html, never a page that redirected into an account or sign-in area;
 * at most 3 requests at a time, 8 s each, 25 s in all.
 */
export async function fetchSitePages(urls) {
  const MAX_BYTES = 1_500_000; const PER_PAGE_MS = 8000; const TOTAL_MS = 25000; const PARALLEL = 3;
  const ACCOUNT = /(^|\/)(account|accounts|settings|preferences|profile|dashboard|inbox|mail|messages|billing|payments?|checkout|cart|orders|my|me|admin|user|users|security|password|login|log-in|signin|sign-in|signup|sign-up|register|auth|oauth)(\/|$)/i;
  const bare = (h) => String(h || '').toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  const site = bare(location.hostname);
  const deadline = Date.now() + TOTAL_MS;
  const queue = (Array.isArray(urls) ? urls : []).map((u) => { try { return new URL(String(u)); } catch { return null; } })
    .filter((u) => u && (u.protocol === 'https:' || u.protocol === 'http:') && bare(u.hostname) === site && !ACCOUNT.test(u.pathname))
    .slice(0, 12);
  const out = [];
  async function one(u) {
    const left = deadline - Date.now();
    if (left < 1000) return;
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), Math.min(PER_PAGE_MS, left));
    try {
      const res = await fetch(`${u.origin}${u.pathname}`, { credentials: 'same-origin', redirect: 'follow', signal: ctl.signal, headers: { Accept: 'text/html' } });
      if (!res.ok || !/text\/html|application\/xhtml/i.test(res.headers.get('content-type') || '')) return;
      const fin = new URL(res.url || u.href);
      if (bare(fin.hostname) !== site || ACCOUNT.test(fin.pathname)) return;
      const html = (await res.text()).slice(0, MAX_BYTES);
      if (html.trim()) out.push({ url: `${fin.origin}${fin.pathname}`, html });
    } catch { /* a page that does not answer is simply not read */ } finally { clearTimeout(timer); }
  }
  const workers = Array.from({ length: PARALLEL }, async () => { while (queue.length) await one(queue.shift()); });
  await Promise.all(workers);
  return out;
}
