# TrustSniffer browser extension

The source code of the TrustSniffer extension for Chrome (Manifest V3), published so anyone can read what it does
before installing it.

It checks whether the website you are on, or a crypto wallet address, is risky, and follows live USDT freezes. It
uses your TrustSniffer account under the same rules as [trustsniffer.com](https://trustsniffer.com).

**Install it from the Chrome Web Store** through [trustsniffer.com/extension](https://trustsniffer.com/extension).
This repository is for reading and review. A copy loaded by hand from here gets a different extension id, which the
TrustSniffer service does not recognise.

## What it can and cannot do

| | |
|---|---|
| Talks to | `https://trustsniffer.com` only. One module does all network calls: `src/lib/api.js` |
| Sees a page | Only when you click the extension on that page (`activeTab`). It has no access to all sites by default |
| Optional | `tabs` (warn about risky sites as you browse) and `notifications`. Both are off until you turn them on in Settings |
| Code | No remote code. The page policy is `script-src 'self'` |
| Keeps | Its settings in the browser's extension storage. No password is stored |

When a site blocks our own servers, the extension can send the page you are looking at for analysis, only after you
ask for it. Before anything leaves your browser, `src/lib/capture.js` removes form values, hidden fields, query
strings and anything that looks like a token or an identifier, and it refuses account, sign-in and signed-in pages.

## Layout

```
manifest.json        permissions and the page policy
src/background.js    context menus, background checks, opt-in warnings and notifications
src/lib/api.js       the only network module
src/lib/capture.js   the privacy-stripped page capture
src/lib/parse.js     pure helpers: hosts, addresses, verdict bands
src/lib/sitePages.js which pages of a site are worth reading (terms, licence, contact, ...)
src/popup/           This site · Wallet · Freezes
src/options/         Settings: the two opt-in features and your API key
icons/               icon.svg is the source of the PNGs
```

The files here are the ones in the published package, except that the package contains no `icon.svg`.

## Security

Found a problem? Write to support@trustsniffer.com. Please do not open a public issue for a vulnerability.

## Licence

The code is under the MIT licence. The TrustSniffer name, logo and icons are not part of that licence: a copy or a
modified version must not present itself as TrustSniffer.

Related: [open dataset of USDT and USDC freezes](https://github.com/trustsniffer/trustsniffer-security-research) ·
[kitprint](https://github.com/trustsniffer/kitprint)
