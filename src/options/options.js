import { account, apiKeys, createApiKey } from '../lib/api.js';

// TrustSniffer extension: settings. Each option is bound to ONE optional permission, requested when
// the user turns the option on (a user gesture, as Chrome requires) and removed when it is turned off.
const OPTIONS = [
  { id: 'warnRisky', key: 'warnRisky', permission: 'tabs', msg: 'warnMsg' },
  { id: 'freezeAlerts', key: 'freezeAlerts', permission: 'notifications', msg: 'freezeMsg' },
];

async function load() {
  const { settings = {} } = await chrome.storage.local.get('settings');
  for (const o of OPTIONS) {
    const granted = await chrome.permissions.contains({ permissions: [o.permission] });
    document.getElementById(o.id).checked = Boolean(settings[o.key] && granted);
  }
}

async function save(key, value) {
  const { settings = {} } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...settings, [key]: value } });
}

for (const o of OPTIONS) {
  const box = document.getElementById(o.id);
  const msg = document.getElementById(o.msg);
  box.addEventListener('change', async () => {
    msg.textContent = '';
    if (box.checked) {
      const granted = await chrome.permissions.request({ permissions: [o.permission] }).catch(() => false);
      if (!granted) { box.checked = false; msg.textContent = 'Chrome did not grant the permission, so this stays off.'; return; }
      await save(o.key, true);
      msg.textContent = 'On.';
    } else {
      await save(o.key, false);
      await chrome.permissions.remove({ permissions: [o.permission] }).catch(() => false);
      msg.textContent = 'Off. The permission has been returned.';
    }
  });
}

load();

// ── Your API key ────────────────────────────────────────────────────────────────────────────────
// The same personal key as Settings on trustsniffer.com. Only its first characters can be shown
// again; the full key appears once, right after it is created, and is never stored by the extension.
const keyState = document.getElementById('apiKeyState');
const keyCreate = document.getElementById('apiKeyCreate');
const keyReveal = document.getElementById('apiKeyReveal');
const keyMsg = document.getElementById('apiKeyMsg');

async function loadKey() {
  keyMsg.textContent = '';
  let who;
  try { who = await account(); } catch { keyState.textContent = 'TrustSniffer could not be reached. Check your connection.'; return; }
  if (!who.signedIn) {
    keyState.replaceChildren('Sign in on ');
    const a = Object.assign(document.createElement('a'), { href: 'https://trustsniffer.com/login', target: '_blank', rel: 'noopener', textContent: 'trustsniffer.com' });
    keyState.append(a, ' to create your API key.');
    keyCreate.hidden = true;
    return;
  }
  try {
    const data = await apiKeys();
    const p = data?.personal;
    if (p) {
      keyState.textContent = `Your key: ${p.key_prefix}…••••••• (${p.last_used ? `last used ${new Date(p.last_used).toLocaleDateString()}` : 'not used yet'}). Creating a new key stops this one immediately.`;
      keyCreate.textContent = 'Create a new key';
    } else {
      keyState.textContent = 'You have no API key yet.';
      keyCreate.textContent = 'Create my API key';
    }
    keyCreate.hidden = false;
  } catch { keyState.textContent = 'Your API key could not be loaded. Please try again.'; }
}

keyCreate.addEventListener('click', async () => {
  if (keyCreate.textContent === 'Create a new key' && !confirm('Create a new API key? Your current key stops working immediately.')) return;
  keyCreate.disabled = true;
  keyMsg.textContent = 'Creating…';
  try {
    const created = await createApiKey();
    document.getElementById('apiKeyValue').value = created.api_key;
    keyReveal.hidden = false;
    keyMsg.textContent = '';
    await loadKey();
  } catch { keyMsg.textContent = 'The key could not be created. Please try again.'; }
  finally { keyCreate.disabled = false; }
});

document.getElementById('apiKeyCopy').addEventListener('click', async () => {
  const input = document.getElementById('apiKeyValue');
  try { await navigator.clipboard.writeText(input.value); keyMsg.textContent = 'Copied.'; }
  catch { input.select(); keyMsg.textContent = 'Select the key and copy it.'; }
});

loadKey();

