import { normalizeHash, algorithmFor } from './lib/checksums.js';

const STATUS = {
  working: ['…', 'Liczenie…'],
  match: ['✓', 'Zgodna'],
  mismatch: ['✗', 'NIEZGODNA'],
  unverified: ['#', 'Brak oczekiwanej sumy'],
  unsupported: ['?', 'Nieobsługiwany algorytm'],
  error: ['!', 'Błąd'],
};

const $ = (sel) => document.querySelector(sel);

async function render() {
  const { history = [], pendingExpected, settings = {} } = await chrome.storage.local.get([
    'history',
    'pendingExpected',
    'settings',
  ]);

  $('#pending-state').textContent = pendingExpected
    ? `Ustawiono ${algorithmFor(pendingExpected)}: ${pendingExpected.slice(0, 20)}… (zostanie użyta przy następnym pobraniu)`
    : '';

  const defaults = { autoVerify: true, useSidecars: true, scanPage: true, notify: true, showOverlay: true };
  for (const box of document.querySelectorAll('[data-setting]')) {
    const key = box.dataset.setting;
    box.checked = key in settings ? settings[key] : defaults[key];
  }

  const list = $('#history');
  list.replaceChildren();
  $('#empty').hidden = history.length > 0;
  const tpl = $('#entry-tpl');
  for (const e of history) {
    const li = tpl.content.firstElementChild.cloneNode(true);
    li.classList.add(e.status);
    const [icon, label] = STATUS[e.status] || ['', e.status];
    li.querySelector('.status').textContent = `${icon} ${label}`;
    li.querySelector('.name').textContent = e.filename;
    li.querySelector('.name').title = e.url;

    const details = [];
    if (e.expected) details.push(`${e.algorithm || algorithmFor(e.expected)} · źródło: ${e.expectedSource}`);
    if (e.status === 'mismatch') details.push(`Oczekiwano: ${e.expected}`);
    if (e.note) details.push(e.note);
    li.querySelector('.detail').textContent = details.join('\n');

    const hash = e.actual || e.sha256;
    const code = li.querySelector('.hash');
    if (hash) {
      code.textContent = `${e.actual ? e.algorithm : 'SHA-256'}: ${hash}`;
      code.title = 'Kliknij, aby skopiować';
      code.addEventListener('click', () => navigator.clipboard.writeText(hash));
    } else {
      code.remove();
    }

    const cmp = li.querySelector('.compare');
    if (e.status === 'working' || e.status === 'match') {
      cmp.remove();
    } else {
      const input = cmp.querySelector('input');
      cmp.querySelector('button').addEventListener('click', () => compare(e, input));
      input.addEventListener('keydown', (ev) => ev.key === 'Enter' && compare(e, input));
    }
    list.append(li);
  }
}

async function compare(entry, input) {
  const expected = normalizeHash(input.value);
  if (!expected || !algorithmFor(expected)) {
    input.setCustomValidity('To nie wygląda na sumę MD5/SHA-1/SHA-256/SHA-384/SHA-512');
    input.reportValidity();
    return;
  }
  input.setCustomValidity('');
  const res = await chrome.runtime.sendMessage({ type: 'compare', id: entry.id, expected });
  if (!res?.ok) {
    // Different algorithm than what we already have: fetch and hash again.
    await chrome.runtime.sendMessage({ type: 'reverify', id: entry.id, expected });
  }
}

$('#pending-save').addEventListener('click', async () => {
  const input = $('#pending');
  const value = normalizeHash(input.value);
  if (!input.value.trim()) {
    await chrome.storage.local.remove(['pendingExpected', 'pendingSetAt']);
    return;
  }
  if (!value || !algorithmFor(value)) {
    input.setCustomValidity('To nie wygląda na sumę MD5/SHA-1/SHA-256/SHA-384/SHA-512');
    input.reportValidity();
    return;
  }
  input.setCustomValidity('');
  input.value = '';
  await chrome.storage.local.set({ pendingExpected: value, pendingSetAt: Date.now() });
});

for (const box of document.querySelectorAll('[data-setting]')) {
  box.addEventListener('change', async () => {
    const { settings = {} } = await chrome.storage.local.get('settings');
    settings[box.dataset.setting] = box.checked;
    await chrome.storage.local.set({ settings });
  });
}

$('#clear-history').addEventListener('click', async () => {
  await chrome.storage.local.set({ history: [] });
});

chrome.storage.onChanged.addListener(render);
chrome.runtime.sendMessage({ type: 'clearBadge' });
render();
