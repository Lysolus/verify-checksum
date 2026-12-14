import { getPinned, importKey, removeKey } from './pgpcheck.js';
import { formatFingerprint } from './lib/pgp.js';

const $ = (sel) => document.querySelector(sel);

async function render() {
  const keys = await getPinned();
  $('#empty').hidden = keys.length > 0;
  const body = $('#keys');
  body.replaceChildren();
  for (const k of keys) {
    const tr = document.createElement('tr');
    const who = document.createElement('td');
    who.textContent = (k.userIDs || []).join('\n');
    who.style.whiteSpace = 'pre-wrap';
    const fp = document.createElement('div');
    fp.className = 'fp';
    fp.textContent = formatFingerprint(k.fingerprint);
    who.append(fp);
    const sites = document.createElement('td');
    sites.textContent = k.origins.map((o) => (o === '*' ? 'wszystkie strony' : o)).join('\n');
    sites.style.whiteSpace = 'pre-wrap';
    const act = document.createElement('td');
    const btn = document.createElement('button');
    btn.className = 'secondary';
    btn.textContent = 'Usuń';
    btn.addEventListener('click', async () => {
      await removeKey(k.fingerprint);
      render();
    });
    act.append(btn);
    tr.append(who, sites, act);
    body.append(tr);
  }
}

function normalizeOrigin(v) {
  const s = v.trim();
  if (s === '*') return '*';
  const u = new URL(s);
  // A project path (e.g. https://github.com/owner/repo) narrows the scope.
  return u.origin + u.pathname.replace(/\/+$/, '');
}

$('#import').addEventListener('click', async () => {
  const out = $('#import-result');
  try {
    const origin = normalizeOrigin($('#origin').value);
    const added = await importKey($('#armored').value, origin);
    out.textContent = `Dodano: ${added.map(formatFingerprint).join(', ')}`;
    $('#armored').value = '';
    render();
  } catch (e) {
    out.textContent = `Nie udało się dodać klucza: ${e.message}`;
  }
});

chrome.storage.onChanged.addListener(render);
render();
