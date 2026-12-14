import { hashStream } from './lib/hasher.js';
import { verdict } from './lib/verify.js';
import { algorithmFor, normalizeHash } from './lib/checksums.js';

const $ = (sel) => document.querySelector(sel);
let lastFile = null;
let lastHashes = null;

async function run(file) {
  lastFile = file;
  lastHashes = null;
  $('#drop-label').textContent = `${file.name} (${file.size.toLocaleString('pl-PL')} B)`;
  const expected = normalizeHash($('#expected').value);
  const progress = $('#progress');
  progress.hidden = false;
  progress.value = 0;
  show('Liczenie…', 'working');
  const { hashes, skipped } = await hashStream(file.stream(), {
    extraAlgorithms: [expected ? algorithmFor(expected) : null],
    expectedSize: file.size,
    onProgress: (done, total) => {
      progress.value = total ? done / total : 0;
    },
  });
  progress.hidden = true;
  if (lastFile !== file) return; // another file was picked meanwhile
  lastHashes = hashes;
  report(skipped);
}

function report(skipped) {
  const expected = $('#expected').value;
  const v = verdict(lastHashes, expected);
  const lines = Object.entries(lastHashes).map(([alg, h]) => `${alg}: ${h}`);
  if (skipped) lines.push(skipped);
  const titles = {
    match: '✓ Suma zgodna',
    mismatch: '✗ SUMA NIEZGODNA',
    unverified: 'Policzono sumę (brak oczekiwanej do porównania)',
    unsupported: '? Nie można porównać tym algorytmem',
  };
  if (v.status === 'mismatch') lines.push(`Oczekiwano: ${normalizeHash(expected)}`);
  show(`${titles[v.status]}\n\n${lines.join('\n')}`, v.status);
}

function show(text, cls) {
  const el = $('#result');
  el.hidden = false;
  el.className = `result ${cls}`;
  el.textContent = text;
}

$('#file').addEventListener('change', (e) => e.target.files[0] && run(e.target.files[0]));

const drop = $('#drop');
drop.addEventListener('dragover', (e) => {
  e.preventDefault();
  drop.classList.add('over');
});
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  const file = e.dataTransfer.files[0];
  if (file) run(file);
});

$('#expected').addEventListener('input', () => {
  if (!lastFile) return;
  const alg = algorithmFor($('#expected').value);
  // Re-hash only if we need an algorithm we have not computed yet.
  if (alg && alg !== 'MD5' && lastHashes && !lastHashes[alg]) run(lastFile);
  else if (lastHashes) report();
});
