// Builds the browser packages from the shared code in src/.
//   node scripts/build.mjs           -> dist/chrome, dist/firefox
//   node scripts/build.mjs firefox   -> only dist/firefox
// Chrome uses src/ as it is. Firefox gets the same files with an adapted manifest.

import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

/** Turns the Chrome manifest into the Firefox one. */
export function firefoxManifest(chromeManifest) {
  const { minimum_chrome_version: _chromeOnly, background, ...shared } = chromeManifest;
  return {
    ...shared,
    // Firefox runs the MV3 background as an event page, not a service worker.
    background: { scripts: [background.service_worker], type: background.type },
    browser_specific_settings: {
      gecko: {
        // Identifies the add-on on addons.mozilla.org: must not change after the first upload.
        id: 'verify-checksum@lysolus',
        // First version with data_collection_permissions (and an ESR line).
        strict_min_version: '140.0',
        data_collection_permissions: { required: ['none'] },
      },
    },
  };
}

function build(target) {
  const src = fileURLToPath(new URL('../src/', import.meta.url));
  const out = fileURLToPath(new URL(`../dist/${target}/`, import.meta.url));
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync(src, out, { recursive: true });
  if (target === 'firefox') {
    const manifest = JSON.parse(readFileSync(`${src}manifest.json`, 'utf8'));
    writeFileSync(`${out}manifest.json`, `${JSON.stringify(firefoxManifest(manifest), null, 2)}\n`);
  }
  console.log(`dist/${target}`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const targets = process.argv.slice(2);
  for (const t of targets.length ? targets : ['chrome', 'firefox']) {
    if (t !== 'chrome' && t !== 'firefox') throw new Error(`Unknown target: ${t}`);
    build(t);
  }
}
