import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { firefoxManifest } from '../scripts/build.mjs';

const chrome = JSON.parse(readFileSync(new URL('../src/manifest.json', import.meta.url), 'utf8'));

test('Firefox manifest uses an event page and has an add-on id', () => {
  const ff = firefoxManifest(chrome);
  assert.deepEqual(ff.background, { scripts: ['background.js'], type: 'module' });
  assert.equal(ff.minimum_chrome_version, undefined);
  assert.ok(ff.browser_specific_settings.gecko.id);
});

test('Firefox manifest keeps everything else from the Chrome one', () => {
  const ff = firefoxManifest(chrome);
  for (const key of ['version', 'permissions', 'host_permissions', 'action', 'icons']) {
    assert.deepEqual(ff[key], chrome[key]);
  }
});
