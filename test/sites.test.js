import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseSourceforgeListing, sourceforgeInfo, sourceforgeListingUrl, sourceforgeSignatureUrls,
} from '../src/lib/sites.js';

const FILE = 'app_1.2_x64_setup.exe';
const want = { project: 'someproj', dir: 'win32/app-1.2', file: FILE };

test('sourceforgeInfo recognises the three URL shapes', () => {
  assert.deepEqual(sourceforgeInfo(`https://sourceforge.net/projects/someproj/files/win32/app-1.2/${FILE}/download`), want);
  assert.deepEqual(sourceforgeInfo(`https://downloads.sourceforge.net/project/someproj/win32/app-1.2/${FILE}?ts=abc&use_mirror=x`), want);
  assert.deepEqual(sourceforgeInfo(`https://gigenet.dl.sourceforge.net/project/someproj/win32/app-1.2/${FILE}?viasf=1`), want);
  assert.equal(sourceforgeInfo('https://example.com/project/a/b'), null);
  assert.equal(sourceforgeInfo('https://sourceforge.net/projects/someproj/'), null);
});

test('listing and signature URLs', () => {
  assert.equal(sourceforgeListingUrl(want), 'https://sourceforge.net/projects/someproj/files/win32/app-1.2/');
  assert.equal(sourceforgeSignatureUrls(want)[0], `https://downloads.sourceforge.net/project/someproj/win32/app-1.2/${FILE}.asc`);
});

test('parseSourceforgeListing reads net.sf.files', () => {
  const files = {
    [FILE]: { name: FILE, sha1: 'b'.repeat(40), md5: 'c'.repeat(32), sha256: 'A'.repeat(64) },
    [FILE + '.asc']: { name: FILE + '.asc', sha1: 'd'.repeat(40), md5: 'e'.repeat(32), sha256: 'f'.repeat(64) },
  };
  const html = `<html><script>\n    net.sf.files = ${JSON.stringify(files)};\n    net.sf.other = 1;\n</script></html>`;
  assert.deepEqual(parseSourceforgeListing(html, FILE), [
    { hash: 'a'.repeat(64), algorithm: 'SHA-256' },
    { hash: 'b'.repeat(40), algorithm: 'SHA-1' },
  ]);
  assert.deepEqual(parseSourceforgeListing(html, 'missing.exe'), []);
  assert.deepEqual(parseSourceforgeListing('<html>nothing</html>', FILE), []);
});
