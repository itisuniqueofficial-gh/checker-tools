import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { md5, digest, toHex, toBase64 } from '../../../src/engines/hash.js';
import { base64ToBytes, bytesToBase64, utf8Encode } from '../../../src/engines/base64.js';
import { decodeHtmlEntities, encodeHtmlEntities, ENTITY_CODEPOINTS } from '../../../src/engines/entities.js';
import { decodeEntities } from '../../../src/engines/html-parser.js';
import runHash from '../../../src/client-tools/hash-generator.js';
import runBase64 from '../../../src/client-tools/base64.js';
import runUrl from '../../../src/client-tools/url-encoder.js';
import runEntities from '../../../src/client-tools/html-entities.js';

const bytes = (s) => utf8Encode(s);
const text = (r, title) => r.sections.find((s) => s.title === title)?.text;
const rows = (r, title) => r.sections.find((s) => s.title === title)?.rows;

test('MD5 matches the RFC 1321 test suite and long inputs', () => {
  const vectors = {
    '': 'd41d8cd98f00b204e9800998ecf8427e',
    a: '0cc175b9c0f1b6a831c399e269772661',
    abc: '900150983cd24fb0d6963f7d28e17f72',
    'message digest': 'f96b697d7cb7938d525a2f31aaf161d0',
    abcdefghijklmnopqrstuvwxyz: 'c3fcd3d76192e4007dfb496cca67e13b',
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789': 'd174ab98d277d9f5a5611c2c9f419d9f',
    '12345678901234567890123456789012345678901234567890123456789012345678901234567890': '57edf4a22be3c955ac49da2e2107b67a',
    'The quick brown fox jumps over the lazy dog': '9e107d9d372bb6826bd81d3542a419d6',
  };
  for (const [input, expected] of Object.entries(vectors)) assert.equal(toHex(md5(bytes(input))), expected, JSON.stringify(input));
  assert.equal(toHex(md5(new Uint8Array(1_000_000).fill(97))), '7707d6ae4e027c70eea2a935c2296f21');
});

test('MD5 and the WebCrypto digests agree with node:crypto for every length around the block boundaries', async () => {
  for (let n = 0; n <= 200; n++) {
    const data = new Uint8Array(n).map((_, i) => (i * 31 + n) & 255);
    assert.equal(toHex(md5(data)), createHash('md5').update(data).digest('hex'), `md5 ${n}`);
    for (const [id, name] of [['sha1', 'sha1'], ['sha256', 'sha256'], ['sha384', 'sha384'], ['sha512', 'sha512']]) {
      assert.equal(toHex(await digest(id, data)), createHash(name).update(data).digest('hex'), `${id} ${n}`);
    }
  }
});

test('SHA published test vectors', async () => {
  assert.equal(toHex(await digest('sha256', bytes('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(toHex(await digest('sha256', bytes(''))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(toHex(await digest('sha1', bytes('abc'))), 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.equal(toHex(await digest('sha384', bytes('abc'))), 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7');
  assert.equal(toHex(await digest('sha512', bytes('abc'))), 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f');
  assert.equal(toBase64(md5(bytes(''))), '1B2M2Y8AsgTpgAmY7PhCfg==');
  await assert.rejects(() => digest('sha3', bytes('')), /Unknown algorithm/);
});

test('hash tool: digests, labels and expected-hash comparison', async () => {
  const r = await runHash({ text: 'abc', expected: 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD' });
  assert.equal(r.status, 'pass');
  assert.equal(r.headline, 'Hash matches.');
  const hex = Object.fromEntries(rows(r, 'Hex digests'));
  assert.equal(hex.MD5, '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(hex['SHA-256'], 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.match(text(r, 'Notes'), /MD5: Legacy\. Broken/);
  assert.match(JSON.stringify(rows(r, 'Algorithms')), /Legacy/);
  const wrong = await runHash({ text: 'abc', expected: 'deadbeef' });
  assert.equal(wrong.status, 'fail');
  const up = await runHash({ text: 'abc', uppercase: true });
  assert.equal(Object.fromEntries(rows(up, 'Hex digests')).MD5, '900150983CD24FB0D6963F7D28E17F72');
  assert.equal(up.status, 'info');
  const b64 = await runHash({ text: 'abc', expected: 'qZk+NkcGgWq6PiVxeFDCbJzQ2J0=' });
  assert.equal(b64.status, 'pass');
});

test('Base64 engine: RFC 4648 vectors, URL-safe alphabet and padding', () => {
  const vectors = [['', ''], ['f', 'Zg=='], ['fo', 'Zm8='], ['foo', 'Zm9v'], ['foob', 'Zm9vYg=='], ['fooba', 'Zm9vYmE='], ['foobar', 'Zm9vYmFy']];
  for (const [plain, enc] of vectors) {
    assert.equal(bytesToBase64(bytes(plain)), enc);
    assert.deepEqual([...base64ToBytes(enc).bytes], [...bytes(plain)]);
  }
  const b = new Uint8Array([0xfb, 0xff]);
  assert.equal(bytesToBase64(b), '+/8=');
  assert.equal(bytesToBase64(b, { urlSafe: true }), '-_8=');
  assert.equal(bytesToBase64(b, { urlSafe: true, padding: false }), '-_8');
  assert.deepEqual([...base64ToBytes('-_8').bytes], [0xfb, 0xff]);
});

test('Base64 decoding reports the exact bad position and rejects malformed input', () => {
  assert.deepEqual(base64ToBytes('ab$d'), { ok: false, error: '"$" is not a Base64 character.', index: 2 });
  assert.equal(base64ToBytes('a').ok, false);
  assert.match(base64ToBytes('QQ=A').error, /after the "=" padding/);
  assert.match(base64ToBytes('QQ=').error, /Wrong amount/);
  assert.match(base64ToBytes('QQ===').error, /at most two/);
  assert.match(base64ToBytes('+/-_').error, /mixes/);
  assert.match(base64ToBytes('a-b_', { alphabet: 'standard' }).error, /URL-safe alphabet/);
  assert.match(base64ToBytes('a+b/', { alphabet: 'url' }).error, /standard alphabet/);
  assert.equal(base64ToBytes('Zm9v\nYmFy').ok, true, 'line breaks are ignored');
  assert.equal(base64ToBytes('Zh==').canonical, false, 'non-zero trailing bits are flagged');
});

test('Base64 tool: UTF-8 round trip, URL-safe, errors and binary output', () => {
  const sample = 'Checker Tools: héllo wörld ✓ 😀';
  const enc = runBase64({ text: sample, direction: 'encode', variant: 'standard', padding: true });
  const encoded = text(enc, 'Base64');
  assert.equal(encoded, Buffer.from(sample, 'utf8').toString('base64'));
  const dec = runBase64({ text: encoded, direction: 'decode', variant: 'standard' });
  assert.equal(text(dec, 'Decoded text (UTF-8)'), sample);
  assert.equal(dec.status, 'pass');
  const url = runBase64({ text: '??>>', direction: 'encode', variant: 'url', padding: false });
  assert.equal(text(url, 'Base64URL'), 'Pz8-Pg');
  assert.equal(text(runBase64({ text: 'Pz8-Pg', direction: 'decode', variant: 'url' }), 'Decoded text (UTF-8)'), '??>>');
  const bad = runBase64({ text: 'QUJD$', direction: 'decode' });
  assert.equal(bad.status, 'fail');
  assert.match(bad.findings[0].evidence, /Line 1, column 5/);
  const bin = runBase64({ text: '/+8=', direction: 'decode', variant: 'standard' });
  assert.equal(text(bin, 'Decoded bytes (hex)'), 'ff ef');
  assert.equal(bin.status, 'warn');
  const dataUri = runBase64({ text: 'data:text/plain;base64,SGk=', direction: 'decode' });
  assert.equal(text(dataUri, 'Decoded text (UTF-8)'), 'Hi');
  assert.match(dataUri.notes[0], /data URI/);
  assert.equal(text(runBase64({ text: 'SGk', direction: 'decode' }), 'Decoded text (UTF-8)'), 'Hi');
});

test('URL tool: encode, decode, parts and malformed escapes', () => {
  const comp = runUrl({ text: 'a b&c=d/é', operation: 'encodeURIComponent' });
  assert.equal(text(comp, 'encodeURIComponent result'), 'a%20b%26c%3Dd%2F%C3%A9');
  const whole = runUrl({ text: 'https://example.com/a b?q=é#x', operation: 'encodeURI' });
  assert.equal(text(whole, 'encodeURI result'), 'https://example.com/a%20b?q=%C3%A9#x');
  assert.equal(text(runUrl({ text: 'a%20b%26%C3%A9', operation: 'decodeURIComponent' }), 'decodeURIComponent result'), 'a b&é');
  assert.equal(text(runUrl({ text: 'a%2Fb%20c', operation: 'decodeURI' }), 'decodeURI result'), 'a%2Fb c');
  const parts = runUrl({ text: 'https://user:pw@example.com:8443/p/a%20th?x=1&y=a+b&x=2#frag', operation: 'encodeURI' });
  const kv = Object.fromEntries(rows(parts, 'URL parts'));
  assert.equal(kv.Protocol, 'https:');
  assert.equal(kv.Host, 'example.com');
  assert.equal(kv.Port, '8443');
  assert.equal(kv.Path, '/p/a%20th');
  assert.equal(kv.Fragment, '#frag');
  assert.deepEqual(rows(parts, 'Query parameters').map((r) => [r.name, r.value]), [['x', '1'], ['y', 'a b'], ['x', '2']]);
  assert.ok(parts.findings.some((f) => /username or password/.test(f.title)));
  const lone = runUrl({ text: 'abc%zz', operation: 'decodeURIComponent' });
  assert.equal(lone.status, 'fail');
  assert.match(lone.findings[0].evidence, /Line 1, column 4/);
  const utf = runUrl({ text: 'ok %E0%A4%A', operation: 'decodeURIComponent' });
  assert.equal(utf.status, 'fail');
  assert.match(utf.headline, /Malformed percent-encoding/);
  const utf2 = runUrl({ text: 'ok %C3%28', operation: 'decodeURIComponent' });
  assert.match(utf2.findings[0].title, /valid UTF-8/);
  assert.equal(runUrl({ text: '\ud800', operation: 'encodeURIComponent' }).status, 'fail');
});

test('HTML entity tables and codecs', () => {
  assert.equal(Object.keys(ENTITY_CODEPOINTS).length, 253, 'HTML 4 set (252 names) plus apos');
  assert.equal(ENTITY_CODEPOINTS.eacute, 233);
  assert.equal(ENTITY_CODEPOINTS.Omega, 937);
  assert.equal(ENTITY_CODEPOINTS.sigmaf, 962);
  assert.equal(ENTITY_CODEPOINTS.yuml, 255);
  assert.equal(decodeHtmlEntities('&lt;&#65;&#x42;&copy;&unknown;&AMP;&#0;&#xD800;&#150;'), '<AB©&unknown;&&#0;&#xD800;–');
  assert.equal(decodeEntities('&lt;&#65;&#x42;&copy;&unknown;'), '<AB©&unknown;', 'the SEO parser shares the same decoder');
  assert.equal(encodeHtmlEntities('<a href="x">Tom & Jerry\'s</a>'), '&lt;a href=&quot;x&quot;&gt;Tom &amp; Jerry&#39;s&lt;/a&gt;');
  assert.equal(encodeHtmlEntities('Café © ☃ 😀', { scope: 'non-ascii' }), 'Caf&eacute; &copy; &#9731; &#128512;');
  assert.equal(encodeHtmlEntities('Café ☃', { scope: 'non-ascii', numeric: 'hex' }), 'Caf&eacute; &#x2603;');
  assert.equal(encodeHtmlEntities('a-b é', { scope: 'all' }), 'a&#45;b &eacute;');
  assert.equal(encodeHtmlEntities('Café', { scope: 'markup' }), 'Café');
  const sample = '<p>Ünïcödé & "quotes" ☃ 😀 — ©</p>';
  for (const scope of ['markup', 'non-ascii', 'all']) assert.equal(decodeHtmlEntities(encodeHtmlEntities(sample, { scope })), sample, scope);
});

test('HTML entities tool: encode, decode and the entity table', () => {
  const enc = runEntities({ text: '<b>é</b>', mode: 'encode', scope: 'non-ascii', numeric: 'decimal' });
  assert.equal(text(enc, 'Encoded text'), '&lt;b&gt;&eacute;&lt;/b&gt;');
  assert.deepEqual(rows(enc, 'Entities written').map((r) => [r.entity, r.count]), [['&lt;', 2], ['&gt;', 2], ['&eacute;', 1]]);
  const dec = runEntities({ text: '&lt;p&gt; &eacute; &#128512; &#x2603; &bogus; &eacute;', mode: 'decode' });
  assert.equal(text(dec, 'Decoded text'), '<p> é 😀 ☃ &bogus; é');
  assert.equal(dec.status, 'warn');
  assert.equal(dec.headline, 'Decoded 6 of 7 references.');
  const table = rows(dec, 'Entities found');
  assert.equal(table.find((r) => r.entity === '&eacute;').count, 2);
  assert.equal(table.find((r) => r.entity === '&#128512;').code, 'U+1F600');
  assert.equal(runEntities({ text: 'plain', mode: 'decode' }).status, 'pass');
});
