import test from 'node:test';
import assert from 'node:assert/strict';
import { Worker } from 'node:worker_threads';
import { decodeJwt, verifyJwt, cleanToken } from '../../../src/engines/jwt.js';
import { bytesToBase64, utf8Encode } from '../../../src/engines/base64.js';
import { runRegex, compileRegex } from '../../../src/engines/regex-run.js';
import runJwt from '../../../src/client-tools/jwt-decoder.js';
import runRegexTool from '../../../src/client-tools/regex-tester.js';

const subtle = globalThis.crypto.subtle;
const b64u = (bytes) => bytesToBase64(bytes, { urlSafe: true, padding: false });
const seg = (obj) => b64u(utf8Encode(typeof obj === 'string' ? obj : JSON.stringify(obj)));
const NOW = Date.UTC(2024, 5, 1, 12, 0, 0);
const S = NOW / 1000;
const kv = (r, title) => Object.fromEntries(r.sections.find((s) => s.title === title).rows.map(([k, v]) => [k, v && typeof v === 'object' ? v.text : v]));

async function hsToken(secret, payload, header = { alg: 'HS256', typ: 'JWT' }, hash = 'SHA-256') {
  const input = `${seg(header)}.${seg(payload)}`;
  const key = await subtle.importKey('raw', utf8Encode(secret), { name: 'HMAC', hash }, false, ['sign']);
  return `${input}.${b64u(new Uint8Array(await subtle.sign('HMAC', key, utf8Encode(input))))}`;
}
const pem = (der) => `-----BEGIN PUBLIC KEY-----\n${bytesToBase64(der).match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----`;

test('JWT: the well-known jwt.io HS256 token decodes and verifies', async () => {
  const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const d = decodeJwt(token);
  assert.deepEqual(d.header, { alg: 'HS256', typ: 'JWT' });
  assert.deepEqual(d.payload, { sub: '1234567890', name: 'John Doe', iat: 1516239022 });
  assert.equal((await verifyJwt(d, 'your-256-bit-secret')).status, 'valid');
  assert.equal((await verifyJwt(d, 'wrong-secret')).status, 'invalid');
  const r = await runJwt({ token, key: 'your-256-bit-secret' }, { now: NOW });
  assert.match(r.headline, /signature verified/);
  assert.equal(kv(r, 'Signature').Verification, 'VERIFIED: signature is valid');
  const iat = r.sections.find((s) => s.title === 'Claims').rows.find((x) => x.claim === 'iat').value;
  assert.match(iat, /^1516239022 \(2018-01-18 01:30:22 \+00:00 \(UTC\), /);
});

test('JWT: without a key the signature is reported as NOT verified', async () => {
  const token = await hsToken('s3cret', { sub: 'u1', exp: S + 3600 });
  const r = await runJwt({ token }, { now: NOW });
  assert.equal(kv(r, 'Signature').Verification, 'NOT verified');
  assert.match(r.headline, /signature NOT verified/);
  assert.ok(r.findings.some((f) => f.title === 'Signature NOT verified'));
  assert.ok(r.findings.some((f) => /Do not paste real production tokens/.test(f.title)));
  assert.notEqual(r.status, 'pass', 'never a pass without verification');
});

test('JWT: HS256/384/512 verify with the right secret and fail with a wrong one or a tampered payload', async () => {
  for (const [alg, hash] of [['HS256', 'SHA-256'], ['HS384', 'SHA-384'], ['HS512', 'SHA-512']]) {
    const token = await hsToken('topsecret', { sub: 'a' }, { alg, typ: 'JWT' }, hash);
    const d = decodeJwt(token);
    assert.equal((await verifyJwt(d, 'topsecret')).status, 'valid', alg);
    assert.equal((await verifyJwt(d, 'topsecreT')).status, 'invalid', alg);
    const [h, , s] = token.split('.');
    const forged = decodeJwt(`${h}.${seg({ sub: 'admin' })}.${s}`);
    assert.equal((await verifyJwt(forged, 'topsecret')).status, 'invalid', `${alg} tampered`);
  }
  const wrong = await runJwt({ token: await hsToken('a', { sub: 1 }), key: 'b' }, { now: NOW });
  assert.equal(wrong.status, 'fail');
  assert.equal(kv(wrong, 'Signature').Verification, 'INVALID: signature does not match');
  const newline = await runJwt({ token: await hsToken('a', { sub: 1 }), key: 'a\n' }, { now: NOW });
  assert.equal(kv(newline, 'Signature').Verification, 'VERIFIED: signature is valid', 'a trailing newline in the pasted secret is ignored');
});

test('JWT: RS256, PS256 and ES256/384/512 verify with PEM and JWK public keys', async () => {
  for (const [alg, gen, sign] of [
    ['RS256', { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, { name: 'RSASSA-PKCS1-v1_5' }],
    ['PS256', { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, { name: 'RSA-PSS', saltLength: 32 }],
    ['ES256', { name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', hash: 'SHA-256' }],
    ['ES384', { name: 'ECDSA', namedCurve: 'P-384' }, { name: 'ECDSA', hash: 'SHA-384' }],
    ['ES512', { name: 'ECDSA', namedCurve: 'P-521' }, { name: 'ECDSA', hash: 'SHA-512' }],
  ]) {
    const pair = await subtle.generateKey(gen, true, ['sign', 'verify']);
    const input = `${seg({ alg, typ: 'JWT' })}.${seg({ sub: 'x' })}`;
    const token = `${input}.${b64u(new Uint8Array(await subtle.sign(sign, pair.privateKey, utf8Encode(input))))}`;
    const d = decodeJwt(token);
    const spki = pem(new Uint8Array(await subtle.exportKey('spki', pair.publicKey)));
    assert.equal((await verifyJwt(d, spki)).status, 'valid', `${alg} PEM`);
    assert.equal((await verifyJwt(d, JSON.stringify(await subtle.exportKey('jwk', pair.publicKey)))).status, 'valid', `${alg} JWK`);
    const other = await subtle.generateKey(gen, true, ['sign', 'verify']);
    assert.equal((await verifyJwt(d, pem(new Uint8Array(await subtle.exportKey('spki', other.publicKey))))).status, 'invalid', `${alg} wrong key`);
    const privateJwk = JSON.stringify(await subtle.exportKey('jwk', pair.privateKey));
    const refused = await verifyJwt(d, privateJwk);
    assert.equal(refused.status, 'error');
    assert.match(refused.message, /private key/);
  }
});

test('JWT: key problems are reported as not verified, never as valid', async () => {
  const rs = decodeJwt(`${seg({ alg: 'RS256' })}.${seg({ a: 1 })}.${b64u(new Uint8Array(256))}`);
  assert.equal((await verifyJwt(rs, 'not a key')).status, 'error');
  assert.match((await verifyJwt(rs, `-----BEGIN RSA ${'PRIVATE'} KEY-----\nAAAA\n-----END RSA ${'PRIVATE'} KEY-----` /* not a key: built at runtime so the secret scanner stays strict */)).message, /not supported/);
  assert.equal((await verifyJwt(rs, '{bad json')).status, 'error');
  const ecKey = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const wrongType = await verifyJwt(rs, pem(new Uint8Array(await subtle.exportKey('spki', ecKey.publicKey))));
  assert.equal(wrongType.status, 'error');
  assert.match(wrongType.message, /key type matches the algorithm/);
  const none = decodeJwt(`${seg({ alg: 'none' })}.${seg({ a: 1 })}.`);
  assert.equal((await verifyJwt(none, 'x')).status, 'unsupported');
  assert.equal((await verifyJwt(rs, 'x', null)).status, 'error', 'no WebCrypto available');
});

test('JWT: claims, expiry and algorithm warnings relative to an injected clock', async () => {
  const expired = await runJwt({ token: await hsToken('k', { sub: 'u', iss: 'me', exp: S - 7200, iat: S - 10800, nbf: S - 10800 }) }, { now: NOW });
  assert.equal(expired.status, 'warn');
  const f = expired.findings.find((x) => x.title === 'The token has expired');
  assert.equal(f.evidence, 'exp is 2024-06-01 10:00:00 +00:00 (UTC), 2 hours ago.');
  assert.match(expired.headline, /, expired\.$/);
  const claims = Object.fromEntries(expired.sections.find((s) => s.title === 'Claims').rows.map((x) => [x.claim, x]));
  assert.equal(claims.iss.meaning, 'Issuer');
  assert.equal(claims.exp.value, `${S - 7200} (2024-06-01 10:00:00 +00:00 (UTC), 2 hours ago)`);
  const future = await runJwt({ token: await hsToken('k', { exp: S + 86400, nbf: S + 3600 }) }, { now: NOW });
  assert.ok(future.findings.some((x) => x.title === 'The token is not valid yet' && /in 1 hour/.test(x.evidence)));
  assert.ok(!future.findings.some((x) => x.title === 'The token has expired'));
  const noExp = await runJwt({ token: await hsToken('k', { sub: 'u' }) }, { now: NOW });
  assert.ok(noExp.findings.some((x) => x.title === 'No expiration (exp) claim'));
  const none = await runJwt({ token: `${seg({ alg: 'none', typ: 'JWT' })}.${seg({ sub: 'u', exp: S + 10 })}.` }, { now: NOW });
  assert.equal(none.status, 'fail');
  assert.ok(none.findings.some((x) => x.severity === 'high' && /unsigned/.test(x.title)));
  const bad = await runJwt({ token: await hsToken('k', { exp: 'tomorrow' }) }, { now: NOW });
  assert.ok(bad.findings.some((x) => /not a valid NumericDate/.test(x.title)));
  const hs = await runJwt({ token: await hsToken('k', { exp: S + 5 }) }, { now: NOW });
  assert.ok(hs.findings.some((x) => /shared-secret/.test(x.title)));
});

test('JWT: malformed tokens fail with a specific message', async () => {
  const msg = async (token) => (await runJwt({ token }, { now: NOW })).headline;
  assert.equal(await msg('abc'), 'Not a valid JWT: A JWT has three dot-separated parts (header.payload.signature), but this has 1.');
  assert.match(await msg('a.b'), /but this has 2/);
  assert.match(await msg('a b.c.d'), /Not a valid JWT/);
  assert.match(await msg(`${seg('not json')}.${seg({})}.x`), /header is not valid JSON/);
  assert.match(await msg(`${seg('[1]')}.${seg({})}.x`), /header must be a JSON object/);
  assert.match(await msg('eyJh$GciOiJIUzI1NiJ9.e30.x'), /contains "\$", which is not a Base64URL character/);
  assert.equal(cleanToken('Authorization: Bearer  abc.def\n.ghi '), 'abc.def.ghi');
  const jwe = await runJwt({ token: `${seg({ alg: 'RSA-OAEP', enc: 'A256GCM' })}.k.iv.ct.tag` }, { now: NOW });
  assert.equal(jwe.headline, 'Encrypted JWT (JWE): only the header can be shown.');
  const text = await runJwt({ token: `${seg({ alg: 'HS256' })}.${seg('plain text')}.${b64u(new Uint8Array(32))}` }, { now: NOW });
  assert.equal(text.sections.find((s) => s.title === 'Payload').text, 'plain text');
});

test('regex engine: matches, groups, indices and replacement', () => {
  const r = runRegex({ pattern: '(?<y>\\d{4})-(\\d{2})', flags: 'gd', text: 'a 2024-03 b 1999-12', replacement: '$2/$<y>' });
  assert.equal(r.ok, true);
  assert.equal(r.matches.length, 2);
  assert.deepEqual(r.matches[0], { match: '2024-03', index: 2, end: 9, groups: [{ index: 1, value: '2024', start: 2, end: 6 }, { index: 2, value: '03', start: 7, end: 9 }], named: { y: '2024' } });
  assert.equal(r.matches[1].index, 12);
  assert.equal(r.replaced, 'a 03/2024 b 12/1999');
  assert.deepEqual(r.groupNames, ['y']);
  assert.equal(runRegex({ pattern: 'a', flags: '', text: 'aaa' }).matches.length, 1, 'no g flag: first match only');
  assert.equal(runRegex({ pattern: 'A', flags: 'gi', text: 'aAa' }).matches.length, 3);
  assert.equal(runRegex({ pattern: '^b', flags: 'gm', text: 'a\nb\nb' }).matches.length, 2);
  assert.equal(runRegex({ pattern: 'a.b', flags: 's', text: 'a\nb' }).matches.length, 1);
  assert.equal(runRegex({ pattern: 'a.b', flags: '', text: 'a\nb' }).matches.length, 0);
  assert.deepEqual(runRegex({ pattern: 'a', flags: 'y', text: 'aab' }).matches.map((m) => m.index), [0], 'sticky without g: the first match only');
  assert.deepEqual(runRegex({ pattern: 'a', flags: 'gy', text: 'aab' }).matches.map((m) => m.index), [0, 1], 'sticky with g: consecutive matches');
  const optional = runRegex({ pattern: '(a)|(b)', flags: 'g', text: 'ab' });
  assert.deepEqual(optional.matches.map((m) => m.groups.map((g) => g.value)), [['a', null], [null, 'b']]);
});

test('regex engine: empty matches terminate and respect unicode', () => {
  assert.deepEqual(runRegex({ pattern: 'x*', flags: 'g', text: 'ab' }).matches.map((m) => m.index), [0, 1, 2]);
  assert.equal(runRegex({ pattern: '', flags: 'gu', text: '😀' }).matches.length, 2, 'does not split a surrogate pair');
  assert.equal(runRegex({ pattern: '', flags: 'g', text: '😀' }).matches.length, 3);
  assert.deepEqual(runRegex({ pattern: '\\p{Lu}', flags: 'gu', text: 'aÉbÀ' }).matches.map((m) => m.match), ['É', 'À']);
  const capped = runRegex({ pattern: 'a', flags: 'g', text: 'a'.repeat(2500), maxMatches: 1000 });
  assert.equal(capped.matches.length, 1000);
  assert.equal(capped.truncated, true);
});

test('regex engine: invalid patterns and flags are reported', () => {
  assert.match(runRegex({ pattern: '(', flags: 'g', text: '' }).error, /Invalid regular expression/);
  assert.match(runRegex({ pattern: '[', flags: '', text: '' }).error, /Unterminated character class/);
  assert.equal(compileRegex('a', 'gg').error, 'Invalid flag "g". Valid flags are d, g, i, m, s, u, v, y, each at most once.');
  assert.match(compileRegex('a', 'x').error, /Invalid flag "x"/);
  assert.match(compileRegex('(?<n>a)(?<n>b)', '').error, /Duplicate capture group name/);
});

test('regex tool with an injected runner: report shape', async () => {
  const inline = async (payload) => ({ ok: true, result: runRegex(payload) });
  const r = await runRegexTool({ pattern: '(?<w>\\w+)@(\\w+)', flags: 'g', text: 'a@b c@d', replacement: '$<w> at $2' }, { runner: inline });
  assert.equal(r.headline, '2 matches found.');
  const table = r.sections.find((s) => s.title === 'Matches');
  assert.deepEqual(table.rows.map((x) => [x.n, x.index, x.length, x.match]), [[1, 0, 3, '"a@b"'], [2, 4, 3, '"c@d"']]);
  assert.equal(table.rows[0].groups, '1: "a"\n2: "b"\nw: "a"');
  assert.equal(r.sections.find((s) => s.title === 'Replacement preview').text, 'a at b c at d');
  assert.equal((await runRegexTool({ pattern: 'zzz', flags: 'g', text: 'abc' }, { runner: inline })).headline, 'No matches.');
  const bad = await runRegexTool({ pattern: '(', flags: 'g', text: 'x' }, { runner: inline });
  assert.equal(bad.status, 'fail');
  assert.match(bad.headline, /^Invalid regular expression/);
  const noWorker = await runRegexTool({ pattern: 'a', flags: 'g', text: 'a' });
  assert.equal(noWorker.status, 'fail', 'no Worker in Node: fails honestly instead of running on the main thread');
  assert.match(noWorker.headline, /Web Workers are not available/);
});

test('regex tool: a runner that never answers in time is reported as a timeout', async () => {
  const slow = async () => ({ timedOut: true });
  const r = await runRegexTool({ pattern: '(a+)+$', flags: '', text: `${'a'.repeat(40)}!` }, { runner: slow, timeoutMs: 1500 });
  assert.equal(r.status, 'fail');
  assert.equal(r.headline, 'Stopped: the pattern ran for more than 1.5 seconds.');
  assert.equal(r.findings[0].title, 'Probable catastrophic backtracking');
});

test('catastrophic backtracking really is stopped by terminating the thread that runs the engine', async () => {
  // Same mechanism as the browser worker: run the engine off-thread and terminate it after a deadline.
  const engine = new URL('../../../src/engines/regex-run.js', import.meta.url).href;
  const code = `import { parentPort } from 'node:worker_threads'; import { runRegex } from ${JSON.stringify(engine)};
    parentPort.on('message', (p) => parentPort.postMessage(runRegex(p)));`;
  const run = (payload, ms) => new Promise((resolve) => {
    const w = new Worker(code, { eval: true });
    const timer = setTimeout(() => { w.terminate(); resolve({ timedOut: true }); }, ms);
    w.once('message', (m) => { clearTimeout(timer); w.terminate(); resolve(m); });
    w.postMessage(payload);
  });
  const started = Date.now();
  const bad = await run({ pattern: '^(a+)+$', flags: '', text: `${'a'.repeat(45)}!` }, 400);
  assert.deepEqual(bad, { timedOut: true });
  assert.ok(Date.now() - started < 5000, 'the main thread was never blocked');
  const fine = await run({ pattern: '^(a+)+$', flags: '', text: 'aaaa' }, 3000);
  assert.equal(fine.ok, true);
  assert.equal(fine.matches.length, 1);
});
