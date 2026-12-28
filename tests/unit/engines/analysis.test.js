import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCsp } from '../../../src/engines/csp.js';
import { parseSetCookie, analyzeCookie } from '../../../src/engines/cookies.js';
import { parseSpf, parseDmarc, parseDkim, rsaKeyBits, parseMailtoList } from '../../../src/engines/email-auth.js';
import { keyTag, dsDigest, parseDnskey, parseDs, wireName } from '../../../src/engines/dnssec.js';
import { keywordDensity, countStats } from '../../../src/engines/text-analysis.js';
import { validateJsonLd, extractJsonLd } from '../../../src/engines/schema.js';
import { imageSize } from '../../../src/engines/image-size.js';
import { effectiveDirectives, parseDirectiveList } from '../../../src/engines/indexability.js';
import { parseHtml } from '../../../src/engines/html-parser.js';
import { analyzeCache, analyzeCors, parseAltSvc, parseHsts, classifyEncoding } from '../../../src/engines/headers.js';

const titles = (a) => a.findings.map((f) => f.title);

test('CSP: dangerous policies are flagged with severity, safe ones are not', () => {
  const bad = analyzeCsp("script-src 'unsafe-inline' 'unsafe-eval' https: data: http://x.test cdn.jsdelivr.net; style-src 'unsafe-inline'");
  const t = titles(bad).join('|');
  assert.match(t, /'unsafe-inline' allows inline scripts/);
  assert.match(t, /unsafe-eval/);
  assert.match(t, /Scheme source https:/);
  assert.match(t, /Insecure http:\/\/ source/);
  assert.match(t, /object-src is not 'none'/);
  assert.match(t, /base-uri/);
  assert.ok(bad.findings.some((f) => f.severity === 'high'));
  const good = analyzeCsp("default-src 'none'; script-src 'self' 'nonce-abc'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests; report-to x");
  assert.deepEqual(good.findings.filter((f) => f.severity !== 'info'), []);
  assert.deepEqual(good.nonces, ["'nonce-abc'"]);
  assert.equal(analyzeCsp("default-src 'self'", { reportOnly: true }).findings[0].title, 'Policy is report-only');
  assert.ok(titles(analyzeCsp("img-src 'self'")).includes('No script restriction'));
  assert.ok(titles(analyzeCsp("script-src 'self'; frobnicate x")).some((x) => /Unknown directive: frobnicate/.test(x)));
});

test('cookies: attributes are parsed and weaknesses explained, values never appear', () => {
  const c = parseSetCookie('sessionid=SECRETVALUE; Path=/; Domain=.Example.test; SameSite=None');
  assert.equal(c.name, 'sessionid');
  assert.equal(c.domain, 'example.test');
  assert.equal(c.secure, false);
  const f = analyzeCookie(c, { https: true });
  const text = JSON.stringify(f);
  assert.ok(!text.includes('SECRETVALUE'));
  assert.ok(f.some((x) => x.title.includes('no Secure') && x.severity === 'high'));
  assert.ok(f.some((x) => x.title.includes('SameSite=None without Secure')));
  assert.ok(f.some((x) => x.title.includes('no HttpOnly')));
  const ok = analyzeCookie(parseSetCookie('__Host-id=1; Secure; HttpOnly; Path=/; SameSite=Lax'), { https: true });
  assert.deepEqual(ok.filter((x) => x.severity !== 'info'), []);
  assert.ok(analyzeCookie(parseSetCookie('__Host-id=1; Secure; Domain=a.test'), { https: true }).some((x) => /__Host- prefix rules/.test(x.title)));
});

test('SPF, DMARC and DKIM parsers', () => {
  const s = parseSpf('v=spf1 ip4:1.2.3.0/24 include:_spf.example.test a mx:mail.test ~all redirect=other.test bogus!');
  assert.deepEqual(s.mechanisms.map((m) => m.type), ['ip4', 'include', 'a', 'mx', 'all']);
  assert.equal(s.mechanisms.at(-1).qualifier, '~');
  assert.equal(s.modifiers[0].value, 'other.test');
  assert.equal(s.errors.length, 1);
  const d = parseDmarc('v=DMARC1; p=reject; rua=mailto:a@x.test!10m,mailto:b@y.test; pct=50; p=none');
  assert.equal(d.tags.p, 'reject');
  assert.match(d.errors[0], /more than once/);
  assert.deepEqual(parseMailtoList(d.tags.rua).map((r) => r.domain), ['x.test', 'y.test']);
  assert.equal(parseDkim('v=DKIM1; k=rsa; p=AB CD').p, 'ABCD');
});

test('RSA key size is read from a real SubjectPublicKeyInfo', async () => {
  const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  assert.equal(rsaKeyBits(Buffer.from(spki).toString('base64')), 2048);
  assert.equal(rsaKeyBits('not base64!!'), null);
});

test('DNSSEC: key tag and DS digest match the published Cloudflare DS (RFC 4034 / 4509 vectors)', async () => {
  // Published data for cloudflare.com: KSK key tag 2371, DS digest type 2 (SHA-256).
  const key = parseDnskey('257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==');
  const ds = parseDs('2371 13 2 32996839a6d808afe3eb4a795a0e6a7a39a76fc52ff228b22b76f6d63826f2b9');
  assert.equal(keyTag(key), ds.keyTag);
  assert.equal(await dsDigest('Cloudflare.com.', key, 2), ds.digest);
  assert.notEqual(await dsDigest('cloudflare.org', key, 2), ds.digest, 'owner name is part of the digest');
  assert.deepEqual([...wireName('a.bc')], [1, 97, 2, 98, 99, 0]);
});

test('text analysis', () => {
  const d = keywordDensity('Red apples and red pears. Red apples again. Green pears.', { minCount: 2 });
  assert.equal(d.totalWords, 10);
  assert.deepEqual(d.byLength[1][0], { phrase: 'red', count: 3, density: 30 });
  assert.equal(d.byLength[2][0].phrase, 'red apples');
  const s = countStats('One two three. Four five!\n\nSix');
  assert.equal(s.words, 6);
  assert.equal(s.sentences, 3);
  assert.equal(s.paragraphs, 2);
});

test('schema: required and recommended properties per type', () => {
  const html = `<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Product","name":"X"},{"@type":"FAQPage","mainEntity":[{"@type":"Question","name":"Q?"}]},{"@type":"Organization","name":"O","url":"https://o.test"}]}</script><script type="application/ld+json">{bad json</script>`;
  const blocks = extractJsonLd(parseHtml(html));
  assert.equal(blocks[0].ok, true);
  assert.equal(blocks[1].ok, false);
  const v = validateJsonLd(blocks[0].data);
  assert.deepEqual(v.nodes.map((n) => n.type), ['Product', 'FAQPage', 'Organization']);
  assert.deepEqual(v.nodes[0].missingRequired, ['offers or review or aggregateRating']);
  assert.match(v.nodes[1].missingRequired[0], /acceptedAnswer\.text/);
  assert.equal(v.nodes[2].missingRequired.length, 0);
  assert.ok(validateJsonLd({ '@type': 'Thing' }).issues.some((i) => /@context/.test(i.title)));
});

test('image sizes are read from file headers', () => {
  const png = new Uint8Array(24); png.set([0x89, 0x50, 0x4e, 0x47]); new DataView(png.buffer).setUint32(16, 1200); new DataView(png.buffer).setUint32(20, 630);
  assert.deepEqual(imageSize(png), { type: 'png', width: 1200, height: 630 });
  const jpg = Uint8Array.from([0xff, 0xd8, 0xff, 0xc0, 0, 17, 8, 0x02, 0x76, 0x04, 0xb0, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
  assert.deepEqual(imageSize(jpg), { type: 'jpeg', height: 630, width: 1200 });
  assert.equal(imageSize(Uint8Array.from([1, 2, 3])), null);
});

test('robots directives from meta and X-Robots-Tag, with bot-specific scopes', () => {
  const page = parseHtml('<meta name="robots" content="index, nofollow"><meta name="googlebot" content="noindex">');
  const e = effectiveDirectives(page, ['bingbot: noindex', 'max-snippet:20'], 'googlebot');
  assert.equal(e.noindex, true);
  assert.equal(e.nofollow, true);
  assert.equal(effectiveDirectives(parseHtml('<meta name="robots" content="none">'), undefined, 'bingbot').noindex, true);
  assert.equal(effectiveDirectives(null, 'bingbot: noindex', 'googlebot').noindex, false, 'a directive for another bot does not apply');
  assert.equal(parseDirectiveList('max-snippet: 50, noarchive').values['max-snippet'], '50');
});

test('header analysis helpers', () => {
  const c = analyzeCache({ 'cache-control': 'public, max-age=60, s-maxage=30', etag: '"a"', age: '10' }, { contentType: 'text/css' });
  assert.equal(c.lifetimeSeconds, 60);
  assert.equal(c.remainingSeconds, 50);
  assert.ok(analyzeCache({ 'cache-control': 'no-store' }, { contentType: 'image/png' }).findings.some((f) => /no-store/.test(f.title)));
  assert.deepEqual(parseAltSvc('h3=":443"; ma=86400, h3-29=":443"').map((a) => a.protocol), ['h3', 'h3-29']);
  assert.deepEqual(parseAltSvc('clear'), []);
  const h = parseHsts('max-age=31536000; includeSubDomains; preload');
  assert.equal(h.maxAge, 31536000);
  assert.ok(h.includeSubDomains && h.preload);
  assert.equal(parseHsts(undefined), null);
  assert.equal(classifyEncoding('br'), 'br');
  assert.equal(classifyEncoding(undefined), 'none');
  const cors = analyzeCors([
    { label: 'simple', origin: 'https://a.test', status: 200, headers: { 'access-control-allow-origin': 'https://a.test', 'access-control-allow-credentials': 'true' } },
    { label: 'other', origin: 'https://rand.invalid', status: 200, headers: { 'access-control-allow-origin': 'https://rand.invalid', 'access-control-allow-credentials': 'true' } },
    { label: 'null', origin: 'null', status: 200, headers: {} }], { testOrigin: 'https://a.test' });
  assert.ok(cors.findings.some((f) => f.severity === 'high' && /reflected with credentials/.test(f.title)));
  assert.equal(cors.verdict.reflectsAnyOrigin, true);
});
