// Regression tests for the TLS, web-security, network and provider audit findings. Exact values throughout.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck } from '../helpers/run-check.js';
import { netFake, fakeConnect, serverHello, alertRecord } from './net-fake.js';
import { analyzeCsp } from '../../src/engines/csp.js';
import { analyzeCookie, parseSetCookie } from '../../src/engines/cookies.js';
import { matchSignature, EXPOSED_PATHS } from '../../src/server/exposed.js';
import { matchesHostname } from '../../src/core/x509.js';
import { parseRecord, propagate, reverseName } from '../../src/services/dns-service.js';
import { lookupDomain } from '../../src/services/rdap-service.js';
import { canonicalIp, asnNote } from '../../src/server/checks/network.js';
import { nextCertspotterPage } from '../../src/providers/subdomains.js';
import { geolocate } from '../../src/providers/ipgeo.js';

const run = (id, input, spec, opts = {}) => runCheck(id, input, { baseFetch: netFake(spec), ...opts });
const titles = (r) => r.findings.map((f) => f.title);
const PUB = '93.184.216.34';
const html = (body, headers = {}) => ({ status: 200, headers: { 'content-type': 'text/html; charset=utf-8', ...headers }, body });

/* ---- TLS versions ---- */
const WIRE = { 'TLS 1.0': 0x0301, 'TLS 1.1': 0x0302, 'TLS 1.2': 0x0303, 'TLS 1.3': 0x0304 };

test('tls-version-checker: every row keeps its own label even when the server answers with another version', async () => {
  // A TLS 1.0-only server: it answers every lower-or-equal offer with a 1.0 ServerHello and rejects 1.3.
  const connect = fakeConnect((offered) => (offered === 'TLS 1.3' ? alertRecord(40) : serverHello(0x0301)));
  const { report } = await runCheck('tls-version-checker', { host: PUB, port: '443' }, { baseFetch: netFake({}), connect });
  const rows = report.sections[0].rows;
  assert.deepEqual(rows.map((r) => r.version), ['TLS 1.3', 'TLS 1.2', 'TLS 1.1', 'TLS 1.0']);
  assert.deepEqual(rows.map((r) => r.state.text), ['Not supported', 'Not supported', 'Not supported', 'Supported (insecure)']);
  assert.match(rows[1].detail, /^The server answered with TLS 1\.0 although only TLS 1\.2 was offered/);
  assert.equal(report.headline, 'Supported: TLS 1.0. Not supported: TLS 1.3, TLS 1.2, TLS 1.1.');
  assert.ok(titles(report).includes('No modern TLS version accepted'));
});

test('tls-version-checker: only protocol_version and handshake_failure mean "not supported"', async () => {
  for (const [code, name] of [[112, 'unrecognized_name'], [80, 'internal_error'], [71, 'insufficient_security']]) {
    const connect = fakeConnect(() => alertRecord(code));
    const { report } = await runCheck('tls-version-checker', { host: PUB, port: '443' }, { baseFetch: netFake({}), connect });
    assert.equal(report.headline, 'Supported: none. Inconclusive: TLS 1.3, TLS 1.2, TLS 1.1, TLS 1.0.', name);
    assert.ok(!titles(report).includes('No modern TLS version accepted'), name);
    assert.ok(titles(report).includes('Support for TLS 1.2 and 1.3 could not be confirmed'), name);
    assert.equal(report.status, 'warn');
    assert.equal(report.unavailable.length, 4);
  }
});

test('tls-version-checker: a closed connection is inconclusive, and no critical finding is derived from it', async () => {
  const connect = fakeConnect((offered) => (offered === 'TLS 1.3' ? serverHello(0x0304, 0x1301) : offered === 'TLS 1.2' ? serverHello(0x0303) : null));
  const { report } = await runCheck('tls-version-checker', { host: PUB, port: '443' }, { baseFetch: netFake({}), connect });
  assert.equal(report.headline, 'Supported: TLS 1.3, TLS 1.2. Inconclusive: TLS 1.1, TLS 1.0.');
  assert.deepEqual(report.sections[0].rows.map((r) => r.state.text), ['Supported', 'Supported', 'Inconclusive', 'Inconclusive']);
  assert.deepEqual(report.findings.map((f) => f.severity), ['info', 'info']);
  assert.equal(report.status, 'pass');
});

test('tls-version-checker: explicit rejections of 1.2 and 1.3 are critical; a modern server passes', async () => {
  const rejected = await runCheck('tls-version-checker', { host: PUB, port: '443' }, { baseFetch: netFake({}), connect: fakeConnect(() => alertRecord(70)) });
  assert.deepEqual(rejected.report.findings.map((f) => f.title), ['No modern TLS version accepted']);
  const modern = await runCheck('tls-version-checker', { host: PUB, port: '443' }, { baseFetch: netFake({}), connect: fakeConnect((o) => (WIRE[o] >= 0x0303 ? serverHello(WIRE[o]) : alertRecord(70))) });
  assert.equal(modern.report.status, 'pass');
  assert.equal(modern.report.headline, 'Supported: TLS 1.3, TLS 1.2. Not supported: TLS 1.1, TLS 1.0.');
});

test('tls-version-checker: connect() gets a numeric port and an IPv6 literal without brackets', async () => {
  const connect = fakeConnect(() => alertRecord(70));
  await runCheck('tls-version-checker', { host: '[2606:4700:4700::1111]', port: '8443' }, { baseFetch: netFake({}), connect });
  assert.ok(connect.calls.length === 4);
  for (const c of connect.calls) assert.deepEqual(c, { hostname: '2606:4700:4700::1111', port: 8443 });
});

/* ---- HSTS ---- */
const hstsSite = (name, header) => ({
  dns: { [name]: { A: [PUB] } },
  web: { [`https://${name}/`]: html('<title>x</title>', header ? { 'strict-transport-security': header } : {}), [`http://${name}/`]: { status: 301, headers: { location: `https://${name}/` } } },
});

test('hsts-checker: a header without max-age is invalid and ignored by browsers, never "max-age null"', async () => {
  const { report } = await run('hsts-checker', { url: 'https://hsts1.test/' }, hstsSite('hsts1.test', 'includeSubDomains'));
  assert.equal(report.headline, 'HSTS header is invalid: max-age is missing or malformed, so browsers ignore it.');
  const f = report.findings.find((x) => x.title === 'max-age missing, header is ignored by browsers');
  assert.equal(f.severity, 'high');
  assert.ok(!JSON.stringify(report).includes('null'));
});

test('hsts-checker: duplicate headers and a bad max-age never print NaN', async () => {
  const dup = (await run('hsts-checker', { url: 'https://hsts2.test/' }, hstsSite('hsts2.test', 'max-age=31536000; includeSubDomains, max-age=10'))).report;
  assert.equal(dup.headline, 'HSTS is set: max-age 31536000 s (365 days), includeSubDomains.');
  assert.ok(titles(dup).includes('Several Strict-Transport-Security headers'));
  const bad = (await run('hsts-checker', { url: 'https://hsts3.test/' }, hstsSite('hsts3.test', 'max-age=abc'))).report;
  assert.ok(titles(bad).includes('Invalid max-age, header is ignored by browsers'));
  assert.ok(!JSON.stringify(bad).includes('NaN'));
});

test('hsts-checker: preload status is asked for the exact host and the www apex separately', async () => {
  const web = { ...hstsSite('www.hsts4.test', 'max-age=63072000; includeSubDomains; preload').web, 'https://hstspreload.org/api/v2/status?domain=www.hsts4.test': { status: 200, headers: { 'content-type': 'application/json' }, body: '{"status":"unknown"}' }, 'https://hstspreload.org/api/v2/status?domain=hsts4.test': { status: 200, headers: { 'content-type': 'application/json' }, body: '{"status":"preloaded"}' } };
  const { report } = await run('hsts-checker', { url: 'https://www.hsts4.test/' }, { dns: { 'www.hsts4.test': { A: [PUB] } }, web });
  const kv = Object.fromEntries(report.sections[0].rows);
  assert.equal(kv['Chromium preload list status (www.hsts4.test)'], 'Not on the list');
  assert.equal(kv['Chromium preload list status (hsts4.test)'], 'Preloaded');
  assert.ok(!titles(report).includes('preload directive set but domain is not on the list'), 'covered by the preloaded apex');
});

/* ---- CSP ---- */
test('csp: script-src-elem and script-src-attr are analysed', () => {
  const a = analyzeCsp("script-src-elem 'unsafe-inline'; script-src 'self'; default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'");
  const t = a.findings.find((f) => f.title === "'unsafe-inline' in script-src-elem allows inline scripts");
  assert.equal(t.severity, 'high');
  const attr = analyzeCsp("script-src 'self'; script-src-attr 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'");
  assert.equal(attr.findings.find((f) => /script-src-attr/.test(f.title)).severity, 'medium');
  const wild = analyzeCsp("script-src 'self'; script-src-elem *");
  assert.ok(wild.findings.some((f) => f.title === 'Wildcard source in script-src-elem' && f.severity === 'high'));
});

test('csp: nonces keep their original case', () => {
  assert.deepEqual(analyzeCsp("script-src 'nonce-AbC123'").nonces, ["'nonce-AbC123'"]);
});

test('csp-checker: two CSP headers are analysed as two policies', async () => {
  const joined = "default-src 'self'; object-src 'none'; base-uri 'none', script-src 'unsafe-inline' *";
  const web = { 'https://csp1.test/': html('<title>x</title>', { 'content-security-policy': joined }) };
  const { report } = await run('csp-checker', { url: 'https://csp1.test/' }, { dns: { 'csp1.test': { A: [PUB] } }, web });
  assert.deepEqual(report.sections.filter((s) => s.type === 'code').map((s) => s.title), ['Content-Security-Policy header (1 of 2)', 'Content-Security-Policy header (2 of 2)']);
  assert.ok(titles(report).includes("'unsafe-inline' allows inline scripts"));
  assert.ok(titles(report).includes('Wildcard source in script-src'));
  assert.ok(titles(report).includes('2 Content-Security-Policy headers'));
  assert.equal(report.status, 'fail');
});

test('csp-checker: the nonce check covers every policy and says when it was skipped', async () => {
  const web = { 'https://csp2.test/': html('<title>x</title>', { 'content-security-policy': "default-src 'self', script-src 'nonce-AbC' 'self'" }) };
  const same = (await run('csp-checker', { url: 'https://csp2.test/' }, { dns: { 'csp2.test': { A: [PUB] } }, web })).report;
  assert.ok(same.findings.some((f) => f.title === 'Nonce is reused between requests' && f.evidence === "The same nonce appeared in two separate requests: 'nonce-AbC'"));
  const web3 = { 'https://csp3.test/': web['https://csp2.test/'] };
  const tight = (await run('csp-checker', { url: 'https://csp3.test/' }, { dns: { 'csp3.test': { A: [PUB] } }, web: web3 }, { env: { SUBREQUEST_BUDGET: '6' } })).report;
  assert.deepEqual(tight.unavailable.map((u) => u.what), ['Nonce reuse check']);
});

/* ---- cookies ---- */
test('cookies: prefixes are matched case-insensitively', () => {
  const c = analyzeCookie(parseSetCookie('__host-sid=1; Secure; Domain=k1.test; Path=/; HttpOnly; SameSite=Lax'), { https: true });
  assert.ok(c.some((f) => f.title === '__host-sid: __Host- prefix rules violated' && f.severity === 'high'));
  assert.ok(analyzeCookie(parseSetCookie('__SECURE-x=1; SameSite=Lax'), { https: true }).some((f) => f.title === '__SECURE-x: __Secure- prefix without Secure'));
});

test('cookies: an invalid Max-Age never shows NaN, a far Expires is flagged, and "user"/"sid" match whole words only', () => {
  const c = parseSetCookie('a=1; Max-Age=abc');
  assert.equal(c.maxAge, null);
  assert.equal(c.maxAgeInvalid, true);
  assert.ok(analyzeCookie(c, { https: true }).some((f) => f.title === 'a: invalid Max-Age'));
  const far = analyzeCookie(parseSetCookie('b=1; Secure; SameSite=Lax; Expires=Fri, 01 Jan 2100 00:00:00 GMT'), { https: true, now: Date.UTC(2026, 0, 1) });
  assert.deepEqual(far.map((f) => f.title), ['b: lifetime over 400 days']);
  const names = ['username_pref', 'inside', 'connect.sid', 'user_id', 'PHPSESSID'].map((n) => [n, analyzeCookie(parseSetCookie(`${n}=1; Secure; SameSite=Lax`), { https: true }).some((f) => /consider a __Host- prefix/.test(f.title))]);
  assert.deepEqual(names, [['username_pref', false], ['inside', false], ['connect.sid', true], ['user_id', true], ['PHPSESSID', true]]);
});

/* ---- mixed content ---- */
test('mixed-content-checker: a form is reported once and preload as=image is passive', async () => {
  const page = '<title>m</title><script src="http://m1.test/a.js"></script><form action="http://m1.test/post"></form><link rel="preload" as="image" href="http://m1.test/i.png"><link rel="preload" as="script" href="http://m1.test/p.js"><img src="http://m1.test/x.png">';
  const { report } = await run('mixed-content-checker', { url: 'https://m1.test/' }, { dns: { 'm1.test': { A: [PUB] } }, web: { 'https://m1.test/': html(page) } });
  assert.equal(report.headline, '2 active and 2 passive insecure resource(s) found in the HTML.');
  assert.deepEqual(report.sections[0].rows.map((r) => `${r.kind.text} ${r.tag}`), ['Active <script src>', 'Active <link href>', 'Passive <link href>', 'Passive <img src>']);
  assert.equal(titles(report).filter((t) => t === 'Form submits to an http:// URL').length, 1);
});

/* ---- exposed files ---- */
const exposedWeb = (host, files) => new Proxy(files, { get: (t, k) => (k in t ? t[k] : String(k).startsWith(`https://${host}/`) ? { status: 404 } : undefined) });

test('exposed-files: a real gzip signature matches (binary-safe) and a text file does not', () => {
  const gz = EXPOSED_PATHS.find((e) => e.path === '/backup.tar.gz');
  assert.equal(matchSignature(gz, Uint8Array.from([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0]), 'application/gzip'), true);
  assert.equal(matchSignature(gz, new TextEncoder().encode('<html>x</html>'), 'application/gzip'), false);
});

test('exposed-files-checker: a gzip backup is found', async () => {
  const web = exposedWeb('gz1.test', { 'https://gz1.test/backup.tar.gz': { status: 206, headers: { 'content-type': 'application/gzip' }, body: Uint8Array.from([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]) } });
  const { report } = await run('exposed-files-checker', { url: 'https://gz1.test/', confirm: 'true' }, { dns: { 'gz1.test': { A: [PUB] } }, web });
  assert.deepEqual(titles(report), ['Backup archive (backup.tar.gz) appears to be publicly readable']);
});

test('exposed-files-checker: a soft-404 login page containing "Password" is not a config backup or .htaccess', async () => {
  const login = '<html><body>Login. Password: <input name="password">  Options  Require  dir\n</body></html>';
  const web = new Proxy({}, { get: (t, k) => (String(k).startsWith('https://soft1.test/') ? html(login) : undefined) });
  const { report } = await run('exposed-files-checker', { url: 'https://soft1.test/', confirm: 'true' }, { dns: { 'soft1.test': { A: [PUB] } }, web });
  assert.deepEqual(report.findings, []);
  assert.equal(report.status, 'pass');
});

test('exposed-files: config.php.bak needs real PHP, and a text/plain PHP file is found', () => {
  const e = EXPOSED_PATHS.find((x) => x.path === '/config.php.bak');
  const bytes = (s) => new TextEncoder().encode(s);
  assert.equal(matchSignature(e, bytes('<?php\n$db_pass = "x";\n'), 'text/plain'), true);
  assert.equal(matchSignature(e, bytes('please enter your password and secret db_ name'), 'text/plain'), false);
  assert.equal(matchSignature(e, bytes('<?php\n$db_pass = "x";\n'), 'text/html'), false);
  const ht = EXPOSED_PATHS.find((x) => x.path === '/.htaccess');
  assert.equal(matchSignature(ht, bytes('The Options menu and Require login'), 'text/plain'), false);
  assert.equal(matchSignature(ht, bytes('Options -Indexes\nRewriteEngine On\n'), 'text/plain'), true);
});

/* ---- reverse DNS ---- */
const PTR = (rev, name) => ({ [rev]: { PTR: [`${name}.`] } });

test('reverse-dns: spellings of one address are the same address', async () => {
  const dns = {
    ...PTR('1.1.1.1.in-addr.arpa', 'one.one.one.one'),
    ...PTR(reverseName('2606:4700:4700::1111'), 'one.one.one.one'),
    'one.one.one.one': { A: ['1.1.1.1'], AAAA: ['2606:4700:4700::1111'] },
  };
  for (const ip of ['2606:4700:4700:0000:0000:0000:0000:1111', '2606:4700:4700:0:0:0:0:1111', '2606:4700:4700::1111', '::ffff:1.1.1.1']) {
    const { report } = await run('reverse-dns-checker', { ip }, { dns });
    assert.deepEqual(report.findings, [], ip);
    assert.match(report.headline, /forward-confirmed\.$/, ip);
  }
  assert.equal(canonicalIp('2606:4700:4700:0000:0000:0000:0000:1111'), '2606:4700:4700::1111');
  assert.equal(canonicalIp('::ffff:1.1.1.1'), '1.1.1.1');
  assert.equal(canonicalIp('2001:db8:0:0:1:0:0:1'), '2001:db8::1:0:0:1');
  assert.equal(canonicalIp('2001:db8:0:1:1:1:1:1'), '2001:db8:0:1:1:1:1:1');
});

test('reverse-dns: leading-zero IPv4 is refused, a forward timeout is not a mismatch, a PTR failure is not "no PTR"', async () => {
  // Refused by the shared field validation (parseIPv4), before the handler runs.
  await assert.rejects(run('reverse-dns-checker', { ip: '01.1.1.1' }, { dns: {} }), /valid IPv4 or IPv6 address/);
  const dns = { ...PTR('4.3.2.8.in-addr.arpa', 'slow.rd1.test'), 'slow.rd1.test': { _fail: 'timeout' } };
  const { report } = await run('reverse-dns-checker', { ip: '8.2.3.4' }, { dns });
  assert.deepEqual(report.findings, []);
  assert.equal(report.status, 'warn');
  assert.equal(report.sections[1].rows[0].confirmed.text, 'Could not check');
  assert.equal(report.unavailable[0].what, 'Forward lookup of slow.rd1.test');
  const ptrFail = (await run('reverse-dns-checker', { ip: '8.2.3.5' }, { dns: { '5.3.2.8.in-addr.arpa': { _fail: 'timeout' } } })).report;
  assert.equal(ptrFail.headline, 'The PTR lookup for 8.2.3.5 failed (TIMEOUT); it is not known whether a PTR record exists.');
  assert.equal(ptrFail.unavailable[0].what, 'PTR lookup');
});

/* ---- x509 ---- */
test('x509: IPv6 SANs match by value, brackets are accepted, and a CN-only certificate does not match', () => {
  const cert = { subject: { commonName: 'cn.example.com' }, subjectAltNames: [{ type: 'IP', value: '2001:db8:0:0:0:0:0:1' }, { type: 'DNS', value: '*.example.com' }] };
  assert.equal(matchesHostname(cert, '2001:db8::1'), true);
  assert.equal(matchesHostname(cert, '[2001:db8::1]'), true);
  assert.equal(matchesHostname(cert, '2001:db8::2'), false);
  assert.equal(matchesHostname(cert, 'www.example.com'), true);
  assert.equal(matchesHostname({ subject: { commonName: 'cn.example.com' }, subjectAltNames: [] }, 'cn.example.com'), false);
});

/* ---- subdomains ---- */
const CS = (domain, after) => `https://api.certspotter.com/v1/issuances?domain=${domain}&include_subdomains=true&expand=dns_names${after ? `&after=${after}` : ''}`;
const json = (data, headers = {}) => ({ status: 200, headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(data) });

test('subdomain-checker: a CNAME to an NXDOMAIN target is a dangling CNAME and a finding', async () => {
  const dns = {
    'dangling.sd1.test': { CNAME: 'gone.nowhere.test.', _A: { rcode: 3 } },
    'ok.sd1.test': { A: [PUB] },
    'v6.sd1.test': { AAAA: ['2606:4700:4700::1111'] },
  };
  const web = { [CS('sd1.test')]: json([{ dns_names: ['dangling.sd1.test', 'ok.sd1.test', 'v6.sd1.test'] }]) };
  const { report } = await run('subdomain-checker', { domain: 'sd1.test', resolve: 'true' }, { dns, web });
  const rows = Object.fromEntries(report.sections[0].rows.map((r) => [r.host, r.state.text]));
  assert.deepEqual(rows, { 'dangling.sd1.test': 'Dangling CNAME', 'ok.sd1.test': 'Resolves', 'v6.sd1.test': 'Resolves' });
  assert.deepEqual(report.findings.map((f) => [f.severity, f.title]), [['medium', 'Dangling CNAME: dangling.sd1.test']]);
  assert.equal(report.status, 'warn');
});

test('subdomain-checker: Cert Spotter pages are followed and a cut-off list is disclosed', async () => {
  const link = (after) => ({ link: `<${CS('sd2.test', after)}>; rel="next"; results="true"` });
  const web = {
    [CS('sd2.test')]: json([{ dns_names: ['a.sd2.test'] }], link('1')),
    [CS('sd2.test', '1')]: json([{ dns_names: ['b.sd2.test'] }], link('2')),
    [CS('sd2.test', '2')]: json([{ dns_names: ['c.sd2.test'] }], link('3')),
  };
  const { report } = await run('subdomain-checker', { domain: 'sd2.test' }, { dns: {}, web });
  assert.deepEqual(report.sections[0].rows.map((r) => r.host), ['a.sd2.test', 'b.sd2.test', 'c.sd2.test']);
  assert.match(report.providers[0].note, /first 3 page\(s\) of results only/);
  assert.ok(report.notes.some((n) => /Only 3 page\(s\) were read/.test(n)));
  const done = { [CS('sd3.test')]: json([{ dns_names: ['a.sd3.test'] }], { link: `<${CS('sd3.test', '1')}>; rel="next"; results="true"` }), [CS('sd3.test', '1')]: json([{ dns_names: ['b.sd3.test'] }], { link: `<${CS('sd3.test', '2')}>; rel="next"; results="false"` }) };
  const full = (await run('subdomain-checker', { domain: 'sd3.test' }, { dns: {}, web: done })).report;
  assert.deepEqual(full.sections[0].rows.map((r) => r.host), ['a.sd3.test', 'b.sd3.test']);
  assert.equal(full.providers[0].note, 'Certificate Transparency logs');
  assert.equal(nextCertspotterPage('<https://evil.test/v1/issuances?after=1>; rel="next"; results="true"'), null);
});

/* ---- domain expiry ---- */
const BOOT = { services: [[['com'], ['https://rdap.verisign.com/com/v1/']]], publication: 'test' };
const rdapJson = (name, expiration) => ({ ldhName: name.toUpperCase(), status: ['client transfer prohibited'], events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }, { eventAction: 'expiration', eventDate: expiration }], nameservers: [] });
const rdapWeb = (known) => ({
  'https://data.iana.org/rdap/dns.json': json(BOOT),
  ...Object.fromEntries(Object.entries(known).map(([name, v]) => [`https://rdap.verisign.com/com/v1/domain/${name}`, v === 404 ? { status: 404 } : json(v)])),
});
const rdapDns = { 'rdap.verisign.com': { A: [PUB] } };

test('lookupDomain: a 404 is retried with one label removed while more than two labels remain, and the queried name is reported', async () => {
  const f = netFake({ dns: rdapDns, web: rdapWeb({ 'www.rd1.com': 404, 'rd1.com': rdapJson('rd1.com', '2099-01-01T00:00:00Z') }) });
  const r = await lookupDomain('www.rd1.com', { fetchFn: f, resolver: async () => ({ addresses: [PUB] }) });
  assert.equal(r.found, true);
  assert.equal(r.domain, 'www.rd1.com');
  assert.equal(r.queried, 'rd1.com');
  assert.deepEqual(r.tried, ['www.rd1.com', 'rd1.com']);
  const gone = netFake({ dns: rdapDns, web: rdapWeb({ 'a.b.rd2.com': 404, 'b.rd2.com': 404, 'rd2.com': 404 }) });
  const nf = await lookupDomain('a.b.rd2.com', { fetchFn: gone, resolver: async () => ({ addresses: [PUB] }) });
  assert.equal(nf.found, false);
  assert.deepEqual(nf.tried, ['a.b.rd2.com', 'b.rd2.com', 'rd2.com']);
  const exact = await lookupDomain('rd2.com', { fetchFn: gone, resolver: async () => ({ addresses: [PUB] }), reduce: false });
  assert.deepEqual(exact.tried, ['rd2.com']);
});

test('domain-expiry-checker: reports which name was queried for a subdomain', async () => {
  const web = rdapWeb({ 'www.rd3.com': 404, 'rd3.com': rdapJson('rd3.com', '2099-01-01T00:00:00Z') });
  const { report } = await run('domain-expiry-checker', { domain: 'www.rd3.com' }, { dns: rdapDns, web });
  assert.ok(report.headline.startsWith('www.rd3.com expires on'), report.headline);
  assert.match(report.headline, /, according to the record for rd3\.com\.$/);
  assert.deepEqual(titles(report), ['Registry data is for rd3.com']);
  assert.equal(report.sections[0].rows[0][1], 'rd3.com');
});

test('domain-expiry-checker: a redacted or non-date expiry is "not published", not "null days"', async () => {
  const { report } = await run('domain-expiry-checker', { domain: 'rd4.com' }, { dns: rdapDns, web: rdapWeb({ 'rd4.com': rdapJson('rd4.com', 'REDACTED') }) });
  assert.equal(report.headline, 'rd4.com is registered; the expiration date is not published (the registry returned "REDACTED").');
  assert.deepEqual(report.findings.map((f) => [f.severity, f.title]), [['info', 'Expiration date not published']]);
  assert.equal(report.status, 'pass');
  assert.ok(!JSON.stringify(report).includes('null'));
});

test('domain-expiry-checker: a registry that publishes no statuses is not reported as "no transfer lock", and a zone-less date is UTC', async () => {
  const j = rdapJson('rd5.com', '2099-01-01T00:00:00');
  j.status = [];
  const { report } = await run('domain-expiry-checker', { domain: 'rd5.com' }, { dns: rdapDns, web: rdapWeb({ 'rd5.com': j }) });
  assert.deepEqual(titles(report), ['No domain status published']);
  assert.match(report.headline, /^rd5\.com expires on /);
});

/* ---- IP reputation ---- */
const torList = (extra = []) => [...Array.from({ length: 150 }, (_, i) => `198.51.${100 + (i >> 8)}.${i & 255}`).map((x) => x.replace(/^198\.51\./, '185.220.')), ...extra].join('\n');
const ABUSE = (ip) => `https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}&maxAgeInDays=90`;
const TOR = 'https://check.torproject.org/torbulkexitlist';
const text = (body) => ({ status: 200, headers: { 'content-type': 'text/plain' }, body });

test('ip-reputation: a malformed AbuseIPDB 200 is unavailable, not "0% confidence"', async () => {
  const web = { [ABUSE('8.8.4.4')]: json({}), [TOR]: text(torList()) };
  const { report } = await run('ip-reputation-checker', { ip: '8.8.4.4' }, { dns: {}, web }, { env: { ABUSEIPDB_API_KEY: 'k' } });
  assert.ok(!report.sections[0].rows.some((r) => r.source === 'AbuseIPDB'));
  assert.ok(report.unavailable.some((u) => u.what === 'AbuseIPDB' && u.reason === 'AbuseIPDB answered with an unexpected format.'));
  assert.ok(!JSON.stringify(report).includes('0% confidence'));
});

test('ip-reputation: an HTML page instead of the Tor list is unavailable, and a valid list is matched by value', async () => {
  const bad = (await run('ip-reputation-checker', { ip: '8.8.4.5' }, { dns: {}, web: { [TOR]: text('<html>Just a moment...</html>') } })).report;
  assert.ok(bad.unavailable.some((u) => u.what === 'Tor exit list' && /expected format/.test(u.reason)));
  assert.ok(!bad.sections[0].rows.some((r) => r.source === 'Tor Project exit list'));
  const web = { [TOR]: text(torList(['2.2.2.2'])) };
  const mapped = (await run('ip-reputation-checker', { ip: '::ffff:2.2.2.2' }, { dns: {}, web })).report;
  assert.equal(mapped.target, '2.2.2.2');
  assert.ok(mapped.findings.some((f) => f.title === 'Address is a Tor exit node'));
  const v6 = (await run('ip-reputation-checker', { ip: '2606:4700:4700::1111' }, { dns: {}, web })).report;
  assert.ok(v6.unavailable.some((u) => u.what === 'Tor exit list' && /IPv4 addresses only/.test(u.reason)));
  assert.ok(!v6.sections[0].rows.some((r) => r.source === 'Tor Project exit list'));
});

test('ip-reputation: blocklist.de reports without attacks give a finding, not a silent red cell', async () => {
  const web = { [TOR]: text(torList()), 'https://api.blocklist.de/api.php?ip=8.8.4.6&start=1': text('attacks: 0<br />reports: 3') };
  const { report } = await run('ip-reputation-checker', { ip: '8.8.4.6' }, { dns: {}, web });
  assert.equal(report.sections[0].rows.find((r) => r.source === 'blocklist.de').result.text, 'Reports only');
  assert.deepEqual(report.findings.map((f) => f.title), ['blocklist.de has 3 report(s)']);
});

/* ---- reverse IP ---- */
test('reverse-ip-lookup: a provider "error ..." body is unavailable, never "no domains found"', async () => {
  const url = 'https://api.hackertarget.com/reverseiplookup/?q=8.8.4.7';
  const err = (await run('reverse-ip-lookup', { target: '8.8.4.7' }, { dns: {}, web: { [url]: text('error check your search parameter') } })).report;
  assert.equal(err.headline, 'The reverse IP provider could not answer: The provider answered: error check your search parameter');
  assert.equal(err.status, 'fail');
  const none = (await run('reverse-ip-lookup', { target: '8.8.4.8' }, { dns: {}, web: { 'https://api.hackertarget.com/reverseiplookup/?q=8.8.4.8': text('No records found') } })).report;
  assert.equal(none.headline, 'No domain names were found for 8.8.4.8 in this dataset.');
});

/* ---- MX, CAA, ASN, geo, TXT, propagation, port ---- */
test('mx-lookup: an AAAA-only domain has an implicit MX, and a null MX mixed with others is invalid', async () => {
  const v6 = (await run('mx-lookup', { domain: 'mx5.test' }, { dns: { 'mx5.test': { AAAA: ['2606:4700:4700::1111'] } } })).report;
  assert.deepEqual(v6.findings.map((f) => [f.severity, f.evidence]), [['medium', 'Mail is delivered to the A or AAAA record (implicit MX), which is fragile and unusual.']]);
  const mixed = (await run('mx-lookup', { domain: 'mx6.test' }, { dns: { 'mx6.test': { MX: ['0 .', '10 mail.mx6.test.'] }, 'mail.mx6.test': { A: [PUB] } } })).report;
  assert.equal(mixed.findings[0].title, 'Null MX is mixed with other MX records');
  assert.equal(mixed.findings[0].severity, 'high');
  assert.deepEqual(mixed.sections[0].rows.map((r) => r.host), ['mail.mx6.test']);
});

test('caa-checker: unparsable records and issuewild-only sets are reported, not "No CAA"', async () => {
  const raw = (await run('caa-checker', { domain: 'caa8.test' }, { dns: { 'caa8.test': { CAA: ['\\# 22 00 05 69 73 73 75 65'] } } })).report;
  assert.ok(!titles(raw).includes('No CAA records'));
  assert.ok(titles(raw).includes('1 CAA record could not be parsed'));
  const wild = (await run('caa-checker', { domain: 'caa9.test' }, { dns: { 'caa9.test': { CAA: ['0 issuewild ";"'] } } })).report;
  assert.ok(titles(wild).includes('Only issuewild is set: ordinary certificates are not restricted'));
  assert.ok(titles(wild).includes('Wildcard issuance forbidden by issuewild ";"'));
  assert.equal(wild.headline, '1 CAA record at caa9.test: no issue property (ordinary certificates are not restricted); wildcards: forbidden.');
});

test('asn-lookup: reserved ASNs are labelled and an IPv4-mapped IPv6 address is looked up as IPv4', async () => {
  assert.equal(asnNote(0), 'AS0 is reserved and means "no origin" (RFC 7607).');
  assert.match(asnNote(23456), /AS_TRANS/);
  assert.match(asnNote(64496), /documentation/);
  assert.match(asnNote(64512), /private-use/);
  assert.equal(asnNote(13335), null);
  const log = [];
  await run('asn-lookup', { query: '::ffff:1.2.3.4' }, { dns: {}, log });
  assert.ok(log.some((l) => l.includes('name=4.3.2.1.origin.asn.cymru.com&')), log.filter((l) => /cymru/.test(l)).join('\n'));
  assert.ok(!log.some((l) => /origin6/.test(l)));
});

test('ip-geolocation: an ipapi.co "RateLimited" error is labelled rate limited', async () => {
  const web = { 'https://ipwho.is/8.8.4.9': json({ success: false, message: 'Too many requests' }), 'https://ipapi.co/8.8.4.9/json/': json({ error: true, reason: 'RateLimited' }) };
  const ctx = { fetchFn: netFake({ web }), budget: { remaining: 40 }, signal: undefined };
  const g = await geolocate('8.8.4.9', ctx);
  assert.deepEqual(g.attempts.map((a) => [a.name, a.status]), [['ipwho.is', 'rate limited'], ['ipapi.co', 'rate limited'], ['ipinfo.io', 'unavailable']]);
  const low = await geolocate('8.8.4.9', { ...ctx, budget: { remaining: 2 } });
  assert.deepEqual(low.attempts.map((a) => [a.name, a.status]), [['ipwho.is', 'rate limited'], ['ipapi.co', 'skipped'], ['ipinfo.io', 'skipped']]);
});

test('TXT records: \\DDD escapes are decimal bytes and an empty string stays empty', () => {
  assert.equal(parseRecord('TXT', '"a\\010x"').value, 'a\nx');
  assert.equal(parseRecord('TXT', '"b\\"c" "d"').value, 'b"cd');
  assert.equal(parseRecord('TXT', '""').value, '');
  assert.equal(parseRecord('TXT', '"\\195\\169"').value, 'é');
  assert.equal(parseRecord('TXT', 'plain').value, 'plain');
});

test('propagation: one answering resolver is not "consistent", and a tie has no majority', async () => {
  const answer = (ip) => Response.json({ Status: 0, Answer: [{ name: 'p.test.', type: 1, TTL: 60, data: ip }] });
  const only = await propagate({ name: 'p.test', type: 'A', providers: ['cloudflare', 'google'], fetchFn: async (u) => (/cloudflare/.test(u) ? answer('1.1.1.1') : new Response('x', { status: 500 })) });
  assert.equal(only.summary.answered, 1);
  assert.equal(only.summary.consistent, false);
  const tie = await propagate({ name: 'p.test', type: 'A', providers: ['cloudflare', 'google'], fetchFn: async (u) => answer(/cloudflare/.test(u) ? '1.1.1.1' : '2.2.2.2') });
  assert.equal(tie.summary.tie, true);
  assert.deepEqual(tie.rows.map((r) => r.comparison), ['differs', 'differs']);
  const agree = await propagate({ name: 'p.test', type: 'A', providers: ['cloudflare', 'google'], fetchFn: async () => answer('1.1.1.1') });
  assert.equal(agree.summary.consistent, true);
});

test('port-availability-checker: connect() gets a bare IPv6 literal', async () => {
  const seen = [];
  const connect = (addr) => { seen.push(addr); return { opened: Promise.resolve({}), close: async () => {} }; };
  const { report } = await runCheck('port-availability-checker', { host: '[2606:4700:4700::1111]', port: '443', confirm: 'true' }, { baseFetch: netFake({}), connect });
  assert.deepEqual(seen, [{ hostname: '2606:4700:4700::1111', port: 443 }]);
  assert.match(report.headline, /is OPEN/);
});

test('ipv6-compatibility-checker: a TLS alert or close is described, not called "TLS 1.2 refused"', async () => {
  const dns = { 'v6c.test': { A: [PUB], AAAA: ['2606:4700:4700::1111'] } };
  const connect = fakeConnect(() => null);
  const { report } = await runCheck('ipv6-compatibility-checker', { domain: 'v6c.test' }, { baseFetch: netFake({ dns }), connect });
  const row = report.sections[0].rows.find((r) => /HTTPS over IPv6/.test(r.component));
  assert.equal(row.state.text, 'Reachable; server closed the connection before a TLS handshake completed');
});

test('providers: a request that carries a Key header never follows redirects', async () => {
  const seen = [];
  const web = { 'https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.4.10&maxAgeInDays=90': ({ init }) => { seen.push(init.redirect); return json({ data: { abuseConfidenceScore: 0, totalReports: 0 } }); } };
  await run('ip-reputation-checker', { ip: '8.8.4.10' }, { dns: {}, web }, { env: { ABUSEIPDB_API_KEY: 'k' } });
  assert.deepEqual(seen, ['manual']);
});
