// Offline tests for the checker handlers: a deterministic fake internet stands in for DNS, websites and providers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck } from '../helpers/run-check.js';
import { fakeInternet, page } from '../helpers/fake-internet.js';
import { requireSecret } from '../../src/providers/provider.js';
import { onCheckRequest } from '../../src/server/check-endpoint.js';

const PUBLIC_IP = '93.184.216.34';
const site = (name, extra = {}) => ({ [name]: { A: [PUBLIC_IP], ...extra } });
const titles = (r) => r.findings.map((f) => f.title);

test('redirect-checker follows hops, types them and flags downgrade and long chains', async () => {
  const web = {
    'http://r1.test/': { status: 301, headers: { location: 'https://r1.test/a' } },
    'https://r1.test/a': { status: 302, headers: { location: 'https://r1.test/b' } },
    'https://r1.test/b': { status: 302, headers: { location: 'http://r1.test/end' } },
    'http://r1.test/end': page('<title>x</title>'),
  };
  const { report } = await runCheck('redirect-checker', { url: 'http://r1.test/' }, { baseFetch: fakeInternet({ dns: site('r1.test'), web }) });
  assert.match(report.headline, /^3 redirects/);
  assert.ok(titles(report).includes('Redirect downgrades HTTPS to HTTP') || titles(report).some((t) => /3 redirects/.test(t)));
  assert.ok(titles(report).includes('Temporary redirects in the chain'));
  const table = report.sections[0].rows;
  assert.deepEqual(table.map((r) => r.status.text), [301, 302, 302, 200].map(String));
});

test('redirect-checker reports a loop instead of hanging', async () => {
  const web = { 'https://loop.test/': { status: 301, headers: { location: 'https://loop.test/b' } }, 'https://loop.test/b': { status: 301, headers: { location: 'https://loop.test/' } } };
  const { report } = await runCheck('redirect-checker', { url: 'https://loop.test/' }, { baseFetch: fakeInternet({ dns: site('loop.test'), web }) });
  assert.equal(report.status, 'fail');
  assert.ok(titles(report).includes('Redirect loop'));
});

test('private and self targets are refused by the SSRF guard inside handlers', async () => {
  await assert.rejects(runCheck('redirect-checker', { url: 'http://127.0.0.1/' }, { baseFetch: fakeInternet() }), (e) => /private|loopback|blocked|not allowed|invalid/i.test(e.message));
  await assert.rejects(runCheck('cache-checker', { url: 'https://checker.itisuniqueofficial.com/' }, { baseFetch: fakeInternet({ dns: site('checker.itisuniqueofficial.com') }) }), (e) => e.code === 'URL_BLOCKED');
  const net = fakeInternet({ dns: { 'evil.test': { A: ['10.0.0.5'] } } });
  await assert.rejects(runCheck('cache-checker', { url: 'https://evil.test/' }, { baseFetch: net }), (e) => e.code === 'URL_BLOCKED');
  assert.ok(!net.requests.some((r) => new URL(r.url).hostname === 'evil.test'), 'no request reached the private address');
});

test('broken-link-checker reports 404s, skips non-http links and reports unjudgeable ones separately', async () => {
  const html = '<a href="/ok">ok</a><a href="/gone">gone</a><a href="https://bl-ext.test/x">ext</a><a href="mailto:a@b.c">m</a><a href="#top">t</a><a href="/blocked">b</a>';
  const web = { 'https://bl.test/': page(html), 'HEAD https://bl.test/ok': { status: 200 }, 'HEAD https://bl.test/gone': { status: 404 }, 'HEAD https://bl-ext.test/x': { status: 301, headers: { location: 'https://bl-ext.test/y' } }, 'HEAD https://bl.test/blocked': { status: 403 }, 'GET https://bl.test/blocked': { status: 403 } };
  const { report } = await runCheck('broken-link-checker', { url: 'https://bl.test/' }, { baseFetch: fakeInternet({ dns: { ...site('bl.test'), ...site('bl-ext.test') }, web }) });
  assert.match(report.headline, /4 of 4 unique link\(s\) checked: 1 broken, 1 not judgeable/);
  assert.ok(titles(report).includes('HTTP 404: https://bl.test/gone'));
  assert.ok(report.findings.some((f) => /refused automated checks/.test(f.title)));
  assert.equal(report.status, 'fail');
});

test('exposed-files-checker never returns file contents and ignores soft 404s', async () => {
  const SECRET = 'DB_PASSWORD=hunter2-very-secret';
  const web = {
    'https://ex1.test/.env': { status: 200, headers: { 'content-type': 'text/plain' }, body: `APP_ENV=prod\n${SECRET}\n` },
    'https://ex1.test/.git/HEAD': { status: 200, headers: { 'content-type': 'text/html' }, body: '<html>SPA shell</html>' },
  };
  const net = fakeInternet({ dns: site('ex1.test'), web: new Proxy(web, { get: (t, k) => (k in t ? t[k] : /^https:\/\/ex1\.test\//.test(String(k)) ? { status: 404 } : undefined) }) });
  const { report } = await runCheck('exposed-files-checker', { url: 'https://ex1.test/', confirm: 'true' }, { baseFetch: net });
  const dump = JSON.stringify(report);
  assert.ok(!dump.includes('hunter2') && !dump.includes('APP_ENV=prod'), 'file content must never be part of the report');
  assert.ok(report.findings.some((f) => f.severity === 'critical' && /Environment file/.test(f.title)));
  assert.ok(!report.findings.some((f) => /Git HEAD/.test(f.title)), 'a 200 HTML page without the signature is not a finding');
  assert.ok(net.requests.filter((r) => r.url.startsWith('https://ex1.test/')).every((r) => r.method === 'GET' && r.headers.range === 'bytes=0-511' || /probe$/.test(r.url)));
  // only fixed paths are requested
  const paths = new Set(net.requests.filter((r) => r.url.startsWith('https://ex1.test/')).map((r) => new URL(r.url).pathname));
  assert.ok(paths.has('/.env') && paths.has('/.git/config'));
});

test('exposed-files-checker needs the authorization confirmation', async () => {
  await assert.rejects(runCheck('exposed-files-checker', { url: 'https://ex2.test/' }, { baseFetch: fakeInternet() }), /must be confirmed/);
});

test('spf-checker counts lookups through includes and flags permanent errors', async () => {
  const dns = {
    'spf1.test': { TXT: ['v=spf1 include:a.spf1.test include:gone.spf1.test mx -all'] },
    'a.spf1.test': { TXT: ['v=spf1 include:b.spf1.test ip4:1.2.3.4 ~all'] },
    'b.spf1.test': { TXT: ['v=spf1 a -all'] },
    'gone.spf1.test': { TXT: ['hello'] },
  };
  const { report } = await runCheck('spf-checker', { domain: 'spf1.test' }, { baseFetch: fakeInternet({ dns }) });
  assert.match(report.headline, /5 of 10 DNS lookups/);
  assert.ok(titles(report).includes('Include has no SPF record: gone.spf1.test'));
  assert.equal(report.status, 'fail');
});

test('spf-checker: two records and +all are critical', async () => {
  const dns = { 'spf2.test': { TXT: ['v=spf1 +all', 'v=spf1 -all'] } };
  const { report } = await runCheck('spf-checker', { domain: 'spf2.test' }, { baseFetch: fakeInternet({ dns }) });
  assert.ok(report.findings.some((f) => f.severity === 'critical' && /2 SPF records/.test(f.title)));
  assert.ok(report.findings.some((f) => f.severity === 'critical' && /\+all/.test(f.title)));
});

test('dmarc-checker finds the record on the parent domain and judges p=none', async () => {
  const dns = { '_dmarc.dm.test': { TXT: ['v=DMARC1; p=none; rua=mailto:r@dm.test'] }, 'sub.dm.test': { A: [PUBLIC_IP] } };
  const { report } = await runCheck('dmarc-checker', { domain: 'sub.dm.test' }, { baseFetch: fakeInternet({ dns }) });
  assert.match(report.headline, /p=none \(inherited from dm\.test\)/);
  assert.ok(titles(report).includes('Policy is p=none (monitoring only)'));
  const none = await runCheck('dmarc-checker', { domain: 'nodmarc.test' }, { baseFetch: fakeInternet({ dns: { 'nodmarc.test': { A: [PUBLIC_IP] } } }) });
  assert.equal(none.report.findings[0].title, 'No DMARC record');
});

test('hsts-checker states when the preload provider is unavailable instead of guessing', async () => {
  const web = { 'https://hs.test/': page('x', { 'strict-transport-security': 'max-age=100' }), 'http://hs.test/': { status: 301, headers: { location: 'https://hs.test/' } } };
  const { report } = await runCheck('hsts-checker', { url: 'https://hs.test/' }, { baseFetch: fakeInternet({ dns: site('hs.test'), web }) });
  assert.ok(report.unavailable.some((u) => /preload/i.test(u.what)), 'provider failure is reported');
  assert.ok(titles(report).some((t) => /max-age is 100 seconds/.test(t)));
  assert.ok(!JSON.stringify(report).includes('Preloaded'));
});

test('ip-reputation-checker: refused DNSBLs are unavailable, listings are reported, missing key is disclosed', async () => {
  const ip = '185.199.108.153';
  const rev = '153.108.199.185';
  const dns = { [`${rev}.bl.spamcop.net`]: { A: ['127.0.0.2'] }, [`${rev}.dnsbl-1.uceprotect.net`]: { A: ['127.255.255.254'] } };
  const web = { 'https://check.torproject.org/torbulkexitlist': { body: '1.1.1.1\n' }, [`https://api.blocklist.de/api.php?ip=${ip}&start=1`]: { body: 'attacks: 0<br />reports: 0<br />' } };
  const { report } = await runCheck('ip-reputation-checker', { ip }, { baseFetch: fakeInternet({ dns, web }) });
  assert.ok(report.findings.some((f) => /Listed on SpamCop/.test(f.title)));
  const rows = report.sections[0].rows;
  assert.equal(rows.find((r) => r.source === 'SpamCop').result.text, 'Listed');
  assert.equal(rows.find((r) => r.source === 'UCEPROTECT Level 1').result.text, 'Unavailable', 'a refusal code is never "clean"');
  assert.ok(report.unavailable.some((u) => u.what === 'AbuseIPDB' && /not configured/i.test(u.reason)));
  assert.ok(report.unavailable.some((u) => /Spamhaus/.test(u.what)));
});

test('requireSecret refuses honestly', () => {
  assert.throws(() => requireSecret({}, 'ABUSEIPDB_API_KEY', 'AbuseIPDB'), (e) => e.code === 'PROVIDER_NOT_CONFIGURED' && e.status === 503 && /not configured/.test(e.message));
  assert.equal(requireSecret({ K: 'v' }, 'K', 'x'), 'v');
});

test('port-availability-checker classifies outcomes from the socket and requires confirmation', async () => {
  const dns = site('p1.test');
  const mk = (opened) => () => ({ opened, close: async () => {} });
  const run = (connect, port = '22') => runCheck('port-availability-checker', { host: 'p1.test', port, confirm: 'true' }, { baseFetch: fakeInternet({ dns }), connect });
  assert.match((await run(mk(Promise.resolve()))).report.headline, /is OPEN/);
  assert.match((await run(mk(Promise.reject(new Error('Connection refused'))))).report.headline, /CLOSED/);
  assert.match((await run(mk(Promise.reject(new Error('proxy request failed, cannot connect to the specified address'))))).report.headline, /platform blocks/);
  assert.match((await run(mk(new Promise(() => {})), '80')).report.headline, /did not answer within 5 seconds/);
  assert.match((await run(mk(Promise.resolve()), '25')).report.headline, /Port 25 cannot be tested/);
  await assert.rejects(runCheck('port-availability-checker', { host: 'p1.test', port: '22' }, { baseFetch: fakeInternet({ dns }) }), /must be confirmed/);
  await assert.rejects(runCheck('port-availability-checker', { host: 'p1.test', port: '9999', confirm: 'true' }, { baseFetch: fakeInternet({ dns }) }), /must be one of/);
});

test('port-availability-checker refuses private hosts', async () => {
  const connect = () => { throw new Error('must not connect'); };
  await assert.rejects(runCheck('port-availability-checker', { host: '10.1.2.3', port: '22', confirm: 'true' }, { baseFetch: fakeInternet(), connect }));
});

test('the check endpoint wraps reports, validates input and hides unknown or client tools', async () => {
  const call = async (id, query, env = {}) => onCheckRequest({ request: new Request(`https://checker.itisuniqueofficial.com/api/check/${id}?${query}`, { headers: { 'cf-connecting-ip': `10.9.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` } }), env, params: { id }, waitUntil() {} });
  const unknown = await call('nope', '');
  assert.equal(unknown.status, 404);
  assert.equal((await unknown.json()).error.code, 'UNKNOWN_TOOL');
  assert.equal((await call('word-counter', 'text=a')).status, 404, 'client tools have no server route');
  const bad = await call('ttfb-checker', 'url=ftp://x.test');
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).error.code, 'INVALID_INPUT');
  assert.equal(bad.headers.get('access-control-allow-origin'), null);
  assert.equal(bad.headers.get('x-robots-tag'), 'noindex');
});
