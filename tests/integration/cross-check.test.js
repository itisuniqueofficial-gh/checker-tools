// Live cross-checks: each tool's answer is compared with the same fact obtained independently of this code base (Node's
// system resolver, Node's own fetch and TLS stack, the registry's RDAP server). These verify correctness, not only shape.
import test from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import { runCheck } from '../helpers/run-check.js';
import { reportToText } from '../../src/core/report.js';

const textOf = async (id, input) => {
  const { report } = await runCheck(id, input);
  return { report, text: reportToText(report).toLowerCase() };
};

test('mx-lookup lists the same exchanges as the system resolver', { timeout: 60000 }, async () => {
  const expected = (await dns.resolveMx('github.com')).map((m) => m.exchange.toLowerCase());
  const { text } = await textOf('mx-lookup', { domain: 'github.com' });
  for (const host of expected) assert.ok(text.includes(host), `missing MX ${host}`);
});

test('caa-checker lists the same issuers as the system resolver', { timeout: 60000 }, async () => {
  const records = await dns.resolveCaa('github.com');
  const issuers = records.map((r) => (r.issue || r.issuewild || '').toLowerCase().split(';')[0].trim()).filter(Boolean);
  assert.ok(issuers.length, 'github.com publishes CAA');
  const { text } = await textOf('caa-checker', { domain: 'github.com' });
  for (const i of issuers) assert.ok(text.includes(i), `missing CAA issuer ${i}`);
});

test('dmarc-checker reports the policy published in DNS', { timeout: 60000 }, async () => {
  const record = (await dns.resolveTxt('_dmarc.github.com')).map((c) => c.join('')).find((r) => /^v=dmarc1/i.test(r));
  const policy = /\bp=(\w+)/i.exec(record)[1].toLowerCase();
  const { report, text } = await textOf('dmarc-checker', { domain: 'github.com' });
  assert.ok(text.includes(policy), `policy ${policy} not shown: ${report.headline}`);
});

test('spf-checker reads the same SPF record as the system resolver', { timeout: 60000 }, async () => {
  const record = (await dns.resolveTxt('github.com')).map((c) => c.join('')).find((r) => /^v=spf1/i.test(r));
  const firstInclude = /include:(\S+)/i.exec(record)?.[1]?.toLowerCase();
  const { text } = await textOf('spf-checker', { domain: 'github.com' });
  assert.ok(text.includes('v=spf1'));
  if (firstInclude) assert.ok(text.includes(firstInclude), `include ${firstInclude} not shown`);
});

test('reverse-dns-checker returns the PTR the system resolver returns', { timeout: 60000 }, async () => {
  const names = (await dns.reverse('8.8.8.8')).map((n) => n.toLowerCase().replace(/\.$/, ''));
  const { text } = await textOf('reverse-dns-checker', { ip: '8.8.8.8' });
  for (const n of names) assert.ok(text.includes(n), `missing PTR ${n}`);
});

test('domain-expiry-checker matches the registry RDAP expiration date', { timeout: 60000 }, async () => {
  const res = await fetch('https://rdap.verisign.com/com/v1/domain/example.com', { headers: { accept: 'application/rdap+json' } });
  const body = await res.json();
  const exp = body.events.find((e) => e.eventAction === 'expiration').eventDate.slice(0, 10);
  const { text } = await textOf('domain-expiry-checker', { domain: 'example.com' });
  assert.ok(text.includes(exp), `expiry ${exp} not shown`);
});

test('website-response-checker reports the status Node fetch receives', { timeout: 60000 }, async () => {
  const res = await fetch('https://example.org', { redirect: 'follow' });
  await res.body?.cancel();
  const { report } = await textOf('website-response-checker', { url: 'https://example.org' });
  assert.match(report.headline, new RegExp(`^HTTP ${res.status}\\b`));
});

test('redirect-checker reports the Location header Node fetch receives', { timeout: 60000 }, async () => {
  const res = await fetch('http://github.com/', { redirect: 'manual' });
  const location = res.headers.get('location');
  assert.ok(location, 'github.com redirects http to https');
  const { text } = await textOf('redirect-checker', { url: 'http://github.com' });
  assert.ok(text.includes(location.toLowerCase()), `location ${location} not shown`);
  assert.ok(text.includes(String(res.status)));
});

test('http-security-headers-checker shows the HSTS value Node fetch receives', { timeout: 60000 }, async () => {
  const res = await fetch('https://github.com/', { redirect: 'manual' });
  await res.body?.cancel();
  const hsts = res.headers.get('strict-transport-security');
  assert.ok(hsts);
  const { text } = await textOf('http-security-headers-checker', { url: 'https://github.com' });
  assert.ok(text.includes(hsts.toLowerCase().split(';')[0].trim()), `HSTS ${hsts} not shown`);
});

test('tls-version-checker agrees with Node TLS on TLS 1.2 and 1.3 support', { timeout: 60000 }, async () => {
  const supports = (version) => new Promise((resolve) => {
    const s = tls.connect({ host: 'github.com', port: 443, servername: 'github.com', minVersion: version, maxVersion: version }, () => { s.end(); resolve(true); });
    s.on('error', () => resolve(false));
    s.setTimeout(8000, () => { s.destroy(); resolve(false); });
  });
  const [v12, v13] = [await supports('TLSv1.2'), await supports('TLSv1.3')];
  const { report } = await runCheck('tls-version-checker', { host: 'github.com', port: '443' });
  const rows = report.sections.flatMap((s) => s.rows || []);
  const row = (label) => rows.find((r) => Object.values(r).some((v) => (typeof v === 'object' ? v?.text : v) === label));
  const state = (label) => JSON.stringify(row(label) ?? {}).toLowerCase();
  assert.ok(row('TLS 1.2') && row('TLS 1.3'), `rows: ${JSON.stringify(rows).slice(0, 300)}`);
  assert.equal(/supported/.test(state('TLS 1.2')) && !/not supported/.test(state('TLS 1.2')), v12, state('TLS 1.2'));
  assert.equal(/supported/.test(state('TLS 1.3')) && !/not supported/.test(state('TLS 1.3')), v13, state('TLS 1.3'));
});
