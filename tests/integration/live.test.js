// Live tests against real public services. They need internet access and can
// fail when a third-party provider is down; failures are reported, never masked.
import test from 'node:test';
import assert from 'node:assert/strict';
import { onRequest as dns } from '../../functions/api/dns.js';
import { onRequest as rdap } from '../../functions/api/rdap.js';
import { onRequest as headers } from '../../functions/api/headers.js';
import { onRequest as status } from '../../functions/api/status.js';
import { onRequest as ip } from '../../functions/api/ip.js';
import { onRequest as ns } from '../../functions/api/nameservers.js';
import { onRequest as cname } from '../../functions/api/cname.js';
import { onRequest as prop } from '../../functions/api/propagation.js';
import { inspectCertificate } from '../../src/services/tls-service.js';
import { nodeConnect } from '../helpers/node-socket.js';
import { resetRateLimits } from '../../src/core/response.js';

// Third-party services are occasionally slow. Retry once, then fail with the real error.
const retry = async (fn, attempts = 3) => {
  for (let i = 1; ; i++) {
    try {
      return await fn();
    } catch (err) {
      if (i >= attempts) throw err;
    }
  }
};

const call = async (handler, path) => {
  resetRateLimits();
  const res = await handler({ request: new Request(`https://checker.test${path}`) });
  return { status: res.status, body: await res.json(), headers: res.headers };
};

test('DNS: real multi-type lookup with TTLs', async () => {
  const { status: s, body } = await call(dns, '/api/dns?name=cloudflare.com&type=A,AAAA,MX,NS,TXT,SOA,CAA,DNSKEY,DS,HTTPS');
  assert.equal(s, 200);
  const by = Object.fromEntries(body.results.map((r) => [r.type, r]));
  for (const t of ['A', 'MX', 'NS', 'SOA', 'CAA', 'DNSKEY', 'DS']) {
    assert.equal(by[t].status, 'NOERROR', t);
    assert.ok(by[t].answers.length > 0, `${t} has answers`);
    assert.ok(Number.isInteger(by[t].answers[0].ttl), `${t} ttl`);
  }
  assert.ok(by.MX.answers[0].priority >= 0);
});

test('DNS: NXDOMAIN, and PTR from an IP', async () => {
  const nx = await call(dns, '/api/dns?name=this-name-does-not-exist-9f3a1c.com&type=A');
  assert.equal(nx.body.results[0].status, 'NXDOMAIN');
  const ptr = await call(dns, '/api/dns?name=8.8.8.8&type=PTR');
  assert.equal(ptr.body.results[0].answers[0].value, 'dns.google');
});

test('DNS: each resolver provider answers', async () => {
  for (const p of ['cloudflare', 'google', 'adguard', 'nextdns', 'dnssb']) {
    const r = await call(dns, `/api/dns?name=example.com&type=A&provider=${p}`);
    assert.equal(r.body.results[0].status, 'NOERROR', p);
    assert.ok(r.body.results[0].answers.length > 0, p);
  }
});

test('RDAP: .com goes to Verisign then the registrar; .org to PIR', async () => {
  const com = await call(rdap, '/api/rdap?name=itisuniqueofficial.com');
  assert.equal(com.body.found, true);
  assert.match(com.body.sources.registry.url, /rdap\.verisign\.com/);
  assert.ok(com.body.merged.expiration);
  assert.ok(com.body.merged.nameservers.length >= 2);
  const org = await call(rdap, '/api/rdap?name=example.org');
  assert.match(org.body.sources.registry.url, /publicinterestregistry\.org/);
  assert.notEqual(org.body.sources.registry.url, com.body.sources.registry.url);
});

test('RDAP: unsupported TLD, unregistered domain, invalid input', async () => {
  assert.equal((await call(rdap, '/api/rdap?name=foo.notatldxyz')).body.error.code, 'UNSUPPORTED_TLD');
  assert.equal((await call(rdap, '/api/rdap?name=this-name-does-not-exist-9f3a1c.com')).body.found, false);
  assert.equal((await call(rdap, '/api/rdap?name=localhost')).status, 400);
});

test('HTTP: real headers and redirects', async () => {
  const h = await call(headers, '/api/headers?url=https://example.com');
  assert.equal(h.body.status, 200);
  assert.ok(h.body.headers.some(([k]) => k === 'content-type'));
  const r = await call(status, '/api/status?url=http://github.com');
  assert.equal(r.body.redirectCount, 1);
  assert.equal(r.body.finalUrl, 'https://github.com/');
  const e = await call(status, '/api/status?url=https://httpbin.org/status/503');
  assert.ok([503, 502, 504].includes(e.body.status) || e.body.error, 'HTTP error is reported');
});

test('HTTP: failures are classified', async () => {
  await retry(async () => assert.equal((await call(status, '/api/status?url=https://expired.badssl.com/')).body.error.category, 'TLS'));
  assert.equal((await call(status, '/api/status?url=https://this-name-does-not-exist-9f3a1c.com/')).body.error.category, 'DNS');
});

test('HTTP: SSRF attempts are rejected by the API', async () => {
  for (const u of ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::1]/', 'http://[::ffff:a00:1]/', 'http://localhost:8788/', 'file:///etc/passwd']) {
    const r = await call(headers, `/api/headers?url=${encodeURIComponent(u)}`);
    assert.equal(r.status, 400, u);
    assert.equal(r.body.ok, false);
  }
  const self = await call(headers, '/api/headers?url=https://checker.test/');
  assert.equal(self.body.error.code, 'URL_BLOCKED');
});

test('IP: IPv4, IPv6, private', async () => {
  const v4 = await retry(async () => {
    const r = await call(ip, '/api/ip?ip=8.8.8.8');
    assert.equal(r.body.network.available, true, r.body.network.reason);
    return r;
  });
  assert.equal(v4.body.asn.asn, 15169);
  assert.equal(v4.body.reverseDns.hostnames[0], 'dns.google');
  const v6 = await call(ip, '/api/ip?ip=2606:4700:4700::1111');
  assert.equal(v6.body.version, 6);
  assert.equal(v6.body.asn.asn, 13335);
  const priv = await call(ip, '/api/ip?ip=192.168.1.1');
  assert.equal(priv.body.public, false);
  assert.equal(priv.body.asn, undefined);
  assert.equal((await call(ip, '/api/ip?ip=999.1.1.1')).status, 400);
});

test('Nameservers, CNAME, propagation', async () => {
  const n = await call(ns, '/api/nameservers?name=cloudflare.com');
  assert.ok(n.body.servers.length >= 2);
  assert.ok(n.body.servers[0].ipv4.length > 0);
  assert.equal(n.body.delegation.available, true);
  assert.equal(n.body.delegation.consistent, true);
  const c = await call(cname, '/api/cname?name=www.github.com');
  assert.equal(c.body.chain[0].target, 'github.com');
  const p = await call(prop, '/api/propagation?name=example.com&type=NS');
  assert.ok(p.body.summary.answered >= 3);
});

test('TLS: real certificates and failure modes', async () => {
  const tls = (host, extra = {}) => retry(() => inspectCertificate({ host, connect: nodeConnect, timeoutMs: 20000, ...extra }));
  const ok = await tls('github.com');
  assert.equal(ok.status.code, 'VALID');
  assert.ok(ok.chain.length >= 2);
  assert.ok(ok.chain[0].subjectAltNames.some((s) => s.value === 'github.com'));
  assert.ok(ok.daysRemaining > 0);
  assert.equal((await tls('expired.badssl.com')).status.code, 'EXPIRED');
  assert.equal((await tls('wrong.host.badssl.com')).status.code, 'HOSTNAME_MISMATCH');
  assert.equal((await tls('self-signed.badssl.com')).status.code, 'SELF_SIGNED');
  await assert.rejects(inspectCertificate({ host: '127.0.0.1', connect: nodeConnect }), { code: 'URL_BLOCKED' });
  await assert.rejects(inspectCertificate({ host: 'github.com', port: 22, connect: nodeConnect }), { code: 'INVALID_INPUT' });
});

test('API rate limiting returns 429 with Retry-After', async () => {
  resetRateLimits();
  let last;
  for (let i = 0; i < 22; i++) last = await headers({ request: new Request('https://checker.test/api/headers?url=http://127.0.0.1/', { headers: { 'cf-connecting-ip': '203.0.113.9' } }) });
  assert.equal(last.status, 429);
  assert.ok(last.headers.get('retry-after'));
});
