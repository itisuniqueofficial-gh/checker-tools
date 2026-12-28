import test from 'node:test';
import assert from 'node:assert/strict';
import { assertSafeUrl, traceHttp } from '../../src/services/http-service.js';

const resolverFor = (map) => async (host) => {
  const addresses = map[host] ?? [];
  return { addresses, a: { status: 'NOERROR' }, aaaa: { status: 'NOERROR' } };
};
const pub = resolverFor({ 'good.test': ['93.184.216.34'], 'evil.test': ['10.0.0.5'], 'mixed.test': ['93.184.216.34', '127.0.0.1'], 'v6evil.test': ['fd00::1'] });

test('direct SSRF vectors are rejected before any request', async () => {
  const vectors = ['http://127.0.0.1/', 'http://localhost/', 'http://[::1]/', 'http://[::ffff:7f00:1]/', 'http://169.254.169.254/latest/meta-data', 'http://0.0.0.0/', 'http://2130706433/', 'http://0177.0.0.1/', 'http://10.1.2.3/', 'http://[fd00::1]/', 'http://[fe80::1]/', 'http://metadata.google.internal/', 'http://foo.internal/', 'file:///etc/passwd', 'gopher://x.test', 'http://user:pass@good.test/', 'http://good.test:6379/'];
  let fetched = 0;
  for (const u of vectors) {
    await assert.rejects(traceHttp(u, { resolver: pub, fetchFn: async () => { fetched++; return new Response(''); } }), (e) => ['URL_BLOCKED', 'INVALID_INPUT'].includes(e.code), u);
  }
  assert.equal(fetched, 0);
});

test('hostnames resolving to private addresses are blocked (any record)', async () => {
  for (const h of ['evil.test', 'mixed.test', 'v6evil.test']) {
    await assert.rejects(assertSafeUrl(`http://${h}/`, { resolver: pub }), { code: 'URL_BLOCKED' }, h);
  }
  assert.equal((await assertSafeUrl('https://good.test/', { resolver: pub })).addresses[0], '93.184.216.34');
});

test('self-requests are blocked', async () => {
  await assert.rejects(assertSafeUrl('https://checker.test/', { resolver: pub, selfHost: 'checker.test' }), { code: 'URL_BLOCKED' });
});

test('unresolvable hosts and DNS outages are distinguished', async () => {
  await assert.rejects(assertSafeUrl('http://nx.test/', { resolver: pub }), { code: 'HOST_NOT_FOUND' });
  const down = async () => ({ addresses: [], a: { status: 'TIMEOUT' }, aaaa: { status: 'TIMEOUT' } });
  await assert.rejects(assertSafeUrl('http://nx.test/', { resolver: down }), { code: 'DNS_UNAVAILABLE' });
});

test('every redirect hop is revalidated', async () => {
  const targets = ['http://169.254.169.254/', 'http://evil.test/', 'http://[::1]/', 'ftp://good.test/', 'http://good.test:22/'];
  for (const t of targets) {
    const f = async () => new Response(null, { status: 302, headers: { location: t } });
    const r = await traceHttp('http://good.test/', { resolver: pub, fetchFn: f });
    assert.equal(r.error?.category, 'BLOCKED', t);
    assert.equal(r.chain.length, 2, t);
    assert.equal(r.chain[1].status, null);
  }
});

test('redirect loops and limits stop; relative redirects resolve', async () => {
  const loop = async (u) => new Response(null, { status: 302, headers: { location: u.includes('/a') ? '/b' : '/a' } });
  const r = await traceHttp('http://good.test/a', { resolver: pub, fetchFn: loop });
  assert.equal(r.error.category, 'REDIRECT_LOOP');
  let n = 0;
  const endless = async () => new Response(null, { status: 302, headers: { location: `/p${n++}` } });
  const r2 = await traceHttp('http://good.test/', { resolver: pub, fetchFn: endless, maxRedirects: 3 });
  assert.equal(r2.error.category, 'REDIRECT_LIMIT');
});

test('sensitive headers are never sent and redirects are never auto-followed', async () => {
  let seen;
  const f = async (u, init) => { seen = init; return new Response('', { status: 200 }); };
  await traceHttp('http://good.test/', { resolver: pub, fetchFn: f });
  assert.equal(seen.redirect, 'manual');
  assert.deepEqual(Object.keys(seen.headers).sort(), ['accept', 'accept-encoding', 'user-agent']);
});

test('response bodies are cancelled, not read', async () => {
  let cancelled = false;
  const body = new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(1024)); }, cancel() { cancelled = true; } });
  const r = await traceHttp('http://good.test/', { resolver: pub, fetchFn: async () => new Response(body, { status: 200 }) });
  assert.equal(r.status, 200);
  assert.equal(cancelled, true);
});

test('timeouts and TLS errors are classified', async () => {
  const t = await traceHttp('http://good.test/', { resolver: pub, timeoutMs: 20, fetchFn: (u, init) => new Promise((_, rej) => {
    // AbortSignal.timeout() timers are unref'd, so keep the event loop alive until the abort fires.
    const keepAlive = setTimeout(() => {}, 5000);
    init.signal.addEventListener('abort', () => { clearTimeout(keepAlive); rej(init.signal.reason); });
  }) });
  assert.equal(t.error.category, 'TIMEOUT');
  const tls = await traceHttp('https://good.test/', { resolver: pub, fetchFn: async () => { throw new TypeError('fetch failed', { cause: { code: 'CERT_HAS_EXPIRED' } }); } });
  assert.equal(tls.error.category, 'TLS');
});

test('method is restricted', async () => {
  await assert.rejects(traceHttp('http://good.test/', { method: 'POST', resolver: pub }), { code: 'INVALID_INPUT' });
});
