import test from 'node:test';
import assert from 'node:assert/strict';
import { formatTtl, formatDuration, daysUntil, escapeHtml, httpStatusText, statusKind } from '../../src/core/formatters.js';
import { TTLCache, Deduper } from '../../src/core/cache.js';
import { classifyNetworkError, AppError, errorBody } from '../../src/core/error-handler.js';
import { rateLimit, resetRateLimits, createEndpoint } from '../../src/core/response.js';
import { TOOLS } from '../../src/core/tools.js';
import { existsSync } from 'node:fs';

test('formatters', () => {
  assert.equal(formatTtl(30), '30s');
  assert.equal(formatTtl(3600), '1h (3600s)');
  assert.equal(formatDuration(1500), '1.50 s');
  assert.equal(daysUntil('2030-01-02T00:00:00Z', Date.parse('2030-01-01T00:00:00Z')), 1);
  assert.equal(escapeHtml('<a href="x">&'), '&lt;a href=&quot;x&quot;&gt;&amp;');
  assert.equal(httpStatusText(404), 'Not Found');
  assert.equal(statusKind(301), 'warn');
});

test('TTLCache expires and Deduper shares work', async () => {
  const c = new TTLCache({ max: 2 });
  c.set('a', 1, 5);
  assert.equal(c.get('a'), 1);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(c.get('a'), undefined);
  const d = new Deduper();
  let calls = 0;
  const f = async () => { calls++; await new Promise((r) => setTimeout(r, 5)); return 'x'; };
  await Promise.all([d.run('k', f), d.run('k', f)]);
  assert.equal(calls, 1);
});

test('error classification', () => {
  assert.equal(classifyNetworkError(Object.assign(new Error('x'), { name: 'TimeoutError' })).category, 'TIMEOUT');
  assert.equal(classifyNetworkError(new Error('fetch failed', { cause: { code: 'CERT_HAS_EXPIRED', message: 'certificate has expired' } })).category, 'TLS');
  assert.equal(classifyNetworkError(new Error('x', { cause: { code: 'ENOTFOUND', message: 'getaddrinfo' } })).category, 'DNS');
  assert.equal(classifyNetworkError(new Error('x', { cause: { code: 'ECONNREFUSED' } })).category, 'CONNECTION');
  assert.equal(classifyNetworkError(new Error('weird')).category, 'UNKNOWN');
  assert.equal(errorBody(new Error('secret internals')).error.message, 'Unexpected server error.');
  assert.equal(errorBody(new AppError('X', 'msg')).error.code, 'X');
});

test('rate limiter blocks after the limit and resets after the window', () => {
  resetRateLimits();
  for (let i = 0; i < 3; i++) assert.equal(rateLimit('k', { limit: 3, now: 1000 }).allowed, true);
  assert.equal(rateLimit('k', { limit: 3, now: 1000 }).allowed, false);
  assert.equal(rateLimit('k', { limit: 3, now: 70000 }).allowed, true);
});

test('endpoint wrapper: method, origin, rate limit, errors', async () => {
  resetRateLimits();
  const ep = createEndpoint(async ({ params }) => {
    if (params.get('boom')) throw new Error('internal secret');
    return { hi: 1 };
  }, { name: 't', limit: 2 });
  const call = (url, init) => ep({ request: new Request(`https://x.test${url}`, init) });
  assert.equal((await call('/a', { method: 'POST' })).status, 405);
  assert.equal((await call('/a', { headers: { origin: 'https://evil.test' } })).status, 403);
  const ok = await call('/a');
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(ok.headers.get('access-control-allow-origin'), null);
  const boom = await call('/a?boom=1');
  assert.equal(boom.status, 500);
  assert.ok(!(await boom.text()).includes('secret'));
  const limited = await call('/a');
  assert.equal(limited.status, 429);
  assert.ok(limited.headers.get('retry-after'));
});

test('every registered tool has an implementation', async () => {
  const { HANDLERS } = await import('../../src/server/index.js');
  for (const t of TOOLS) {
    if (t.mode === 'legacy') assert.ok(existsSync(new URL(`../../src/tools/${t.id}/index.js`, import.meta.url)), t.id);
    else if (t.mode === 'client') assert.ok(existsSync(new URL(`../../src/client-tools/${t.id}.js`, import.meta.url)), t.id);
    else assert.equal(typeof HANDLERS[t.id], 'function', t.id);
  }
});

test('edge-cached API responses are marked as cached with their age, live ones carry generatedAt', async () => {
  const { createEndpoint, markCached, jsonResponse } = await import('../../src/core/response.js');
  const live = await createEndpoint(async () => ({ value: 1 }), { name: 'fresh', cacheSeconds: 0 })({ request: new Request('https://x.test/api/fresh', { headers: { 'cf-connecting-ip': '192.0.2.200' } }) });
  const body = await live.json();
  assert.ok(Date.parse(body.generatedAt) <= Date.now());
  assert.equal(body.cache, undefined, 'a live result is never marked cached');
  const stored = jsonResponse({ ok: true, value: 1, generatedAt: new Date(Date.now() - 12000).toISOString() }, { cacheSeconds: 15 });
  const hit = await markCached(stored, 15);
  const hb = await hit.json();
  assert.equal(hit.headers.get('x-checker-cache'), 'HIT');
  assert.equal(hb.cache.hit, true);
  assert.ok(hb.cache.ageSeconds >= 11 && hb.cache.ageSeconds <= 13, `age ${hb.cache.ageSeconds}`);
  assert.equal(hb.cache.maxAgeSeconds, 15);
  assert.equal(hb.value, 1);
});
