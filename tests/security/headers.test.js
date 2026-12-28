import test from 'node:test';
import assert from 'node:assert/strict';
import { API_SECURITY_HEADERS, COMMON_HEADERS, DOCUMENT_HEADERS, HSTS, PERMISSIONS_POLICY, REQUIRED_DIRECTIVES, RESOURCE_CSP, documentCsp, lintCsp, parseCsp } from '../../src/core/security-headers.js';
import { createEndpoint, resetRateLimits } from '../../src/core/response.js';
import { AppError } from '../../src/core/error-handler.js';
import { BOOT_HASH, renderHeaders } from '../../scripts/lib/templates.js';

test('document CSP defines every required directive and passes the project lint', () => {
  const csp = documentCsp([BOOT_HASH]);
  assert.deepEqual(lintCsp(csp), []);
  const d = parseCsp(csp);
  for (const name of REQUIRED_DIRECTIVES) assert.ok(name in d, name);
  assert.deepEqual(d['default-src'], ["'none'"]);
  for (const name of ['object-src', 'base-uri', 'form-action', 'frame-ancestors', 'media-src', 'frame-src', 'manifest-src']) assert.deepEqual(d[name], ["'none'"], name);
  assert.deepEqual(d['worker-src'], ["'self'"], 'same-origin workers only (regex tester)');
  assert.deepEqual(d['style-src'], ["'self'"]);
  assert.deepEqual(d['img-src'], ["'self'"]);
  assert.deepEqual(d['font-src'], ["'self'"]);
  assert.deepEqual(d['script-src'], ["'self'", `'${BOOT_HASH}'`, 'https://static.cloudflareinsights.com']);
  assert.deepEqual(d['connect-src'], ["'self'", 'https://cloudflareinsights.com']);
  assert.ok('upgrade-insecure-requests' in d);
  assert.doesNotMatch(csp, /unsafe-|\*|data:|blob:|http:\/\//);
});

test('the CSP linter rejects weak policies', () => {
  const good = documentCsp([BOOT_HASH]);
  const bad = {
    'unsafe-inline script': good.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'"),
    'unsafe-eval': good.replace("script-src 'self'", "script-src 'self' 'unsafe-eval'"),
    'wildcard': good.replace("connect-src 'self'", "connect-src * 'self'"),
    'data: images': good.replace("img-src 'self'", "img-src 'self' data:"),
    'scheme-wide https:': good.replace("connect-src 'self'", "connect-src 'self' https:"),
    'wildcard host': good.replace("connect-src 'self'", "connect-src 'self' https://*.example.com"),
    'insecure origin': good.replace("connect-src 'self'", "connect-src 'self' http://example.com"),
    'framing allowed': good.replace("frame-ancestors 'none'", "frame-ancestors 'self'"),
    'default-src self': good.replace("default-src 'none'", "default-src 'self'"),
    'object-src self': good.replace("object-src 'none'", "object-src 'self'"),
    'base-uri missing': good.replace("base-uri 'none'; ", ''),
    'form-action missing': good.replace("form-action 'none'; ", ''),
  };
  for (const [name, csp] of Object.entries(bad)) assert.ok(lintCsp(csp).length > 0, `lint should reject: ${name}`);
});

test('resource CSP blocks everything and forbids framing; HSTS has no includeSubDomains/preload in the repo', () => {
  assert.deepEqual(lintCsp(`${RESOURCE_CSP}; script-src 'none'; style-src 'none'; font-src 'none'; img-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`), []);
  assert.match(RESOURCE_CSP, /default-src 'none'.*frame-ancestors 'none'.*sandbox/);
  assert.match(HSTS, /^max-age=\d{8,}$/);
  assert.ok(Number(HSTS.split('=')[1]) >= 31536000);
});

test('Permissions-Policy disables powerful features and keeps clipboard-write for the Copy buttons', () => {
  const features = PERMISSIONS_POLICY.split(', ');
  assert.equal(new Set(features).size, features.length, 'no duplicates');
  for (const f of features) assert.match(f, /^[a-z-]+=\(\)$/, f);
  for (const must of ['camera', 'microphone', 'geolocation', 'payment', 'usb', 'serial', 'hid', 'midi', 'display-capture', 'sync-xhr']) assert.ok(features.includes(`${must}=()`), must);
  assert.ok(!PERMISSIONS_POLICY.includes('clipboard-write'), 'Copy buttons need clipboard-write');
  // names Chromium does not recognise make it log a console warning on every page
  for (const unsupported of ['bluetooth', 'browsing-topics', 'web-share', 'interest-cohort', 'ambient-light-sensor']) assert.ok(!PERMISSIONS_POLICY.includes(unsupported), `${unsupported} is not recognised by Chromium`);
});

test('every API response (success and every error type) carries the shared security headers and no CORS', async () => {
  resetRateLimits();
  const ep = createEndpoint(async ({ params }) => {
    if (params.get('mode') === 'app') throw new AppError('INVALID_INPUT', 'bad input', 400);
    if (params.get('mode') === 'boom') throw new Error('internal secret');
    return { fine: true };
  }, { name: 'sec', limit: 8 });
  const call = (path, init = {}) => ep({ request: new Request(`https://site.test${path}`, init) });
  const responses = {
    success: await call('/a'),
    appError: await call('/a?mode=app'),
    internalError: await call('/a?mode=boom'),
    methodNotAllowed: await call('/a', { method: 'POST' }),
    crossOrigin: await call('/a', { headers: { origin: 'https://evil.test' } }),
    crossSite: await call('/a', { headers: { 'sec-fetch-site': 'cross-site' } }),
    options: await call('/a', { method: 'OPTIONS' }),
  };
  for (let i = 0; i < 8; i++) await call('/a', { headers: { 'cf-connecting-ip': '203.0.113.77' } });
  responses.rateLimited = await call('/a', { headers: { 'cf-connecting-ip': '203.0.113.77' } });
  assert.equal(responses.rateLimited.status, 429);
  for (const [name, res] of Object.entries(responses)) {
    for (const [k, v] of Object.entries(API_SECURITY_HEADERS)) assert.equal(res.headers.get(k), v, `${name}: ${k}`);
    assert.equal(res.headers.get('access-control-allow-origin'), null, `${name}: no CORS header`);
    assert.equal(res.headers.get('server'), null, `${name}: no server header from the app`);
    assert.equal(res.headers.get('x-powered-by'), null, `${name}: no x-powered-by`);
    if (name !== 'options') assert.match(res.headers.get('content-type'), /^application\/json/, name);
  }
  assert.equal(responses.options.status, 204);
  assert.ok(!(await responses.internalError.text()).includes('secret'), 'no internals leak');
});

test('generated _headers: disjoint rules, no duplicate headers, consistent CSP, detached CORS default', () => {
  const text = renderHeaders();
  const rules = [];
  for (const line of text.split('\n')) {
    if (!line.trim() || line.startsWith('#')) continue;
    if (!/^\s/.test(line)) rules.push({ path: line.trim(), set: {}, detach: [] });
    else if (line.trim().startsWith('!')) rules.at(-1).detach.push(line.trim().slice(1).trim().toLowerCase());
    else { const i = line.indexOf(':'); const name = line.slice(0, i).trim().toLowerCase(); assert.ok(!(name in rules.at(-1).set), `duplicate ${name} in ${rules.at(-1).path}`); rules.at(-1).set[name] = line.slice(i + 1).trim(); }
  }
  assert.ok(rules.length <= 100);
  const byPath = Object.fromEntries(rules.map((r) => [r.path, r]));
  const docs = ['/', '/*/', '/404.html'].map((p) => byPath[p]);
  assert.ok(docs.every(Boolean));
  for (const r of docs) {
    assert.equal(r.set['content-security-policy'], documentCsp([BOOT_HASH]));
    for (const [k, v] of Object.entries({ ...COMMON_HEADERS, ...DOCUMENT_HEADERS })) if (k !== 'Content-Security-Policy') assert.equal(r.set[k.toLowerCase()], v, `${r.path} ${k}`);
    assert.ok(r.detach.includes('access-control-allow-origin'));
    assert.ok(!('access-control-allow-origin' in r.set));
    assert.equal(r.set['x-xss-protection'], '0');
    assert.equal(r.set['x-frame-options'], 'DENY');
  }
  // patterns must not overlap: a URL matching two rules would get comma-joined duplicate headers
  const toRe = (p) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
  for (const url of ['/', '/dns-checker/', '/docs/', '/404.html', '/llms.txt', '/openapi.json', '/robots.txt', '/sitemap.xml', '/og-image.png', '/favicon.svg', '/assets/abc/js/a.js', '/assets/abc/css/main.css']) {
    assert.equal(rules.filter((r) => toRe(r.path).test(url)).length, 1, `${url} must match exactly one rule`);
  }
  for (const p of ['/llms.txt', '/openapi.json']) assert.equal(byPath[p].set['access-control-allow-origin'], '*');
  for (const p of ['/robots.txt', '/sitemap.xml', '/og-image.png', '/favicon.svg']) assert.ok(byPath[p].detach.includes('access-control-allow-origin'), p);
  for (const r of rules) for (const banned of ['server', 'x-powered-by']) assert.ok(!(banned in r.set));
});
