// Regression tests for the web, SEO and crawler audit findings (reliability audit). Each test reproduces the reported failure
// on the fake internet and asserts the corrected behaviour. Host names are unique per test because DNS answers are cached.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck } from '../helpers/run-check.js';
import { fakeInternet, page } from '../helpers/fake-internet.js';
import { assertSafeUrl, requestChain } from '../../src/services/http-service.js';
import { Budget, SELF_HOSTS } from '../../src/server/context.js';
import { parseHtml, srcsetUrls } from '../../src/engines/html-parser.js';
import { parseAltSvc, parseHsts, analyzeCors, analyzeCache } from '../../src/engines/headers.js';
import { flattenNodes } from '../../src/engines/schema.js';
import { isAllowed, parseRobots, patternMatches } from '../../src/engines/robots.js';
import { effectiveDirectives } from '../../src/engines/indexability.js';
import { checkHreflang } from '../../src/engines/hreflang.js';
import { validLastmod } from '../../src/server/sitemap.js';

const IP = '93.184.216.34';
const titles = (r) => r.findings.map((f) => f.title);
const dnsFor = (names, extra = {}) => ({ ...Object.fromEntries(names.map((n) => [n, { A: [IP] }])), ...extra });
const run = (id, input, { web = {}, names = [], dns = {}, env } = {}) => runCheck(id, input, { env, baseFetch: fakeInternet({ dns: dnsFor(names, dns), web }) });

/* C1: a URL taken from page content that the SSRF guard refuses must not abort the scan */
test('broken-link-checker reports private and blocked links per item instead of failing the whole check', async () => {
  const html = '<a href="https://intranet-c1.test/">intranet</a><a href="https://ok-c1.test/x">ok</a><a href="http://ok-c1.test:9999/">odd port</a>';
  const { report } = await run('broken-link-checker', { url: 'https://ok-c1.test/' }, {
    names: ['ok-c1.test'], dns: { 'intranet-c1.test': { A: ['10.1.2.3'] } },
    web: { 'https://ok-c1.test/': page(html), 'HEAD https://ok-c1.test/x': { status: 200 } },
  });
  assert.ok(titles(report).includes('2 links not requested'), titles(report).join(' | '));
  assert.ok(!titles(report).some((t) => /Unreachable/.test(t)));
  assert.equal(report.status, 'pass');
});

test('a user-supplied blocked URL is still rejected outright', async () => {
  await assert.rejects(() => run('broken-link-checker', { url: 'https://private-c1.test/' }, { dns: { 'private-c1.test': { A: ['192.168.1.1'] } } }), /non-public/);
});

/* C2: concurrent probes must not overspend the budget and must never report "Unreachable" for lack of budget */
test('Budget.reserve is atomic and remaining excludes reservations', () => {
  const b = new Budget(10);
  assert.equal(b.reserve(4), true);
  assert.equal(b.reserve(4), true);
  assert.equal(b.reserve(4), false);
  assert.equal(b.remaining, 2);
  b.release(4);
  assert.equal(b.remaining, 6);
});

test('broken-link-checker stops cleanly when the budget runs out', async () => {
  const hosts = Array.from({ length: 12 }, (_, i) => `h${i}-c2.test`);
  const html = hosts.map((h) => `<a href="https://${h}/">${h}</a>`).join('');
  const web = Object.fromEntries(hosts.map((h) => [`HEAD https://${h}/`, { status: 200 }]));
  const { report, ctx } = await run('broken-link-checker', { url: 'https://start-c2.test/' }, { env: { SUBREQUEST_BUDGET: '15' }, names: ['start-c2.test', ...hosts], web: { ...web, 'https://start-c2.test/': page(html) } });
  assert.ok(ctx.budget.used <= 15, `used ${ctx.budget.used}`);
  assert.ok(!report.findings.some((f) => /Unreachable/.test(f.title)), titles(report).join(' | '));
  assert.ok(report.notes.some((n) => /budget ran out/.test(n) && /Start at link/.test(n)), report.notes.join(' | '));
});

/* C3: a redirect loop must never be reported as up or as a pass */
const loopWeb = (host) => ({ [`https://${host}/`]: { status: 301, headers: { location: `https://${host}/a` } }, [`https://${host}/a`]: { status: 301, headers: { location: `https://${host}/` } }, [`http://${host}/`]: { status: 301, headers: { location: `https://${host}/` } } });
test('uptime, response, cache and ttfb report a redirect loop as a failure', async () => {
  for (const [id, host] of [['website-uptime-checker', 'up-c3.test'], ['website-response-checker', 'resp-c3.test'], ['cache-checker', 'cache-c3.test'], ['ttfb-checker', 'ttfb-c3.test']]) {
    const { report } = await run(id, { url: `https://${host}/` }, { names: [host], web: loopWeb(host) });
    assert.equal(report.status, 'fail', `${id}: ${report.headline}`);
    assert.ok(titles(report).includes('Redirect loop'), `${id}: ${titles(report).join(' | ')}`);
  }
});

test('search-indexability-checker treats a redirect loop as a blocker', async () => {
  const host = 'idx-c3.test';
  const { report } = await run('search-indexability-checker', { url: `https://${host}/` }, { names: [host], web: { ...loopWeb(host), [`https://${host}/robots.txt`]: { status: 404 } } });
  assert.match(report.headline, /Not indexable: redirect loop/);
});

/* C4: every Set-Cookie appears exactly once */
test('requestChain lists each Set-Cookie header once', async () => {
  const fetchFn = async () => { const h = new Headers({ 'content-type': 'text/plain' }); h.append('set-cookie', 'a=1'); h.append('set-cookie', 'b=2'); return new Response('x', { headers: h }); };
  const r = await requestChain(`https://${IP}/`, { fetchFn });
  assert.deepEqual(r.headers.filter(([k]) => k === 'set-cookie').map(([, v]) => v), ['a=1', 'b=2']);
  assert.deepEqual(r.setCookies, ['a=1', 'b=2']);
});

/* C9: the service must not request itself through a trailing dot or a Pages preview alias */
test('self-request guard covers trailing dots and preview aliases', async () => {
  const resolver = async () => ({ addresses: [IP], a: { status: 'NOERROR' }, aaaa: { status: 'NOERROR' } });
  for (const u of ['https://checker.itisuniqueofficial.com./', 'https://CHECKER.itisuniqueofficial.com/', 'https://abc123.checker-tools.pages.dev/']) {
    await assert.rejects(() => assertSafeUrl(u, { resolver, selfHost: SELF_HOSTS }), /will not request itself/, u);
  }
  await assert.doesNotReject(() => assertSafeUrl('https://other.pages.dev/', { resolver, selfHost: SELF_HOSTS }));
});

/* C10: a crawler user agent is disclosed as coming from Cloudflare */
test('check endpoint adds the crawler user-agent note', async () => {
  const { onCheckRequest } = await import('../../src/server/check-endpoint.js');
  const original = globalThis.fetch;
  globalThis.fetch = fakeInternet({ dns: dnsFor(['ua-c10.test']), web: { 'https://ua-c10.test/': page('<title>t</title>') } });
  try {
    const request = new Request('https://checker.itisuniqueofficial.com/api/check/meta-tag-checker?url=https://ua-c10.test/&ua=googlebot', { headers: { 'sec-fetch-site': 'same-origin' } });
    const res = await onCheckRequest({ request, env: {}, params: { id: 'meta-tag-checker' }, waitUntil() {} });
    const body = await res.json();
    assert.equal(body.ok, true, JSON.stringify(body.error));
    assert.ok(body.notes.some((n) => /not from the crawler's own addresses/.test(n)));
  } finally {
    globalThis.fetch = original;
  }
});

/* C11: parser scope */
test('html parser ignores svg titles and inert template/noscript content', () => {
  const p = parseHtml('<html><head></head><body><svg><title>Icon</title></svg><template><h1>T</h1><img src=a></template><noscript><img src=px></noscript><h1>Main</h1><img src=b alt=x></body>');
  assert.equal(p.title, null);
  assert.equal(p.titleCount, 0);
  assert.deepEqual(p.headings.map((h) => h.text), ['Main']);
  assert.deepEqual(p.images.map((i) => i.src), ['b']);
});

/* C12: crash paths */
test('malformed escapes and deep JSON-LD do not throw', async () => {
  assert.deepEqual(parseAltSvc('h3%zz=":443"; ma=x').map((a) => [a.protocol, a.maxAge]), [['h3%zz', null]]);
  let deep = { '@type': 'Thing' };
  for (let i = 0; i < 20000; i++) deep = { '@graph': [deep] };
  assert.doesNotThrow(() => flattenNodes(deep));
  const { report } = await run('serp-snippet-preview', { url: 'https://serp-c12.test/100%zz' }, { names: ['serp-c12.test'], web: { 'https://serp-c12.test/100%zz': page('<title>A page title for testing</title><meta name="description" content="A description that is long enough to be a description.">') } });
  assert.ok(report.headline);
});

test('parseHsts follows RFC 6797: required max-age, one directive each, first header only', () => {
  assert.deepEqual([parseHsts('includeSubDomains').maxAge, parseHsts('includeSubDomains').invalid], [null, true]);
  assert.equal(parseHsts('max-age=10; max-age=20').invalid, true);
  const joined = parseHsts('max-age=31536000; includeSubDomains, max-age=0');
  assert.deepEqual([joined.maxAge, joined.multiple, joined.invalid], [31536000, true, false]);
  assert.equal(parseHsts('max-age="600"').maxAge, 600);
  assert.equal(parseHsts('max-age=abc').maxAge, null);
});

/* robots.txt matcher */
test('robots matcher: hostile patterns, product tokens, percent-encoding, $ specificity and the 500 KiB cut', () => {
  const started = Date.now();
  assert.equal(patternMatches(`/${'*a'.repeat(200)}b`, `/${'a'.repeat(5000)}`), false);
  assert.ok(Date.now() - started < 500, 'pattern matching must not backtrack exponentially');
  const p = parseRobots('User-agent: Googlebot-News\nDisallow: /\n\nUser-agent: googlebot/2.1\nDisallow: /g\n\nUser-agent: *\nDisallow: /all');
  assert.equal(isAllowed(p, 'googlebot', '/g').allowed, false, 'googlebot/2.1 is the googlebot product token');
  assert.equal(isAllowed(p, 'googlebot', '/news').allowed, true, 'the Googlebot-News group must not apply to Googlebot');
  assert.equal(isAllowed(parseRobots('User-agent: *\nDisallow: /caf%C3%A9'), '*', '/café').allowed, false);
  assert.equal(isAllowed(parseRobots('User-agent: *\nDisallow: /%7Euser'), '*', '/~user').allowed, false);
  assert.equal(isAllowed(parseRobots('User-agent: *\nAllow: /page$\nDisallow: /page'), '*', '/page').allowed, true, 'the $ counts toward specificity');
  const big = parseRobots(`User-agent: *\n${'# filler\n'.repeat(60000)}Disallow: /late`);
  assert.equal(big.truncated, true);
  assert.equal(isAllowed(big, '*', '/late').allowed, true, 'rules after 500 KiB are ignored');
});

test('X-Robots-Tag: joined headers keep their own scope and unavailable_after keeps its date', () => {
  const d = effectiveDirectives(null, 'googlebot: noindex, otherbot: nofollow', 'googlebot');
  assert.deepEqual([d.noindex, d.nofollow], [true, false]);
  const b = effectiveDirectives(null, 'googlebot: noindex, otherbot: nofollow', 'otherbot');
  assert.deepEqual([b.noindex, b.nofollow], [false, true]);
  const past = effectiveDirectives(null, 'unavailable_after: Wed, 25 Jun 2020 10:00:00 GMT', 'googlebot');
  assert.deepEqual([past.noindex, past.expired], [true, true]);
  const future = effectiveDirectives(null, 'unavailable_after: Wed, 25 Jun 2099 10:00:00 GMT', 'googlebot');
  assert.equal(future.noindex, false);
});

/* AI crawler checker and robots states */
test('ai-crawler-checker: an HTML robots.txt allows everything, a 5xx disallows everything', async () => {
  const html = await run('ai-crawler-checker', { url: 'https://ai1-rb.test/' }, { names: ['ai1-rb.test'], web: { 'https://ai1-rb.test/robots.txt': page('<!doctype html><title>Home</title>') } });
  assert.ok(html.report.sections[0].rows.every((r) => r.result.text === 'Allowed'));
  assert.ok(titles(html.report).includes('robots.txt did not return a usable file'));
  const err = await run('ai-crawler-checker', { url: 'https://ai2-rb.test/' }, { names: ['ai2-rb.test'], web: { 'https://ai2-rb.test/robots.txt': { status: 503 } } });
  assert.ok(err.report.sections[0].rows.every((r) => r.result.text === 'Blocked'));
  assert.ok(titles(err.report).includes('robots.txt returned HTTP 503'));
});

/* sitemaps */
test('sitemap: an HTML soft 404 falls back to robots.txt; lastmod is checked against the calendar', async () => {
  const host = 'sm1-x.test';
  const xml = `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://${host}/a</loc><lastmod>2024-02-30</lastmod></url></urlset>`;
  const { report } = await run('xml-sitemap-validator', { url: `https://${host}/` }, { names: [host], web: {
    [`https://${host}/sitemap.xml`]: page('<!doctype html><title>Home</title>'),
    [`https://${host}/robots.txt`]: { headers: { 'content-type': 'text/plain' }, body: `User-agent: *\nSitemap: https://${host}/real.xml` },
    [`https://${host}/real.xml`]: { headers: { 'content-type': 'application/xml' }, body: xml },
    [`HEAD https://${host}/a`]: { status: 200 },
  } });
  assert.equal(report.target, `https://${host}/real.xml`);
  assert.ok(titles(report).includes('1 invalid <lastmod> value(s)'));
  assert.deepEqual(['2024-02-29', '2023-02-29', '2024-13-01', '2024-01-01T24:00Z', '2024-01-01T10:00:00+02:00'].map(validLastmod), [true, false, false, false, true]);
});

/* canonical */
test('canonical: an empty href is invalid and a Link-header canonical is read', async () => {
  const a = await run('canonical-url-checker', { url: 'https://can1-x.test/' }, { names: ['can1-x.test'], web: { 'https://can1-x.test/': page('<link rel="canonical" href="">') } });
  assert.ok(titles(a.report).includes('Canonical URL is invalid'));
  assert.doesNotMatch(a.report.headline, /self-referencing/);
  const b = await run('canonical-url-checker', { url: 'https://can2-x.test/' }, { names: ['can2-x.test'], web: { 'https://can2-x.test/': page('<title>x</title>', { link: '<https://can2-x.test/>; rel="canonical"' }) } });
  assert.match(b.report.headline, /from the Link header/);
  assert.ok(!titles(b.report).includes('No canonical URL declared'));
});

/* CORS preflight */
test('cors: a preflight that does not list the method or header is reported', () => {
  const probes = [
    { label: 'simple', origin: 'https://a.example', status: 200, headers: { 'access-control-allow-origin': 'https://a.example', vary: 'Origin' } },
    { label: 'preflight', origin: 'https://a.example', status: 204, headers: { 'access-control-allow-origin': 'https://a.example', 'access-control-allow-methods': 'GET, POST' } },
  ];
  const r = analyzeCors(probes, { testOrigin: 'https://a.example', method: 'PUT', requestHeaders: ['content-type'] });
  const f = r.findings.find((x) => x.title === 'Browsers would reject the preflight');
  assert.ok(f);
  assert.match(f.evidence, /PUT is not in Access-Control-Allow-Methods/);
  assert.match(f.evidence, /content-type is not in Access-Control-Allow-Headers/);
  const ok = analyzeCors([probes[0], { ...probes[1], headers: { ...probes[1].headers, 'access-control-allow-methods': 'PUT', 'access-control-allow-headers': 'Content-Type' } }], { testOrigin: 'https://a.example', method: 'PUT', requestHeaders: ['content-type'] });
  assert.equal(ok.verdict.preflightAllows, true);
});

test('cache: no declared lifetime is heuristic, not "cacheable"', () => {
  assert.equal(analyzeCache({}).cacheable, 'heuristic');
  assert.equal(analyzeCache({ 'cache-control': 'max-age=60' }).cacheable, 'yes');
  assert.equal(analyzeCache({ 'cache-control': 'no-cache' }).cacheable, 'revalidate-each-time');
});

/* ttfb */
test('ttfb-checker reports failed repeat requests instead of dropping them', async () => {
  let n = 0;
  const { report } = await run('ttfb-checker', { url: 'https://ttfb2-x.test/' }, { names: ['ttfb2-x.test'], web: { 'https://ttfb2-x.test/': () => { n++; if (n === 3) throw new TypeError('fetch failed'); return { status: 200, body: 'ok' }; } } });
  assert.ok(titles(report).includes('1 repeat request failed'), titles(report).join(' | '));
  assert.match(report.headline, /4 successful requests \(1 failed\)/);
});

/* meta tags preview: full image size from Content-Range */
test('meta-tags-preview reads the image size from Content-Range on a 206', async () => {
  const host = 'mtp-x.test';
  const { report } = await run('meta-tags-preview', { url: `https://${host}/` }, { names: [host], web: {
    [`https://${host}/`]: page(`<meta property="og:image" content="https://${host}/i.png">`),
    [`https://${host}/i.png`]: { status: 206, headers: { 'content-type': 'image/png', 'content-range': 'bytes 0-65535/7340032', 'content-length': '65536' }, body: new Uint8Array(16) },
  } });
  assert.ok(titles(report).some((t) => /Share image is 7(\.0)? MB/.test(t)), titles(report).join(' | '));
});

/* hreflang */
test('hreflang codes are checked against real code lists and a Link-header return link counts', async () => {
  assert.equal(checkHreflang('en-GB').ok, true);
  assert.equal(checkHreflang('en-UK').ok, false);
  assert.equal(checkHreflang('xx').ok, false);
  assert.equal(checkHreflang('zh-Hant-TW').ok, true);
  assert.equal(checkHreflang('es-419').severity, 'medium');
  const host = 'hl2-x.test';
  const links = `<link rel="alternate" hreflang="en" href="https://${host}/en"><link rel="alternate" hreflang="de" href="https://${host}/de">`;
  const { report } = await run('hreflang-checker', { url: `https://${host}/en` }, { names: [host], web: {
    [`https://${host}/en`]: page(links),
    [`https://${host}/de`]: page('<title>de</title>', { link: `<https://${host}/en>; rel="alternate"; hreflang="en"` }),
  } });
  assert.ok(!titles(report).includes('Missing return link from de'), titles(report).join(' | '));
});

test('srcset URLs may contain commas', () => {
  assert.deepEqual(srcsetUrls('https://cdn.example/w_100,h_100/a.jpg 1x, https://cdn.example/b.jpg 2x'), ['https://cdn.example/w_100,h_100/a.jpg', 'https://cdn.example/b.jpg']);
});
