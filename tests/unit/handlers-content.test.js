// Offline tests for the page, sitemap, robots and security-header handlers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runCheck } from '../helpers/run-check.js';
import { fakeInternet, page } from '../helpers/fake-internet.js';

const IP = '93.184.216.34';
const dns = (...names) => Object.fromEntries(names.map((n) => [n, { A: [IP] }]));
const titles = (r) => r.findings.map((f) => f.title);
const run = (id, input, web, names) => runCheck(id, input, { baseFetch: fakeInternet({ dns: dns(...names), web }) }).then((x) => x.report);

test('meta-tag-checker reports concrete problems with evidence', async () => {
  const html = '<html><head><title>Hi</title><meta name="robots" content="noindex"></head><body></body></html>';
  const r = await run('meta-tag-checker', { url: 'https://mt1.test/' }, { 'https://mt1.test/': page(html) }, ['mt1.test']);
  const t = titles(r);
  assert.ok(t.includes('Page is set to noindex'));
  assert.ok(t.includes('Missing meta description'));
  assert.ok(t.includes('Missing viewport meta tag'));
  assert.ok(t.some((x) => /Title is very short \(2 characters\)/.test(x)));
});

test('robots-txt-checker evaluates the requested path per crawler and flags a site-wide block', async () => {
  const robots = 'User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /\nDisallow: /secret/\nSitemap: /relative.xml';
  const r = await run('robots-txt-checker', { url: 'https://rb1.test/', path: '/secret/a' }, { 'https://rb1.test/robots.txt': { headers: { 'content-type': 'text/plain' }, body: robots } }, ['rb1.test']);
  const rows = r.sections[0].rows;
  assert.equal(rows.find((x) => x.bot === 'Googlebot').result.text, 'Blocked');
  assert.equal(rows.find((x) => x.bot === 'Bingbot').result.text, 'Blocked', 'falls under the * group');
  assert.ok(titles(r).includes('The whole site is disallowed for all crawlers'));
  assert.ok(titles(r).includes('Line 7: Sitemap URL is not absolute') || titles(r).some((x) => /Sitemap URL is not absolute/.test(x)));
  const missing = await run('robots-txt-checker', { url: 'https://rb2.test/' }, {}, ['rb2.test']).catch((e) => e);
  assert.ok(missing.status === 'fail' || missing.code, 'an unreachable host is reported as a failure, not as "no robots.txt"');
  const nf = await run('robots-txt-checker', { url: 'https://rb3.test/' }, { 'https://rb3.test/robots.txt': { status: 404, body: 'nope' } }, ['rb3.test']);
  assert.match(nf.headline, /No robots\.txt \(HTTP 404\)/);
});

test('xml-sitemap-validator validates structure, URLs and dates and samples live status', async () => {
  const xml = `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url><loc>https://sm1.test/a</loc><lastmod>2025-01-31</lastmod></url>
    <url><loc>https://sm1.test/a</loc><lastmod>31/01/2025</lastmod></url>
    <url><loc>https://other.test/b</loc></url><url><loc>/relative</loc></url></urlset>`;
  const web = { 'https://sm1.test/sitemap.xml': { headers: { 'content-type': 'application/xml' }, body: xml }, 'HEAD https://sm1.test/a': { status: 200 }, 'HEAD https://other.test/b': { status: 404 } };
  const r = await run('xml-sitemap-validator', { url: 'https://sm1.test/' }, web, ['sm1.test', 'other.test']);
  const t = titles(r).join('|');
  assert.match(t, /1 duplicate URL/);
  assert.match(t, /invalid <lastmod>/);
  assert.match(t, /not absolute http\(s\) URLs/);
  assert.match(t, /different host/);
  assert.match(r.headline, /URL sitemap with 4 URLs/);
  const bad = await run('xml-sitemap-validator', { url: 'https://sm2.test/sitemap.xml' }, { 'https://sm2.test/sitemap.xml': { body: '<urlset><url></urlset>' } }, ['sm2.test']);
  assert.equal(bad.status, 'fail');
  assert.match(bad.headline, /not valid XML/);
});

test('sitemap-url-extractor lists every URL and exposes them as an exportable table', async () => {
  const xml = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://se.test/1</loc></url><url><loc>https://se.test/2</loc><lastmod>2025-02-02</lastmod></url></urlset>';
  const r = await run('sitemap-url-extractor', { url: 'https://se.test/sitemap.xml', max: '200' }, { 'https://se.test/sitemap.xml': { body: xml } }, ['se.test']);
  assert.equal(r.sections[0].rows.length, 2);
  assert.equal(r.sections[0].rows[1].lastmod, '2025-02-02');
});

test('cors-checker flags reflected origins with credentials', async () => {
  const web = { 'https://api.cors.test/': ({ init }) => { const o = new Headers(init.headers).get('origin'); return { status: 200, headers: o ? { 'access-control-allow-origin': o, 'access-control-allow-credentials': 'true', 'content-type': 'application/json' } : { 'content-type': 'application/json' }, body: '{}' }; } };
  const r = await run('cors-checker', { url: 'https://api.cors.test/', origin: 'https://app.test' }, web, ['api.cors.test']);
  assert.ok(r.findings.some((f) => f.severity === 'high' && /reflected with credentials/.test(f.title)));
  assert.equal(r.status, 'fail');
});

test('http-security-headers-checker lists missing headers and discloses technology', async () => {
  const r = await run('http-security-headers-checker', { url: 'https://sh1.test/' }, { 'https://sh1.test/': page('x', { server: 'Apache/2.4.1', 'x-powered-by': 'PHP/8.1', 'x-xss-protection': '1; mode=block' }) }, ['sh1.test']);
  const t = titles(r);
  assert.ok(t.includes('Missing Content-Security-Policy') && t.includes('Missing X-Content-Type-Options') && t.includes('No clickjacking protection'));
  assert.ok(t.includes('Technology disclosed in X-Powered-By') && t.includes('Server version disclosed') && t.includes('X-XSS-Protection is enabled'));
  assert.equal(r.status, 'fail', 'missing HSTS on https is high');
});

test('cookie-security-checker never echoes cookie values', async () => {
  const headers = new Headers({ 'content-type': 'text/html' });
  headers.append('set-cookie', 'sid=TOPSECRET123; Path=/');
  headers.append('set-cookie', 'pref=1; Secure; SameSite=Lax');
  const r = await run('cookie-security-checker', { url: 'https://ck1.test/' }, { 'https://ck1.test/': { headers, body: '' } }, ['ck1.test']);
  assert.ok(!JSON.stringify(r).includes('TOPSECRET123'));
  assert.equal(r.sections[0].rows.length, 2);
  assert.ok(titles(r).includes('sid: no Secure flag'));
});

test('mixed-content-checker separates active and passive http resources', async () => {
  const html = '<link rel="stylesheet" href="http://m.test/a.css"><img src="http://m.test/i.png"><script src="//m.test/ok.js"></script><a href="http://m.test/link">x</a>';
  const r = await run('mixed-content-checker', { url: 'https://mx1.test/' }, { 'https://mx1.test/': page(html) }, ['mx1.test']);
  assert.match(r.headline, /1 active and 1 passive/);
  assert.ok(r.findings.some((f) => f.severity === 'high' && /active/.test(f.title)));
  const up = await run('mixed-content-checker', { url: 'https://mx2.test/' }, { 'https://mx2.test/': page(html, { 'content-security-policy': 'upgrade-insecure-requests' }) }, ['mx2.test']);
  assert.ok(up.findings.some((f) => f.severity === 'medium' && /upgraded by CSP/.test(f.title)));
});

test('ai-crawler-checker applies the matching group per AI crawler', async () => {
  const robots = 'User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /';
  const r = await run('ai-crawler-checker', { url: 'https://ai1.test/' }, { 'https://ai1.test/robots.txt': { headers: { 'content-type': 'text/plain' }, body: robots } }, ['ai1.test']);
  const row = (t) => r.sections[0].rows.find((x) => x.token === t);
  assert.equal(row('GPTBot').result.text, 'Blocked');
  assert.equal(row('ClaudeBot').result.text, 'Allowed');
  assert.match(r.headline, /18 of 19/);
  assert.ok(r.notes.join(' ').match(/voluntary/));
});

test('llms-txt-checker validates structure and verifies links', async () => {
  const md = '# Example\n\n> Summary line.\n\n## Docs\n- [Guide](https://ll1.test/guide): the guide\n- [Gone](https://ll1.test/gone)\n- not a link\n';
  const web = { 'https://ll1.test/llms.txt': { headers: { 'content-type': 'text/plain' }, body: md }, 'HEAD https://ll1.test/guide': { status: 200 }, 'HEAD https://ll1.test/gone': { status: 404 }, 'HEAD https://ll1.test/llms-full.txt': { status: 404 } };
  const r = await run('llms-txt-checker', { url: 'https://ll1.test/' }, web, ['ll1.test']);
  assert.match(r.headline, /“Example”, 1 section, 2 links/);
  assert.ok(titles(r).includes('Listed link returns HTTP 404'));
  assert.ok(titles(r).some((t) => /not in the link format/.test(t)));
  assert.ok(r.notes[0].includes('not a standard'));
  const none = await run('llms-txt-checker', { url: 'https://ll2.test/' }, { 'https://ll2.test/llms.txt': { status: 404 }, 'HEAD https://ll2.test/llms-full.txt': { status: 404 } }, ['ll2.test']);
  assert.match(none.headline, /No llms\.txt/);
});

test('search-indexability-checker combines robots.txt, noindex, canonical and status', async () => {
  const web = {
    'https://ix1.test/p': page('<title>t</title><link rel="canonical" href="https://ix1.test/other">', { 'x-robots-tag': 'noindex' }),
    'https://ix1.test/robots.txt': { headers: { 'content-type': 'text/plain' }, body: 'User-agent: Googlebot\nDisallow: /p' },
  };
  const r = await run('search-indexability-checker', { url: 'https://ix1.test/p' }, web, ['ix1.test']);
  assert.equal(r.status, 'fail');
  assert.match(r.headline, /Not indexable: robots\.txt, noindex/);
  assert.ok(titles(r).includes('Canonical points to a different URL'));
  assert.ok(r.notes[0].includes('does not guarantee indexing'));
});

test('googlebot-access-checker warns about WAF false alarms when bot and browser differ', async () => {
  const web = { 'https://gb1.test/': ({ init }) => (/Googlebot/.test(new Headers(init.headers).get('user-agent')) ? { status: 403, body: 'blocked' } : page('<title>ok</title>')), 'https://gb1.test/robots.txt': { status: 404 } };
  const r = await run('googlebot-access-checker', { url: 'https://gb1.test/', ua: 'desktop' }, web, ['gb1.test']);
  assert.ok(r.findings.some((f) => /user agent gets HTTP 403, a browser gets 200/.test(f.title) && /false alarm/.test(f.remediation)));
});

test('hreflang-checker verifies return links', async () => {
  const a = '<link rel="alternate" hreflang="en" href="https://hl.test/en"><link rel="alternate" hreflang="de" href="https://hl.test/de"><link rel="alternate" hreflang="xx_YY" href="https://hl.test/bad">';
  const web = { 'https://hl.test/en': page(a), 'https://hl.test/de': page('<link rel="alternate" hreflang="de" href="https://hl.test/de">'), 'https://hl.test/bad': page('x') };
  const r = await run('hreflang-checker', { url: 'https://hl.test/en' }, web, ['hl.test']);
  assert.ok(titles(r).includes('1 invalid language code(s)'));
  assert.ok(titles(r).includes('Missing return link from de'));
});
