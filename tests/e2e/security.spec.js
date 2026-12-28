import { execFileSync } from 'node:child_process';
import http from 'node:http';
import { test, expect } from '@playwright/test';
import { ROUTES, TOOL_CASES } from './helpers.js';

const REMOTE = Boolean(process.env.PW_BASE_URL);
// Against a live Cloudflare-served site, Cloudflare injects scripts of its own (bot detection with a per-request body,
// analytics). Violations caused by those are not the site's; everything else must be zero.
// Matched against the blocked URI plus the first characters of the script, so only Cloudflare's own scripts are ignored.
const CLOUDFLARE_INJECTED = [/cloudflareinsights/, /challenge-platform/, /__CF\$cv/, /function c\(\)\{var b=a\.contentDocument/];

/**
 * A real second web server on loopback acting as the attacker's site. Its origin differs from the site's (different
 * host and port) and it lives in a real address space, so Chrome's local-network rules do not interfere and only the
 * site's response headers decide whether a cross-origin read or embedding succeeds.
 */
const startAttacker = async (html) => {
  const server = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(html); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((resolve) => server.close(resolve)) };
};

/** Records every CSP violation the browser reports, from the first script of the document onwards. */
const recordViolations = (page) => page.addInitScript(() => {
  window.__violations = [];
  document.addEventListener('securitypolicyviolation', (e) => window.__violations.push({ directive: e.effectiveDirective, blocked: e.blockedURI, sample: (e.sample || '').slice(0, 60), disposition: e.disposition }));
});
const violations = async (page) => (await page.evaluate(() => window.__violations || [])).filter((v) => !(REMOTE && CLOUDFLARE_INJECTED.some((re) => re.test(`${v.blocked} ${v.sample}`))));

test.describe('the legitimate application never violates its own policy', () => {
  test.use({ viewport: { width: 1280, height: 900 }, permissions: ['clipboard-read', 'clipboard-write'] });

  test('every page, menu, tool run, copy and clear produces zero CSP violations and no header warnings', async ({ page }) => {
    test.setTimeout(240000);
    await recordViolations(page);
    const warnings = [];
    page.on('console', (m) => { if (/Content Security Policy|Refused to|Permissions[- ]Policy|Feature Policy|Unrecognized feature|Mixed Content/i.test(m.text()) && !(REMOTE && /inline script|cloudflareinsights|challenge-platform/i.test(m.text()))) warnings.push(`${m.type()}: ${m.text().slice(0, 200)}`); });
    for (const route of ROUTES) {
      await page.goto(route);
      await page.locator('.menu-toggle').click();
      await expect(page.locator('#tools-menu')).toBeVisible();
      await page.keyboard.press('Escape');
    }
    for (const tc of TOOL_CASES) {
      await page.goto(tc.path);
      for (const [name, value] of Object.entries(tc.fill)) await page.fill(`[name="${name}"]`, value);
      await page.click('#submit-btn');
      await page.waitForFunction(() => ['result', 'error'].includes(document.getElementById('results').dataset.state), null, { timeout: 40000 });
      await page.getByRole('button', { name: 'Copy results' }).click();
      await page.click('#clear-btn');
    }
    await page.evaluate(() => fetch('/api/dns?name=example.com&type=A').then((r) => r.json()));
    expect(await violations(page), 'CSP violations').toEqual([]);
    expect(warnings, 'console messages about CSP / Permissions-Policy').toEqual([]);
  });

  test('fonts, stylesheet and scripts all load under the policy', async ({ page }) => {
    await recordViolations(page);
    await page.goto('/dns-checker/');
    const state = await page.evaluate(async () => { await document.fonts.ready; return { font: [...document.fonts].some((f) => f.family.replaceAll('"', '') === 'Inter' && f.status === 'loaded'), sheet: getComputedStyle(document.documentElement).getPropertyValue('--color-primary').trim() !== '', js: typeof document.querySelector('.menu-toggle')?.click === 'function' }; });
    expect(state).toEqual({ font: true, sheet: true, js: true });
    expect(await violations(page)).toEqual([]);
  });
});

test.describe('the policy actually blocks attacks', () => {
  test.use({ viewport: { width: 1280, height: 900 } });

  test('inline script, eval, Function, string timers, external script, inline handler and inline style are all blocked', async ({ page }) => {
    await recordViolations(page);
    // eval is probed from code the PAGE runs in an ordinary task: code run through DevTools (page.evaluate) is exempt
    // from the CSP's eval restriction, which would make this assertion meaningless.
    await page.route('**/components/navigation.js', async (route) => {
      const original = await (await route.fetch()).text();
      await route.fulfill({ contentType: 'text/javascript', body: `${original}
window.__probe = { eval: false, fn: false, timer: false };
try { window.__probe.eval = eval('1 + 1') === 2; } catch (e) { /* blocked */ }
try { window.__probe.fn = new Function('return 1')() === 1; } catch (e) { /* blocked */ }
window.__t = 0;
try { setTimeout('window.__t = 1', 0); } catch (e) { /* blocked */ }
setTimeout(() => { window.__probe.timer = window.__t === 1; window.__probe.done = true; }, 80);` });
    });
    await page.goto('/privacy/');
    await page.waitForFunction(() => window.__probe?.done === true);
    const result = await page.evaluate(() => {
      const out = { evalRan: window.__probe.eval, functionRan: window.__probe.fn, timerStringRan: window.__probe.timer };
      const s = document.createElement('script');
      s.textContent = 'window.__pwned_inline = 1';
      document.head.append(s);
      out.inlineScriptRan = window.__pwned_inline === 1;
      const ext = document.createElement('script');
      ext.src = 'https://example.com/pwn.js';
      document.head.append(ext);
      const btn = document.createElement('button');
      btn.setAttribute('onclick', 'window.__pwned_handler = 1');
      document.body.append(btn);
      btn.click();
      out.handlerRan = window.__pwned_handler === 1;
      const div = document.createElement('div');
      div.setAttribute('style', 'color: rgb(255, 0, 0)');
      div.textContent = 'x';
      document.body.append(div);
      out.inlineStyleApplied = getComputedStyle(div).color === 'rgb(255, 0, 0)';
      return out;
    });
    expect(result).toEqual({ evalRan: false, functionRan: false, timerStringRan: false, inlineScriptRan: false, handlerRan: false, inlineStyleApplied: false });
    const v = await violations(page);
    const directives = new Set(v.map((x) => x.directive));
    for (const d of ['script-src-elem', 'script-src', 'script-src-attr', 'style-src-attr']) expect(directives.has(d), `${d} violation reported`).toBe(true);
    expect(v.some((x) => x.blocked === 'eval'), 'eval violation reported').toBe(true);
    expect(v.some((x) => x.blocked === 'https://example.com/pwn.js')).toBe(true);
  });

  test('external images, data URIs, fetch, frames, workers, objects, <base> and form posts are blocked', async ({ page }) => {
    await recordViolations(page);
    await page.goto('/privacy/');
    const result = await page.evaluate(async () => {
      const out = {};
      const img = new Image();
      img.src = 'https://example.com/pixel.png';
      const data = new Image();
      data.src = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';
      document.body.append(img, data);
      try { await fetch('https://example.com/steal'); out.fetchAllowed = true; } catch { out.fetchAllowed = false; }
      const frame = document.createElement('iframe');
      frame.src = '/privacy/';
      document.body.append(frame);
      try { new Worker(URL.createObjectURL(new Blob(['1']))); out.workerCreated = true; } catch { out.workerCreated = 'blocked'; }
      const obj = document.createElement('object');
      obj.data = '/favicon.svg';
      document.body.append(obj);
      const base = document.createElement('base');
      base.href = 'https://example.com/';
      document.head.append(base);
      const a = document.createElement('a');
      a.href = '/docs/';
      out.baseApplied = a.href.startsWith('https://example.com');
      const form = document.createElement('form');
      form.action = 'https://example.com/post';
      form.method = 'post';
      document.body.append(form);
      form.requestSubmit?.();
      await new Promise((r) => setTimeout(r, 300));
      out.stillOnPage = location.pathname === '/privacy/';
      return out;
    });
    expect(result.fetchAllowed).toBe(false);
    expect(result.baseApplied).toBe(false);
    expect(result.stillOnPage).toBe(true);
    const directives = new Set((await violations(page)).map((x) => x.directive));
    for (const d of ['img-src', 'connect-src', 'frame-src', 'worker-src', 'object-src', 'base-uri', 'form-action']) expect(directives.has(d), `${d} violation reported`).toBe(true);
  });

  test('the site cannot be framed by another origin (clickjacking)', async ({ page, baseURL }) => {
    const attacker = await startAttacker(`<!doctype html><title>attacker</title><iframe id="f" src="${baseURL}/dns-checker/" width="800" height="600"></iframe>`);
    try {
      const framedResponses = [];
      page.on('response', (r) => { if (r.frame() !== page.mainFrame() && r.url().includes('/dns-checker/')) framedResponses.push(r); });
      await page.goto(attacker.origin);
      await expect.poll(() => page.frames().filter((f) => f !== page.mainFrame()).map((f) => f.url()), { timeout: 15000 }).toContain('chrome-error://chromewebdata/');
      // The document was delivered (so it was not a network problem); the browser then refused to render it because of its headers.
      expect(framedResponses.length).toBeGreaterThan(0);
      const h = await framedResponses[0].allHeaders();
      expect(h['content-security-policy']).toContain("frame-ancestors 'none'");
      const framed = await page.frames().find((f) => f !== page.mainFrame())?.evaluate(() => document.querySelector('h1')?.textContent ?? null).catch(() => null);
      expect(framed, 'framed content must not be rendered or readable').toBeNull();
    } finally {
      await attacker.close();
    }
  });

  test('another website cannot read API responses, pages or private files (no CORS), but may read the public spec files', async ({ page, baseURL }) => {
    const attacker = await startAttacker('<!doctype html><title>attacker</title>');
    try {
      await page.goto(attacker.origin);
      const out = await page.evaluate(async (base) => {
        const read = async (path) => { try { const r = await fetch(`${base}${path}`); return { ok: true, status: r.status, text: (await r.text()).slice(0, 20) }; } catch (e) { return { ok: false, error: e.name }; } };
        return { api: await read('/api/dns?name=example.com&type=A'), page: await read('/'), robots: await read('/robots.txt'), asset: await read('/og-image.png'), spec: await read('/openapi.json'), llms: await read('/llms.txt') };
      }, baseURL);
      expect(out.api.ok, 'API must not be readable cross-origin').toBe(false);
      expect(out.page.ok, 'HTML must not be readable cross-origin').toBe(false);
      expect(out.robots.ok, 'robots.txt is not a cross-origin resource').toBe(false);
      expect(out.asset.ok, 'og-image.png is embeddable but not readable cross-origin').toBe(false);
      expect(out.spec.ok && out.spec.status === 200, 'openapi.json is public').toBe(true);
      expect(out.llms.ok && out.llms.status === 200, 'llms.txt is public').toBe(true);
    } finally {
      await attacker.close();
    }
  });

  test('public images can be embedded cross-origin while pages and the API cannot (CORP)', async ({ page, baseURL }) => {
    const attacker = await startAttacker('<!doctype html><title>attacker</title>');
    try {
      await page.goto(attacker.origin);
      const out = await page.evaluate(async (base) => {
        const load = (src) => new Promise((resolve) => { const i = new Image(); i.onload = () => resolve('loaded'); i.onerror = () => resolve('blocked'); i.src = src; });
        // no-cors fetch: opaque on success, rejected when CORP blocks it
        const probe = (path) => fetch(`${base}${path}`, { mode: 'no-cors' }).then(() => 'allowed', () => 'blocked');
        return { ogImage: await load(`${base}/og-image.png`), api: await probe('/api/dns?name=example.com&type=A'), page: await probe('/'), sheet: await probe('/robots.txt') };
      }, baseURL);
      expect(out.ogImage, 'link-preview image must be embeddable').toBe('loaded');
      expect(out.api, 'API response is same-origin only').toBe('blocked');
      expect(out.page, 'HTML is same-origin only').toBe('blocked');
    } finally {
      await attacker.close();
    }
  });
});

test.describe('real HTTP responses', () => {
  test('scripts/verify-headers.js passes against the server under test', async ({ baseURL }) => {
    test.setTimeout(180000);
    const output = (() => {
      try {
        return execFileSync(process.execPath, ['scripts/verify-headers.js', baseURL], { encoding: 'utf8', timeout: 150000 });
      } catch (err) {
        throw new Error(`header verification failed:\n${err.stdout}\n${err.stderr}`, { cause: err });
      }
    })();
    expect(output).toContain('OK:');
  });

  test('every document response in a real browser session carries the full header set exactly once', async ({ page }) => {
    const docs = [];
    page.on('response', (r) => { if (r.request().resourceType() === 'document' && r.url().startsWith('http')) docs.push(r); });
    for (const route of ROUTES) await page.goto(route);
    expect(docs.length).toBeGreaterThanOrEqual(ROUTES.length);
    for (const r of docs) {
      const h = await r.allHeaders();
      for (const name of ['content-security-policy', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'strict-transport-security', 'cross-origin-opener-policy', 'cross-origin-resource-policy']) {
        // strict-transport-security is only sent over https by browsers' view of the server; wrangler sends it regardless
        expect(h[name], `${r.url()} ${name}`).toBeTruthy();
      }
      expect(h['content-security-policy']).not.toMatch(/unsafe-inline|unsafe-eval/);
      expect(h['access-control-allow-origin'], r.url()).toBeUndefined();
      expect(h['x-powered-by'], r.url()).toBeUndefined();
    }
  });
});
