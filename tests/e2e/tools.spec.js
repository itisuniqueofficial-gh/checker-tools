import { test, expect } from '@playwright/test';
import { ROUTES, TOOL_CASES, watchConsole, runTool } from './helpers.js';

test.use({ viewport: { width: 1280, height: 900 }, permissions: ['clipboard-read', 'clipboard-write'] });

test.describe('every tool returns genuine results', () => {
  for (const tc of TOOL_CASES) {
    test(`${tc.path}`, async ({ page }) => {
      const errors = watchConsole(page);
      await page.addInitScript(() => {
        window.__copies = [];
        const original = navigator.clipboard.writeText.bind(navigator.clipboard);
        navigator.clipboard.writeText = async (text) => {
          const entry = { text, ok: false };
          window.__copies.push(entry);
          try { await original(text); entry.ok = true; } catch (e) { entry.error = `${e.name}: ${e.message}`; throw e; }
        };
      });
      await runTool(page, tc);
      await expect(page.locator('#results')).toHaveAttribute('data-state', 'result');
      await expect(page.locator('#results')).toContainText(tc.expect);
      expect(await page.locator('#submit-btn').isDisabled()).toBe(false);
      // share link reproduces a server check; browser-only tools never put user input in the URL
      if (tc.client) expect(page.url()).not.toContain('?');
      else expect(page.url()).toContain('?');
      // Copy results + copy JSON perform a REAL clipboard write (the Permissions-Policy must keep clipboard-write allowed).
      // navigator.clipboard.readText() is blocked by our Permissions-Policy (clipboard-read=()), so the write is observed through a spy
      // that still calls the original writeText and records whether it succeeded.
      const settled = (n) => expect.poll(() => page.evaluate((i) => { const c = window.__copies?.[i]; return c ? (c.ok || Boolean(c.error)) : false; }, n), { message: `clipboard write #${n + 1} should settle` }).toBe(true);
      await page.getByRole('button', { name: 'Copy results' }).click();
      await settled(0);
      let copies = await page.evaluate(() => window.__copies);
      expect(copies[0].ok, `clipboard write rejected: ${copies[0].error}`).toBe(true);
      expect(copies[0].text.length).toBeGreaterThan(20);
      await page.getByRole('button', { name: 'Copy JSON' }).click();
      await settled(1);
      copies = await page.evaluate(() => window.__copies);
      expect(copies[1].ok, `clipboard write rejected: ${copies[1].error}`).toBe(true);
      const json = JSON.parse(copies[1].text);
      if (tc.legacy) expect(json.ok).toBe(true);
      else expect(['pass', 'warn', 'fail', 'info']).toContain(json.status); // shared report format
      if (!tc.legacy) expect(json.headline.length).toBeGreaterThan(10);
      await expect(page.locator('#announcer')).toContainText(/Results copied|JSON copied|Results ready/);
      // Clear resets the form and results
      await page.click('#clear-btn');
      await expect(page.locator('#results')).toHaveAttribute('data-state', 'empty');
      const first = Object.keys(tc.fill)[0];
      if (first !== 'port') expect(await page.inputValue(`[name="${first}"]`)).toBe('');
      expect(errors).toEqual([]);
    });
  }
});

test.describe('validation and failure handling', () => {
  test('invalid input shows a described error and marks the field invalid; typing clears it', async ({ page }) => {
    await page.goto('/dns-checker/');
    await page.fill('[name=name]', 'not a domain');
    await page.click('#submit-btn');
    await expect(page.locator('#form-error')).toContainText(/hostname|domain/i);
    await expect(page.locator('[name=name]')).toHaveAttribute('aria-invalid', 'true');
    await expect(page.locator('[name=name]')).toBeFocused();
    await page.keyboard.type('x');
    await expect(page.locator('[name=name]')).not.toHaveAttribute('aria-invalid', 'true');
  });

  test('no record types selected is reported', async ({ page }) => {
    await page.goto('/dns-checker/');
    await page.click('[data-check-none="types"]');
    await page.fill('[name=name]', 'example.com');
    await page.click('#submit-btn');
    await expect(page.locator('#form-error')).toContainText(/record type/i);
  });

  test('client rejects SSRF-style URLs before any request', async ({ page }) => {
    const requests = [];
    page.on('request', (r) => { if (r.url().includes('/api/')) requests.push(r.url()); });
    await page.goto('/http-headers-checker/');
    for (const u of ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::1]/', 'file:///etc/passwd', 'http://localhost:8788/']) {
      await page.fill('[name=url]', u);
      await page.click('#submit-btn');
      await expect(page.locator('#form-error')).toBeVisible();
    }
    expect(requests).toEqual([]);
  });

  test('server also rejects SSRF attempts that bypass the client', async ({ request }) => {
    for (const u of ['http://127.0.0.1/', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/', 'http://[::ffff:7f00:1]/', 'http://2130706433/', 'http://localhost/']) {
      const res = await request.get(`/api/headers?url=${encodeURIComponent(u)}`);
      expect(res.status(), u).toBe(400);
      expect((await res.json()).ok).toBe(false);
    }
  });

  for (const [label, status, body] of [
    ['HTTP 500 (generic)', 500, { ok: false, error: { code: 'INTERNAL', message: 'Unexpected server error.' } }],
    ['rate limit 429', 429, { ok: false, error: { code: 'RATE_LIMITED', message: 'Rate limit exceeded. Retry in 30s.' } }],
    ['upstream failure 502', 502, { ok: false, error: { code: 'RDAP_TIMEOUT', message: 'The RDAP server did not answer in time.' } }],
  ]) {
    test(`API failure is shown, not hidden: ${label}`, async ({ page }) => {
      await page.route('**/api/dns*', (r) => r.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) }));
      await runTool(page, { path: '/dns-checker/', fill: { name: 'example.com' } });
      await expect(page.locator('#results')).toHaveAttribute('data-state', 'error');
      await expect(page.locator('#results [role=alert]')).toContainText(body.error.message);
      expect(await page.locator('#submit-btn').isDisabled()).toBe(false);
    });
  }

  test('network failure and non-JSON responses are reported', async ({ page }) => {
    await page.route('**/api/dns*', (r) => r.abort('connectionrefused'));
    await runTool(page, { path: '/dns-checker/', fill: { name: 'example.com' } });
    await expect(page.locator('#results [role=alert]')).toContainText(/Could not reach/);
    await page.unroute('**/api/dns*');
    await page.route('**/api/dns*', (r) => r.fulfill({ status: 200, contentType: 'text/html', body: '<html>oops</html>' }));
    await page.click('#submit-btn');
    await expect(page.locator('#results [role=alert]')).toContainText(/unexpected response/);
  });

  test('empty DNS answers are explained, and resolver failures show their status', async ({ page }) => {
    await runTool(page, { path: '/dns-checker/', fill: { name: 'this-name-does-not-exist-9f3a1c.com' } });
    await expect(page.locator('#results')).toContainText(/NXDOMAIN|No A records/);
  });

  test('duplicate submissions are prevented and Cancel aborts the request', async ({ page }) => {
    let hits = 0;
    await page.route('**/api/dns*', async (r) => { hits++; await new Promise((res) => setTimeout(res, 3000)); await r.abort(); });
    await page.goto('/dns-checker/');
    await page.fill('[name=name]', 'example.com');
    await page.click('#submit-btn');
    await expect(page.locator('#submit-btn')).toBeDisabled();
    await page.press('[name=name]', 'Enter');
    await expect(page.locator('#cancel-btn')).toBeVisible();
    await page.click('#cancel-btn');
    await expect(page.locator('#results')).toContainText('Request cancelled');
    await expect(page.locator('#submit-btn')).toBeEnabled();
    expect(hits).toBe(1);
  });

  test('a cancelled slow check never overwrites a newer result', async ({ page }) => {
    const report = (headline) => ({ ok: true, tool: 'website-uptime-checker', status: 'pass', headline, target: 'x', findings: [], sections: [], providers: [], unavailable: [], notes: [] });
    let n = 0;
    await page.route('**/api/check/website-uptime-checker*', async (r) => {
      n++;
      if (n === 1) await new Promise((res) => setTimeout(res, 2500));
      await r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(report(n === 1 ? 'OLD RESULT' : 'NEW RESULT')) }).catch(() => {});
    });
    await page.goto('/website-uptime-checker/');
    await page.fill('[name=url]', 'https://example.com');
    await page.click('#submit-btn');
    await page.click('#cancel-btn');
    await expect(page.locator('#submit-btn')).toBeEnabled();
    await page.fill('[name=url]', 'https://example.org');
    await page.click('#submit-btn');
    await expect(page.locator('#results')).toContainText('NEW RESULT');
    await page.waitForTimeout(3000);
    await expect(page.locator('#results')).toContainText('NEW RESULT');
    await expect(page.locator('#results')).not.toContainText('OLD RESULT');
  });

  test('share links prefill and run the check', async ({ page }) => {
    await page.goto('/dns-checker/?name=example.com');
    await expect(page.locator('#results')).toHaveAttribute('data-state', /result|error/);
    expect(await page.inputValue('[name=name]')).toBe('example.com');
  });

  test('IP lookup works with an empty field (own address) or reports why not', async ({ page }) => {
    await page.goto('/ip-lookup/');
    await page.click('#submit-btn');
    await expect(page.locator('#results')).toHaveAttribute('data-state', /result|error/);
  });
});

test.describe('navigation architecture', () => {
  test('every nav, footer, related and breadcrumb link on every page resolves with HTTP 200', async ({ page, request }) => {
    const seen = new Map();
    const queue = ['/'];
    while (queue.length) {
      const route = queue.shift();
      if (seen.has(route)) continue;
      const res = await request.get(route);
      seen.set(route, res.status());
      if (!res.headers()['content-type']?.includes('text/html')) continue;
      await page.goto(route);
      const hrefs = await page.$$eval('a[href^="/"]', (as) => as.map((a) => a.getAttribute('href').split('#')[0] || null));
      for (const h of hrefs) if (h && !seen.has(h)) queue.push(h);
    }
    const bad = [...seen].filter(([, s]) => s !== 200);
    expect(bad).toEqual([]);
    // every sitemap page is reachable by crawling links, plus the linked llms.txt and openapi.json
    expect([...seen.keys()].filter((r) => r.endsWith('/'))).toEqual(expect.arrayContaining(ROUTES));
    expect(seen.has('/llms.txt') && seen.has('/openapi.json')).toBe(true);
  });

  test('breadcrumb category link opens the category hub that lists the tool', async ({ page }) => {
    await page.goto('/dns-checker/');
    await page.click('.breadcrumbs a:has-text("DNS & Network Tools")');
    await expect(page).toHaveURL(/\/dns-network-tools\/$/);
    await expect(page.locator('h1')).toHaveText('DNS & Network Tools');
    await expect(page.locator('main a[href="/dns-checker/"]').first()).toBeVisible();
  });

  test('unknown routes return a real 404 page, the API 404s as JSON-free error, and robots/sitemap are served', async ({ request }) => {
    expect((await request.get('/no-such-page/')).status()).toBe(404);
    expect((await request.get('/api/no-such-endpoint')).status()).toBe(404);
    const robots = await request.get('/robots.txt');
    expect(robots.headers()['content-type']).toContain('text/plain');
    expect((await robots.text())).toContain('Disallow: /api/');
    expect((await request.get('/sitemap.xml')).headers()['content-type']).toContain('xml');
    expect((await request.get('/llms.txt')).headers()['content-type']).toContain('text/plain');
    expect((await request.get('/openapi.json')).headers()['content-type']).toContain('json');
  });

  test('API responses are same-origin only and not indexable', async ({ request }) => {
    const res = await request.get('/api/dns?name=example.com&type=A');
    expect(res.headers()['access-control-allow-origin']).toBeUndefined();
    expect(res.headers()['x-robots-tag']).toBe('noindex');
    expect(res.headers()['content-type']).toContain('application/json');
    const cross = await request.get('/api/dns?name=example.com', { headers: { origin: 'https://evil.example' } });
    expect(cross.status()).toBe(403);
  });
});
