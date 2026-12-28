import { test, expect } from '@playwright/test';

// Lab measurements on a throttled mobile profile (4x CPU slowdown, ~1.6 Mbps, 150 ms RTT).
// They indicate regressions; they are not field data and not a Core Web Vitals pass/fail from real users.
async function throttle(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Network.enable');
  await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 150, downloadThroughput: (1.6 * 1024 * 1024) / 8, uploadThroughput: (750 * 1024) / 8 });
  await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 });
}

const observe = () => {
  window.__cwv = { lcp: 0, cls: 0, inp: 0 };
  new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__cwv.lcp = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true });
  new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__cwv.cls += e.value; }).observe({ type: 'layout-shift', buffered: true });
  new PerformanceObserver((l) => { for (const e of l.getEntries()) if (e.interactionId) window.__cwv.inp = Math.max(window.__cwv.inp, e.duration); }).observe({ type: 'event', durationThreshold: 16, buffered: true });
};

for (const route of ['/', '/dns-checker/', '/http-headers-checker/', '/docs/']) {
  test(`LCP, CLS and interaction latency within targets: ${route}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 375, height: 667 }, hasTouch: true, isMobile: true });
    const page = await context.newPage();
    await throttle(page);
    await page.addInitScript(observe);
    const bytes = { js: 0, css: 0, font: 0, html: 0, img: 0, other: 0 };
    page.on('response', async (r) => {
      const len = Number(r.headers()['content-length'] || 0) || (await r.body().then((b) => b.length).catch(() => 0));
      const t = r.request().resourceType();
      bytes[t === 'script' ? 'js' : t === 'stylesheet' ? 'css' : t === 'font' ? 'font' : t === 'document' ? 'html' : t === 'image' ? 'img' : 'other'] += len;
    });
    await page.goto(route, { waitUntil: 'load' });
    await page.waitForTimeout(1500);
    // Exercise interactions that matter for INP
    if (await page.locator('.menu-toggle').isVisible()) { await page.tap('.menu-toggle'); await page.tap('.menu-toggle'); }
    if (route === '/dns-checker/') {
      await page.route('**/api/dns*', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, query: { name: 'example.com' }, results: [{ name: 'example.com', type: 'A', resolver: 'x', source: 'x', status: 'NOERROR', timeMs: 1, answers: Array.from({ length: 40 }, (_, i) => ({ name: 'example.com', type: 'A', ttl: 60, value: `192.0.2.${i}` })) }] }) }));
      await page.fill('[name=name]', 'example.com');
      await page.tap('#submit-btn');
      await page.waitForFunction(() => document.getElementById('results').dataset.state === 'result');
      await page.waitForTimeout(500);
    }
    const m = await page.evaluate(() => window.__cwv);
    console.log(`${route}: LCP ${Math.round(m.lcp)} ms, CLS ${m.cls.toFixed(4)}, worst interaction ${Math.round(m.inp)} ms, transfer ${JSON.stringify(bytes)}`);
    expect(m.lcp, 'LCP').toBeLessThanOrEqual(2500);
    expect(m.cls, 'CLS').toBeLessThanOrEqual(0.1);
    expect(m.inp, 'interaction latency (INP proxy)').toBeLessThanOrEqual(200);
    expect(bytes.font, 'one self-hosted variable font').toBeLessThan(60000);
    expect(bytes.css, 'CSS transferred').toBeLessThan(30000);
    expect(bytes.js, 'JavaScript transferred (uncompressed)').toBeLessThan(80000);
    await context.close();
  });
}
