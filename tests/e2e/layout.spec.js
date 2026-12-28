import { test, expect } from '@playwright/test';
import { ROUTES, VIEWPORTS, TOOL_CASES, watchConsole, runTool, findOverlaps } from './helpers.js';

for (const [i, vp] of VIEWPORTS.entries()) {
  test.describe(`layout at ${vp.name} (${vp.width}x${vp.height})`, () => {
    // A distinct client address per viewport keeps the local per-client API rate limit from interfering.
    test.use({ viewport: { width: vp.width, height: vp.height }, extraHTTPHeaders: { 'cf-connecting-ip': `198.51.100.${i + 10}` } });

    test('every page: no horizontal overflow, no console errors, landmarks present', async ({ page }) => {
      const errors = watchConsole(page);
      for (const route of [...ROUTES, '/404-check-route/']) {
        const is404 = route === '/404-check-route/';
        if (is404) errors.length = 0; // a 404 response legitimately logs one console line
        const res = await page.goto(route);
        expect(res.status(), route).toBe(is404 ? 404 : 200);
        const overflow = await page.evaluate(() => ({ doc: document.documentElement.scrollWidth - document.documentElement.clientWidth, body: document.body.scrollWidth - document.body.clientWidth }));
        expect(overflow, `${route} overflows at ${vp.width}px`).toEqual({ doc: 0, body: 0 });
        for (const sel of ['header', 'nav[aria-label="Tools"]', 'main', 'footer']) await expect(page.locator(sel).first(), `${route} ${sel}`).toBeAttached();
        await expect(page.locator('h1')).toHaveCount(1);
        // Every element must fit inside the viewport horizontally (catches clipped content that does not scroll).
        // Visually hidden header rows of stacked tables are intentionally clipped (kept for screen readers) and excluded.
        const wide = await page.evaluate(() => [...document.querySelectorAll('main *, footer *, header *')].filter((el) => { const r = el.getBoundingClientRect(); return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1) && getComputedStyle(el).position !== 'fixed' && !el.closest('.sprite, .sr-only') && !(el.closest('thead') && getComputedStyle(el.closest('thead')).position === 'absolute'); }).slice(0, 5).map((el) => `${el.tagName}.${el.className}`));
        expect(wide, `${route}: elements outside the viewport`).toEqual([]);
        expect(await page.evaluate(findOverlaps), `${route}: overlapping components at ${vp.width}px`).toEqual([]);
        if (is404) errors.length = 0;
      }
      expect(errors).toEqual([]);
    });

    test('results of every tool fit the viewport (real data)', async ({ page }) => {
      test.setTimeout(240000);
      const errors = watchConsole(page);
      for (const tc of TOOL_CASES) {
        await runTool(page, tc);
        const state = await page.locator('#results').getAttribute('data-state');
        expect(state, `${tc.path} should produce a result`).toBe('result');
        const o = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(o, `${tc.path} overflows with results at ${vp.width}px`).toBe(0);
        // Visually hidden table headers (stacked tables) are intentionally clipped, so they are excluded.
        const tooWide = await page.evaluate(() => [...document.querySelectorAll('#results *')].filter((el) => !(el.closest('thead') && getComputedStyle(el.closest('thead')).position === 'absolute') && el.getBoundingClientRect().right > document.documentElement.clientWidth + 1).slice(0, 3).map((el) => `${el.tagName}.${el.className}`));
        expect(tooWide, `${tc.path} content clipped`).toEqual([]);
        expect(await page.evaluate(findOverlaps), `${tc.path}: overlapping components`).toEqual([]);
      }
      expect(errors).toEqual([]);
    });
  });
}

test.describe('zoom and text resize', () => {
  test('200% text size at 768px and 400% zoom equivalent (320px) reflow without overflow', async ({ page }) => {
    for (const [w, h] of [[768, 1024], [320, 256]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const route of ROUTES) {
        await page.goto(route);
        await page.evaluate(() => document.documentElement.style.setProperty('font-size', '200%', 'important'));
        const o = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(o, `${route} at ${w}px with 200% text`).toBe(0);
      }
    }
  });
});
