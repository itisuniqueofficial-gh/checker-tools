import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { ROUTES, TOOL_CASES, AXE_TAGS, runTool } from './helpers.js';

const audit = async (page, label) => {
  const { violations } = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  const summary = violations.map((v) => `${v.id} (${v.impact}): ${v.help}\n   ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join('\n   ')}`);
  expect(summary, `${label}: axe violations`).toEqual([]);
};

for (const vp of [{ width: 375, height: 667 }, { width: 1440, height: 900 }]) {
  test.describe(`axe WCAG 2.2 AA at ${vp.width}px`, () => {
    test.use({ viewport: vp });

    test('all static pages', async ({ page }) => {
      test.setTimeout(ROUTES.length * 4000); // one axe run per page; the page count grows with the catalog
      for (const route of ROUTES) {
        await page.goto(route);
        await audit(page, route);
      }
    });

    test('mobile menu open', async ({ page }) => {
      test.skip(vp.width > 900, 'menu toggle is mobile only');
      await page.goto('/');
      await page.click('.menu-toggle');
      await expect(page.locator('#tools-menu')).toBeVisible();
      await audit(page, 'menu open');
    });

    test('result and error states of every tool', async ({ page }) => {
      test.setTimeout(240000);
      for (const tc of TOOL_CASES) {
        await runTool(page, tc);
        await expect(page.locator('#results')).toHaveAttribute('data-state', 'result');
        await audit(page, `${tc.path} results`);
      }
      // Validation + API error states
      await page.goto('/dns-checker/');
      await page.fill('[name=name]', 'bad name!');
      await page.click('#submit-btn');
      await expect(page.locator('#form-error')).toBeVisible();
      await audit(page, 'validation error');
      await page.route('**/api/dns*', (r) => r.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ ok: false, error: { code: 'TLS_CONNECT_FAILED', message: 'Test failure' } }) }));
      await page.fill('[name=name]', 'example.com');
      await page.click('#submit-btn');
      await expect(page.locator('#results')).toHaveAttribute('data-state', 'error');
      await audit(page, 'api error');
    });
  });
}

test.describe('keyboard and focus', () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  test('skip link is the first tab stop and moves focus to main', async ({ page }) => {
    await page.goto('/dns-checker/');
    await page.keyboard.press('Tab');
    await expect(page.locator('.skip-link')).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('main')).toBeFocused();
  });

  test('every focusable control shows a visible focus indicator and nothing traps focus', async ({ page }) => {
    await page.goto('/dns-checker/');
    const seen = new Set();
    for (let i = 0; i < 120; i++) {
      await page.keyboard.press('Tab');
      const info = await page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body) return null;
        const cs = getComputedStyle(el);
        return { id: `${el.tagName}#${el.id}.${el.className}:${el.getAttribute('name') || ''}${el.getAttribute('href') || ''}${el.textContent.slice(0, 12)}`, outline: cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 2 };
      });
      if (!info) break;
      expect(info.outline, `no visible focus ring on ${info.id}`).toBe(true);
      seen.add(info.id);
    }
    expect(seen.size).toBeGreaterThan(20);
    // focus must reach the end of the page (footer links) rather than being trapped
    expect([...seen].some((s) => s.includes('/privacy/'))).toBe(true);
  });

  test('form can be completed and submitted with the keyboard only', async ({ page }) => {
    await page.goto('/dns-checker/');
    await page.focus('[name=name]');
    await page.keyboard.type('example.com');
    await page.keyboard.press('Enter');
    await expect(page.locator('#results')).toHaveAttribute('data-state', /result|error/);
  });

  test('mobile menu: toggle state, Escape closes and returns focus', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 667 });
    await page.goto('/');
    const toggle = page.locator('.menu-toggle');
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await toggle.focus();
    await page.keyboard.press('Enter');
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#tools-menu')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('#tools-menu')).toBeHidden();
    await expect(toggle).toBeFocused();
  });
});

test.describe('target size (WCAG 2.5.8) and reduced motion', () => {
  for (const vp of [{ width: 375, height: 667 }, { width: 1440, height: 900 }]) {
    test(`controls are at least 24x24 CSS px at ${vp.width}px`, async ({ page }) => {
      await page.setViewportSize(vp);
      for (const route of ['/', '/dns-checker/', '/http-headers-checker/', '/docs/']) {
        await page.goto(route);
        if (vp.width < 900) await page.click('.menu-toggle');
        const small = await page.evaluate(() => [...document.querySelectorAll('button, input:not([type=hidden]), select, .menu-link, .header-link, .tool-card a, .breadcrumbs a, .skip-link')]
          .filter((el) => el.offsetParent !== null && !el.closest('[hidden]') && !el.classList.contains('skip-link'))
          .map((el) => { const r = (el.closest('label') || el).getBoundingClientRect(); return { el: `${el.tagName}.${el.className}[${el.getAttribute('name') || el.textContent.trim().slice(0, 15)}]`, w: r.width, h: r.height }; })
          .filter((b) => b.w < 24 || b.h < 24));
        expect(small, `${route}: undersized targets`).toEqual([]);
      }
    });
  }

  test('reduced motion stops the loading bar animation', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.route('**/api/dns*', async (r) => { await new Promise((res) => setTimeout(res, 800)); await r.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true,"query":{"name":"x"},"results":[]}' }); });
    await page.goto('/dns-checker/');
    await page.fill('[name=name]', 'example.com');
    await page.click('#submit-btn');
    const anim = await page.locator('.loading-bar').evaluate((el) => getComputedStyle(el, '::before').animationName);
    expect(anim).toBe('none');
  });
});
