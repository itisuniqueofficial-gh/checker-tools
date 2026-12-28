import { test, expect } from '@playwright/test';
import { ROUTES, TOOL_CASES, watchConsole, findOverlaps } from './helpers.js';
import { CATEGORIES, featuredInCategory, toolsInCategory } from '../../src/catalog/index.js';

const LONG = 'a'.repeat(300);
const LONG_NAME = `${'x'.repeat(60)}.${'y'.repeat(60)}.${'z'.repeat(60)}.example.com`;

test.describe('shared CSS architecture', () => {
  test('every page loads exactly one bundled stylesheet that defines the design tokens', async ({ page }) => {
    const errors = watchConsole(page);
    for (const route of [...ROUTES, '/no-such-page/']) {
      await page.goto(route);
      const info = await page.evaluate(() => ({
        sheets: [...document.styleSheets].map((s) => s.href),
        inlineStyles: document.querySelectorAll('[style], style').length,
        tokens: ['--color-accent', '--color-bg', '--color-surface', '--color-text', '--color-border', '--space-4', '--space-8', '--radius-box', '--radius-control', '--font-body', '--font-size-base', '--z-header', '--gutter', '--container-max', '--box-padding', '--duration-fast', '--focus-width'].filter((t) => !getComputedStyle(document.documentElement).getPropertyValue(t).trim()),
        importRules: [...document.styleSheets].flatMap((s) => [...s.cssRules]).filter((r) => r.type === CSSRule.IMPORT_RULE).length,
      }));
      expect(info.sheets, route).toHaveLength(1);
      expect(info.sheets[0], route).toMatch(/\/assets\/[0-9a-f]+\/css\/main\.css$/);
      expect(info.tokens, `${route}: undefined tokens`).toEqual([]);
      expect(info.inlineStyles, `${route}: inline styles`).toBe(0);
      expect(info.importRules, `${route}: runtime @import chain`).toBe(0);
    }
    expect(errors.filter((e) => !e.includes('404'))).toEqual([]);
  });

  test('the self-hosted Inter font loads and is used for body text', async ({ page }) => {
    await page.goto('/dns-checker/');
    const font = await page.evaluate(async () => {
      await document.fonts.ready;
      return { loaded: [...document.fonts].some((f) => f.family.replaceAll('"', '') === 'Inter' && f.status === 'loaded'), family: getComputedStyle(document.body).fontFamily, mono: getComputedStyle(document.querySelector('code, .cell-code') || document.body).fontFamily };
    });
    expect(font.loaded).toBe(true);
    expect(font.family).toContain('Inter');
  });

  test('components look identical on every page (header, buttons, container, footer)', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const seen = [];
    for (const route of ROUTES) {
      await page.goto(route);
      seen.push(await page.evaluate(() => {
        const box = (sel) => { const e = document.querySelector(sel); const r = e.getBoundingClientRect(); return { x: Math.round(r.x), w: Math.round(r.width), h: Math.round(r.height) }; };
        const cs = (sel, props) => { const s = getComputedStyle(document.querySelector(sel)); return Object.fromEntries(props.map((p) => [p, s[p]])); };
        return {
          header: box('.site-header'),
          brand: box('.brand'),
          toggle: { ...box('.menu-toggle'), ...cs('.menu-toggle', ['borderRadius', 'fontSize', 'fontWeight', 'paddingLeft', 'backgroundColor', 'borderTopColor']) },
          main: { x: box('main').x, w: box('main').w },
          container: box('main > :first-child').x,
          h1: cs('h1', ['fontSize', 'fontWeight', 'letterSpacing', 'lineHeight', 'fontFamily']),
          footerLinks: document.querySelectorAll('.site-footer a').length,
          footerBg: cs('.site-footer', ['backgroundColor']),
        };
      }));
    }
    const first = seen[0];
    for (const [i, s] of seen.entries()) {
      expect(s.header, ROUTES[i]).toEqual(first.header);
      expect(s.brand, ROUTES[i]).toEqual(first.brand);
      expect(s.toggle, ROUTES[i]).toEqual(first.toggle);
      expect(s.main, ROUTES[i]).toEqual(first.main);
      expect(s.footerLinks, ROUTES[i]).toBe(first.footerLinks);
      expect(s.footerBg, ROUTES[i]).toEqual(first.footerBg);
      expect(s.h1, `${ROUTES[i]} h1 typography`).toEqual(first.h1);
    }
  });

  test('tool pages share one layout: same structure and primary button on every tool', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    const layouts = [];
    for (const tc of TOOL_CASES) {
      await page.goto(tc.path);
      layouts.push(await page.evaluate(() => {
        const r = (sel) => { const e = document.querySelector(sel); return e ? Math.round(e.getBoundingClientRect().x) : null; };
        const btn = getComputedStyle(document.getElementById('submit-btn'));
        return {
          order: [...document.querySelectorAll('main > *')].map((e) => e.className.split(' ')[0] || e.tagName),
          left: [r('.breadcrumbs'), r('.page-title'), r('.tool-panel'), r('#results'), r('.tool-docs')],
          button: { h: btn.height, bg: btn.backgroundColor, radius: btn.borderRadius, fs: btn.fontSize },
          input: (() => { const el = document.querySelector('input.input, select.select'); if (!el) return null; const i = getComputedStyle(el); return { h: i.height, radius: i.borderRadius, border: i.borderTopColor }; })(), // null for tools whose only field is a textarea
        };
      }));
    }
    for (const [i, l] of layouts.entries()) {
      expect(l.order, TOOL_CASES[i].path).toEqual(['page-header', 'tool-panel', 'results', 'tool-docs']);
      expect(l.left, TOOL_CASES[i].path).toEqual(layouts[0].left);
      expect(l.button, TOOL_CASES[i].path).toEqual(layouts[0].button);
      if (l.input) expect(l.input, TOOL_CASES[i].path).toEqual(layouts[0].input);
    }
  });
});

test.describe('desktop tools menu (1440px)', () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  test('opens on click, is not hover-driven, and overlays content inside the viewport', async ({ page }) => {
    await page.goto('/dns-checker/');
    const toggle = page.locator('.menu-toggle');
    const panel = page.locator('#tools-menu');
    await toggle.hover();
    await page.mouse.move(700, 300);
    await expect(panel).toBeHidden();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await expect(panel).toBeVisible();
    const box = await panel.boundingBox();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(1440);
    // overlay: the panel is the top-most element at its centre, and page content does not move
    const topmost = await page.evaluate(() => { const p = document.getElementById('tools-menu').getBoundingClientRect(); return !!document.elementFromPoint(p.x + p.width / 2, p.y + p.height - 10)?.closest('#tools-menu'); });
    expect(topmost).toBe(true);
    const mainTop = await page.locator('main').evaluate((m) => m.getBoundingClientRect().top);
    expect(mainTop).toBeLessThan(100);
    expect(await page.evaluate(findOverlaps)).toEqual([]);
    await expect(panel.locator('[aria-current="page"]')).toHaveText('DNS');
    const links = await panel.locator('a').count();
    const active = CATEGORIES.filter((c) => toolsInCategory(c.id).length);
    expect(links).toBe(active.reduce((n, c) => n + featuredInCategory(c.id).length + 1, 0) + 4); // featured tools + one 'all tools' link per category + 4 resources (all tools, docs, privacy, llms.txt)
  });

  test('keyboard: Enter/Space open, Tab enters the menu, Escape closes and restores focus, Tab away closes', async ({ page }) => {
    await page.goto('/');
    const toggle = page.locator('.menu-toggle');
    const panel = page.locator('#tools-menu');
    await toggle.focus();
    await page.keyboard.press('Enter');
    await expect(panel).toBeVisible();
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => document.activeElement.closest('#tools-menu') !== null || document.activeElement.classList.contains('header-link'))).toBe(true);
    await page.keyboard.press('Escape');
    await expect(panel).toBeHidden();
    await expect(toggle).toBeFocused();
    await page.keyboard.press('Space');
    await expect(panel).toBeVisible();
    // focus leaving the header closes the menu
    await page.locator('#tools-menu a').last().focus();
    await page.keyboard.press('Tab');
    await expect(panel).toBeHidden();
  });

  test('clicking outside closes it, and a menu link navigates to the tool', async ({ page }) => {
    await page.goto('/');
    await page.click('.menu-toggle');
    await expect(page.locator('#tools-menu')).toBeVisible();
    await page.mouse.click(4, 890); // the page gutter below the panel: no link or control there
    await expect(page.locator('#tools-menu')).toBeHidden();
    await page.click('.menu-toggle');
    await page.click('#tools-menu >> text=WHOIS / RDAP');
    await expect(page).toHaveURL(/\/whois-rdap-lookup\/$/);
    await expect(page.locator('h1')).toContainText('WHOIS / RDAP');
    await expect(page.locator('.menu-toggle')).toHaveClass(/is-current/);
  });

  test('the header link and logo work without opening the menu', async ({ page }) => {
    await page.goto('/privacy/');
    await page.click('.header-link[href="/docs/"]');
    await expect(page).toHaveURL(/\/docs\/$/);
    await page.click('.header-link[href="/tools/"]');
    await expect(page).toHaveURL(/\/tools\/$/);
    await page.click('.brand');
    await expect(page).toHaveURL(/\/$/);
  });
});

for (const vp of [{ width: 320, height: 640 }, { width: 375, height: 667 }, { width: 430, height: 932 }]) {
  test.describe(`mobile menu (${vp.width}px)`, () => {
    test.use({ viewport: vp });

    test('opens in flow without overlap, closes with toggle, Escape and outside click, never locks scrolling', async ({ page }) => {
      await page.goto('/ssl-certificate-checker/');
      const toggle = page.locator('.menu-toggle');
      const panel = page.locator('#tools-menu');
      await expect(panel).toBeHidden();
      const before = await page.locator('main').evaluate((m) => m.getBoundingClientRect().top);
      await toggle.click();
      await expect(panel).toBeVisible();
      const after = await page.locator('main').evaluate((m) => m.getBoundingClientRect().top);
      expect(after, 'content is pushed down, not covered').toBeGreaterThan(before);
      const ph = (await panel.boundingBox()).height;
      expect(ph).toBeLessThanOrEqual(vp.height);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
      expect(await page.evaluate(findOverlaps)).toEqual([]);
      expect(await page.evaluate(() => getComputedStyle(document.body).overflow)).not.toBe('hidden');
      const rects = await panel.locator('.menu-link').evaluateAll((els) => els.map((e) => { const r = e.getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; }));
      for (let i = 0; i < rects.length; i++) for (let j = i + 1; j < rects.length; j++) {
        const [a, b] = [rects[i], rects[j]];
        expect(Math.min(a[2], b[2]) - Math.max(a[0], b[0]) > 2 && Math.min(a[3], b[3]) - Math.max(a[1], b[1]) > 2, `menu links ${i}/${j} overlap`).toBe(false);
      }
      await expect(panel.locator('[aria-current="page"]')).toContainText('SSL Certificate');
      await toggle.click();
      await expect(panel).toBeHidden();
      await toggle.click();
      await page.keyboard.press('Escape');
      await expect(panel).toBeHidden();
      await toggle.click();
      // On short phones the open menu fills the screen, leaving no outside area to click; then Escape/toggle are the exits.
      const bottom = (await panel.boundingBox()).y + (await panel.boundingBox()).height;
      if (bottom < vp.height - 10) {
        await page.mouse.click(vp.width / 2, vp.height - 5);
        await expect(panel).toBeHidden();
      }
    });
  });
}

test.describe('long technical output', () => {
  for (const vp of [{ width: 320, height: 640 }, { width: 390, height: 844 }, { width: 768, height: 1024 }, { width: 1280, height: 800 }]) {
    test(`unbreakable values stay inside the layout at ${vp.width}px`, async ({ page }) => {
      await page.setViewportSize(vp);
      await page.route('**/api/dns*', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, query: { name: LONG_NAME }, results: [{ name: LONG_NAME, type: 'TXT', resolver: 'Test resolver', source: 'https://example.test/dns-query', status: 'NOERROR', timeMs: 5, answers: [{ name: LONG_NAME, type: 'TXT', ttl: 300, value: LONG }, { name: LONG_NAME, type: 'TXT', ttl: 300, value: `v=spf1 ${'include:mail.example.com '.repeat(12)}-all` }] }] }) }));
      await page.route('**/api/headers*', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, requestedUrl: `https://example.com/${LONG}`, method: 'GET', finalUrl: `https://example.com/${LONG}`, status: 200, statusText: 'OK', contentType: 'text/html', redirectCount: 0, chain: [{ url: `https://example.com/${LONG}`, status: 200, timeMs: 10 }], headers: [['content-security-policy', `default-src 'self'; ${LONG}`], ['set-cookie', `session=${LONG}; Path=/; HttpOnly`], ['x-long', LONG]], responseTimeMs: 10, totalTimeMs: 10, error: null, note: 'test' }) }));
      for (const [path, field, value] of [['/dns-checker/', 'name', 'example.com'], ['/http-headers-checker/', 'url', 'https://example.com']]) {
        await page.goto(path);
        await page.fill(`[name=${field}]`, value);
        await page.click('#submit-btn');
        await expect(page.locator('#results')).toHaveAttribute('data-state', 'result');
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${path} overflows`).toBe(0);
        const outside = await page.evaluate(() => [...document.querySelectorAll('#results *')].filter((e) => !(e.closest('thead') && getComputedStyle(e.closest('thead')).position === 'absolute') && e.getBoundingClientRect().right > document.documentElement.clientWidth + 1).slice(0, 3).map((e) => `${e.tagName}.${e.className}`));
        expect(outside, `${path} content outside viewport`).toEqual([]);
      }
    });
  }
});

test.describe('states and feedback', () => {
  test.use({ viewport: { width: 375, height: 700 } });

  test('loading state is announced and visible, then replaced by results; buttons expose busy/disabled state', async ({ page }) => {
    await page.route('**/api/dns*', async (r) => { await new Promise((res) => setTimeout(res, 1200)); await r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, query: { name: 'example.com' }, results: [{ name: 'example.com', type: 'A', resolver: 'Test', source: 'x', status: 'NOERROR', timeMs: 1, answers: [{ name: 'example.com', type: 'A', ttl: 60, value: '192.0.2.1' }] }] }) }); });
    await page.goto('/dns-checker/');
    await page.fill('[name=name]', 'example.com');
    await page.click('#submit-btn');
    await expect(page.locator('#results')).toHaveAttribute('data-state', 'loading');
    await expect(page.locator('#results .loading-bar')).toBeVisible();
    await expect(page.locator('#results [role=status]')).toContainText(/Running/);
    await expect(page.locator('#submit-btn')).toBeDisabled();
    await expect(page.locator('#submit-btn')).toHaveAttribute('aria-busy', 'true');
    await expect(page.locator('#cancel-btn')).toBeVisible();
    await expect(page.locator('#results')).toHaveAttribute('data-state', 'result');
    await expect(page.locator('#submit-btn')).toBeEnabled();
    await expect(page.locator('#cancel-btn')).toBeHidden();
  });

  test('alerts share one component for validation errors, warnings and failures', async ({ page }) => {
    await page.goto('/dns-checker/');
    await page.fill('[name=name]', 'bad name');
    await page.click('#submit-btn');
    const validation = page.locator('#form-error');
    await expect(validation).toHaveClass(/alert alert-danger/);
    await page.route('**/api/dns*', (r) => r.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ ok: false, error: { code: 'RDAP_TIMEOUT', message: 'Upstream failed.' } }) }));
    await page.fill('[name=name]', 'example.com');
    await page.click('#submit-btn');
    const failure = page.locator('#results .alert');
    await expect(failure).toHaveClass(/alert-danger/);
    const a = await validation.evaluate((e) => { const s = getComputedStyle(e); return [s.color, s.backgroundColor, s.borderTopColor, s.borderRadius, s.fontSize]; });
    const b = await failure.evaluate((e) => { const s = getComputedStyle(e); return [s.color, s.backgroundColor, s.borderTopColor, s.borderRadius, s.fontSize]; });
    expect(a).toEqual(b);
  });

  test('forms stack and stay usable at 320px; controls are large enough to tap', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    for (const tc of TOOL_CASES) {
      await page.goto(tc.path);
      const small = await page.evaluate(() => [...document.querySelectorAll('.tool-form input:not([type=checkbox]), .tool-form select, .tool-form .btn')].filter((e) => e.offsetParent).map((e) => ({ n: e.name || e.id, h: e.getBoundingClientRect().height, w: e.getBoundingClientRect().width })).filter((b) => b.h < 40 || b.w < 40));
      expect(small, tc.path).toEqual([]);
      expect(await page.evaluate(findOverlaps), tc.path).toEqual([]);
    }
  });
});
