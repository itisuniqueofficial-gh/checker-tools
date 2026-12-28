// Automated overflow audit for the redesign: every page in the sitemap at six widths, and every tool page with a
// long result and with an error state. A page passes only if the document never scrolls horizontally.
//
// Server results are a deterministic fixture served through request interception (tests only), so each tool page is
// checked with the longest content the shared report can contain: long URLs, DNS records, headers, hashes, JSON and
// wide tables. Browser-only tools run their real example in the page.
import { test, expect } from '@playwright/test';
import { ROUTES } from './helpers.js';
import { TOOLS } from '../../src/catalog/index.js';

const WIDTHS = [320, 375, 768, 1024, 1440, 1920];
import { LONG_URL, HASH, LONG_REPORT } from './fixtures.js';

// Visible elements whose box crosses the viewport's left or right edge, ignoring content inside its own scroll box
// (code blocks and wide tables may scroll internally) and visually hidden helpers.
const outsideViewport = () => {
  const vw = document.documentElement.clientWidth;
  const scrolls = (el) => { for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) { const o = getComputedStyle(p).overflowX; if (o === 'auto' || o === 'scroll' || o === 'hidden') return true; } return false; };
  return [...document.body.querySelectorAll('*')].filter((el) => {
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height || el.closest('.sr-only, .sprite, [hidden], .skip-link')) return false;
    return (r.left < -1 || r.right > vw + 1) && !scrolls(el);
  }).slice(0, 5).map((el) => `${el.tagName.toLowerCase()}.${String(el.className).split(' ')[0]} outside the viewport`);
};

const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test.describe('no horizontal page scroll on any page', () => {
  for (const w of WIDTHS) {
    test(`all ${ROUTES.length} sitemap pages at ${w}px`, async ({ page }) => {
      test.setTimeout(ROUTES.length * 2000);
      await page.setViewportSize({ width: w, height: 900 });
      const bad = [];
      let current = '';
      page.on('console', (m) => { if (m.type() === 'error') bad.push(`${current}: console error ${m.text()}`); });
      page.on('pageerror', (e) => bad.push(`${current}: page error ${e.message}`));
      page.on('requestfailed', (r) => bad.push(`${current}: failed request ${r.url()}`));
      page.on('response', (r) => { if (r.status() >= 400) bad.push(`${current}: HTTP ${r.status()} ${r.url()}`); });
      for (const route of ROUTES) {
        current = route;
        await page.goto(route);
        const o = await overflow(page);
        if (o > 0) bad.push(`${route} (+${o}px)`);
        bad.push(...(await page.evaluate(outsideViewport)).map((e) => `${route}: ${e}`));
      }
      expect(bad).toEqual([]);
    });
  }
});

const generic = TOOLS.filter((t) => t.mode !== 'legacy');

async function fillExample(page, tool) {
  for (const [name, value] of Object.entries(tool.example)) {
    const el = page.locator(`[name="${name}"]`);
    if ((await el.getAttribute('type')) === 'checkbox') await el.setChecked(Boolean(value));
    else if ((await el.evaluate((e) => e.tagName)) === 'SELECT') await el.selectOption(String(value));
    else await el.fill(String(value));
  }
}

test.describe('every tool page: long result and error state fit at 320px and 1440px', () => {
  for (const w of [320, 1440]) {
    test(`${generic.length} tool pages at ${w}px`, async ({ page }) => {
      test.setTimeout(generic.length * 6000);
      await page.setViewportSize({ width: w, height: 900 });
      let mode = 'long';
      await page.route('**/api/check/**', (r) => (mode === 'long'
        ? r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(LONG_REPORT) })
        : r.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ ok: false, error: { code: 'PROVIDER_ERROR', message: `The provider failed for ${LONG_URL}` } }) })));
      const bad = [];
      for (const tool of generic) {
        for (mode of tool.mode === 'client' ? ['long'] : ['long', 'error']) {
          await page.goto(`/${tool.path}/`);
          await fillExample(page, tool);
          await page.click('#submit-btn');
          await page.waitForFunction(() => ['result', 'error'].includes(document.getElementById('results').dataset.state), null, { timeout: 15000 });
          const o = await overflow(page);
          if (o > 0) bad.push(`${tool.path} ${mode} (+${o}px)`);
          if (mode === 'error' && !(await page.locator('#results .alert-next').isVisible())) bad.push(`${tool.path}: error state has no next step`);
        }
      }
      expect(bad).toEqual([]);
    });
  }

  test('client tools also show their error state without overflow (invalid input, 320px)', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 900 });
    const bad = [];
    for (const tool of generic.filter((t) => t.mode === 'client')) {
      await page.goto(`/${tool.path}/`);
      const text = page.locator('textarea, input[type=text]').first();
      if (await text.count()) await text.fill(`${'{'.repeat(3)}${HASH}${LONG_URL}`);
      await page.click('#submit-btn');
      await page.waitForFunction(() => ['result', 'error'].includes(document.getElementById('results').dataset.state) || !document.getElementById('form-error').hidden, null, { timeout: 15000 });
      const o = await overflow(page);
      if (o > 0) bad.push(`${tool.path} (+${o}px)`);
    }
    expect(bad).toEqual([]);
  });
});

test.describe('controls meet the redesign minimums', () => {
  for (const w of [320, 1440]) {
    test(`inputs and buttons are >= 44px tall with >= 16px text at ${w}px`, async ({ page }) => {
      await page.setViewportSize({ width: w, height: 900 });
      const bad = [];
      for (const path of ['/dns-checker/', '/redirect-checker/', '/jwt-decoder/', '/tools/', '/cron-parser/']) {
        await page.goto(path);
        bad.push(...await page.evaluate(() => [...document.querySelectorAll('main button, main input:not([type=checkbox]):not([type=hidden]), main select, main textarea')]
          .filter((el) => el.offsetParent !== null)
          .map((el) => { const s = getComputedStyle(el); return { el: `${location.pathname} ${el.tagName}#${el.id}`, h: el.getBoundingClientRect().height, fs: parseFloat(s.fontSize), input: el.tagName !== 'BUTTON' }; })
          .filter((c) => c.h < 44 || (c.input && c.fs < 16))
          .map((c) => `${c.el} h=${c.h} font=${c.fs}`)));
      }
      expect(bad).toEqual([]);
    });
  }

  test('flat style: no shadows, gradients or radius above 6px, and links are not underlined at rest', async ({ page }) => {
    const bad = [];
    for (const path of ['/', '/tools/', '/dns-network-tools/', '/redirect-checker/', '/docs/', '/privacy/']) {
      await page.goto(path);
      bad.push(...await page.evaluate(() => [...document.querySelectorAll('body *')].flatMap((el) => {
        const s = getComputedStyle(el);
        const out = [];
        if (s.boxShadow !== 'none') out.push(`shadow on ${el.tagName}.${el.className}`);
        if (/gradient/.test(s.backgroundImage)) out.push(`gradient on ${el.tagName}.${el.className}`);
        if (['borderTopLeftRadius', 'borderTopRightRadius', 'borderBottomLeftRadius', 'borderBottomRightRadius'].some((k) => parseFloat(s[k]) > 6)) out.push(`radius ${s.borderRadius} on ${el.tagName}.${el.className}`);
        if (el.tagName === 'A' && s.textDecorationLine !== 'none') out.push(`underlined link ${el.getAttribute('href')}`);
        return out.map((o) => `${location.pathname}: ${o}`);
      })));
    }
    expect([...new Set(bad)]).toEqual([]);
  });
});

test.describe('shared design system on every page', () => {
  test('every sitemap page uses the one stylesheet, the shared header/footer and boxed content', async ({ page }) => {
    test.setTimeout(ROUTES.length * 2000);
    const bad = [];
    for (const route of ROUTES) {
      await page.goto(route);
      const info = await page.evaluate(() => ({
        sheets: [...document.styleSheets].filter((s) => s.href).map((s) => new URL(s.href).pathname.replace(/^\/assets\/[^/]+/, '')),
        inline: document.querySelectorAll('[style]').length + document.querySelectorAll('body style, head style').length,
        header: Boolean(document.querySelector('body > header.site-header')),
        footer: Boolean(document.querySelector('body > footer.site-footer')),
        boxes: document.querySelectorAll('main .content-box, main .tool-card, main .result-block').length,
        boxRadius: [...document.querySelectorAll('main .content-box')].map((b) => getComputedStyle(b).borderTopLeftRadius),
        // the header box, main and the footer box share one centred container
        frame: ['.header-bar', 'main', '.footer-box'].map((sel) => { const r = document.querySelector(sel)?.getBoundingClientRect(); return r ? [Math.round(r.left), Math.round(r.right)] : null; }),
      }));
      if (JSON.stringify(info.sheets) !== '["/css/main.css"]') bad.push(`${route}: stylesheets ${info.sheets}`);
      if (info.inline) bad.push(`${route}: ${info.inline} inline styles`);
      if (!info.header || !info.footer) bad.push(`${route}: missing shared header or footer`);
      if (route !== '/404.html' && !info.boxes) bad.push(`${route}: no boxed content`);
      if (info.boxRadius.some((r) => r !== '6px')) bad.push(`${route}: box radius ${info.boxRadius}`);
      if (info.frame.some((f) => !f)) bad.push(`${route}: missing header box, main or footer box`);
    }
    expect(bad).toEqual([]);
  });

  test('home page search filters tools, shows a count and an empty state', async ({ page }) => {
    await page.goto('/');
    const visible = () => page.locator('.tool-grid li[data-search]:visible').count();
    const all = await visible();
    await page.fill('#tool-filter', 'dnssec');
    await expect(page.locator('#tool-filter-status')).toContainText(/2 of \d+ tools match/);
    expect(await visible()).toBe(2);
    await page.fill('#tool-filter', 'zzzz-no-such-tool');
    await expect(page.locator('#tool-filter-empty')).toBeVisible();
    await page.fill('#tool-filter', '');
    expect(await visible()).toBe(all);
  });

  test('API docs code examples have working copy buttons', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.addInitScript(() => { window.__copied = []; const w = navigator.clipboard.writeText.bind(navigator.clipboard); navigator.clipboard.writeText = async (t) => { window.__copied.push(t); return w(t); }; });
    await page.goto('/docs/');
    const btn = page.locator('button[data-copy]').first();
    await expect(btn).toBeVisible();
    const expected = await btn.getAttribute('data-copy');
    await btn.click();
    await expect.poll(() => page.evaluate(() => window.__copied[0])).toBe(expected);
    await expect(page.locator('#announcer')).toContainText('Example copied');
  });
});

test.describe('centred boxed container', () => {
  for (const [w, gutter] of [[320, 16], [375, 16], [768, 24], [1024, 32], [1440, 32], [1920, 32]]) {
    test(`header, main and footer align in one container at ${w}px`, async ({ page }) => {
      test.setTimeout(ROUTES.length * 2000);
      await page.setViewportSize({ width: w, height: 900 });
      const bad = [];
      for (const route of ROUTES) {
        await page.goto(route);
        const f = await page.evaluate(() => {
          const r = (sel) => document.querySelector(sel).getBoundingClientRect();
          const main = document.querySelector('main');
          const cs = getComputedStyle(main);
          // content edges of main = container minus its padding
          const m = r('main');
          return { header: [r('.header-bar').left, r('.header-bar').right], content: [m.left + parseFloat(cs.paddingLeft), m.right - parseFloat(cs.paddingRight)], footer: [r('.footer-box').left, r('.footer-box').right], width: m.width, vw: document.documentElement.clientWidth };
        });
        const near = (a, b) => Math.abs(a - b) < 1;
        const expectedWidth = Math.min(f.vw, 1280);
        if (!near(f.width, expectedWidth)) bad.push(`${route}: container ${f.width}px, expected ${expectedWidth}px`);
        if (!near(f.content[0], (f.vw - expectedWidth) / 2 + gutter)) bad.push(`${route}: left edge ${f.content[0]}`);
        if (!near(f.header[0], f.content[0]) || !near(f.header[1], f.content[1])) bad.push(`${route}: header box ${f.header} vs content ${f.content}`);
        if (!near(f.footer[0], f.content[0]) || !near(f.footer[1], f.content[1])) bad.push(`${route}: footer box ${f.footer} vs content ${f.content}`);
      }
      expect(bad).toEqual([]);
    });
  }
});
