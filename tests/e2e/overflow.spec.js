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
const LONG_URL = `https://${'very-long-subdomain-name.'.repeat(4)}example.com/${'path/segment-without-breaks-'.repeat(6)}?query=${'x'.repeat(120)}`;
const HASH = 'a3f5c9d1e7b2'.repeat(11);
const JSON_TEXT = JSON.stringify({ deeply: { nested: { array: Array.from({ length: 6 }, (_, i) => ({ id: i, url: LONG_URL, hash: HASH })) } } }, null, 2);

const LONG_REPORT = {
  ok: true, tool: 'fixture', status: 'warn', target: LONG_URL, checkedAt: new Date().toISOString(), durationMs: 1234, vantage: 'Cloudflare TEST', subrequests: 3,
  headline: `Fixture result for overflow testing with a long target ${LONG_URL}`,
  findings: [
    { severity: 'high', title: `A finding whose title contains an unbreakable token ${HASH}`, evidence: `Header: content-security-policy: default-src 'self' ${LONG_URL} ${LONG_URL}`, remediation: `Change ${LONG_URL} to something shorter.` },
    { severity: 'info', title: 'Second finding', evidence: HASH },
  ],
  sections: [
    { type: 'kv', title: 'Key values', rows: [['Final URL', LONG_URL, true], ['SHA-512', HASH, true], ['TXT record', `v=spf1 ${'include:_spf.very-long-provider-name.example '.repeat(8)}-all`, true]] },
    { type: 'table', title: 'Wide table', columns: ['#', 'Status', 'URL', 'Header value', 'Record', 'Time'].map((label, i) => ({ key: `c${i}`, label, mono: i > 1 })), rows: Array.from({ length: 4 }, (_, r) => ({ c0: r + 1, c1: { text: '301', kind: 'warn' }, c2: LONG_URL, c3: `max-age=31536000; includeSubDomains; preload; ${HASH}`, c4: `${HASH}.ip6.arpa`, c5: '12 ms' })) },
    { type: 'list', title: 'List', items: [LONG_URL, HASH] },
    { type: 'code', title: 'JSON', text: JSON_TEXT },
    { type: 'text', title: 'Text', text: `${HASH}${HASH}` },
    { type: 'serp', title: 'Preview', url: LONG_URL, title_text: HASH, description: LONG_URL },
  ],
  providers: [{ name: 'Fixture provider', status: 'ok', note: LONG_URL }],
  unavailable: [{ what: 'Something', reason: LONG_URL }],
  notes: [`Note with ${LONG_URL}`],
};

const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test.describe('no horizontal page scroll on any page', () => {
  for (const w of WIDTHS) {
    test(`all ${ROUTES.length} sitemap pages at ${w}px`, async ({ page }) => {
      test.setTimeout(ROUTES.length * 2000);
      await page.setViewportSize({ width: w, height: 900 });
      const bad = [];
      for (const route of ROUTES) {
        await page.goto(route);
        const o = await overflow(page);
        if (o > 0) bad.push(`${route} (+${o}px)`);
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

  test('flat style: no shadows, gradients or radius above 4px anywhere', async ({ page }) => {
    const bad = [];
    for (const path of ['/', '/tools/', '/dns-network-tools/', '/redirect-checker/', '/docs/', '/privacy/']) {
      await page.goto(path);
      bad.push(...await page.evaluate(() => [...document.querySelectorAll('body *')].flatMap((el) => {
        const s = getComputedStyle(el);
        const out = [];
        if (s.boxShadow !== 'none') out.push(`shadow on ${el.tagName}.${el.className}`);
        if (/gradient/.test(s.backgroundImage)) out.push(`gradient on ${el.tagName}.${el.className}`);
        if (['borderTopLeftRadius', 'borderTopRightRadius', 'borderBottomLeftRadius', 'borderBottomRightRadius'].some((k) => parseFloat(s[k]) > 4)) out.push(`radius ${s.borderRadius} on ${el.tagName}.${el.className}`);
        return out.map((o) => `${location.pathname}: ${o}`);
      })));
    }
    expect([...new Set(bad)]).toEqual([]);
  });
});
