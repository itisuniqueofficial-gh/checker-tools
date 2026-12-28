// Visual review: full-page screenshots of every page type at the six reference widths, uploaded by CI as an artifact.
// Runs only when SCREENSHOTS=1 (the CI screenshot step); it asserts nothing beyond the pages rendering.
import { test } from '@playwright/test';
import { LONG_REPORT } from './fixtures.js';

test.skip(!process.env.SCREENSHOTS, 'screenshots are taken only by the CI screenshot step');

const WIDTHS = [320, 375, 768, 1024, 1440, 1920];
const run = (fill) => async (page) => {
  for (const [name, value] of Object.entries(fill)) await page.fill(`[name="${name}"]`, value);
  await page.click('#submit-btn');
  await page.waitForFunction(() => ['result', 'error'].includes(document.getElementById('results').dataset.state));
};
const PAGES = [
  ['home', '/'],
  ['tools', '/tools/'],
  ['hub', '/dns-network-tools/'],
  ['tool-empty', '/http-headers-checker/'],
  ['tool-long-result', '/redirect-checker/', async (page) => { await page.route('**/api/check/**', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(LONG_REPORT) })); await run({ url: 'example.com' })(page); }],
  ['tool-error', '/cache-checker/', async (page) => { await page.route('**/api/check/**', (r) => r.fulfill({ status: 429, contentType: 'application/json', body: '{"ok":false,"error":{"code":"RATE_LIMITED","message":"Rate limit exceeded. Retry in 42s."}}' })); await run({ url: 'example.com' })(page); }],
  ['tool-validation', '/dns-checker/', async (page) => { await page.fill('[name=name]', 'not a domain'); await page.click('#submit-btn'); }],
  ['tool-client', '/jwt-decoder/', async (page) => { await page.click('#example-btn'); await page.click('#submit-btn'); await page.waitForFunction(() => document.getElementById('results').dataset.state === 'result'); }],
  ['tool-legacy-result', '/dns-checker/', async (page) => { await page.route('**/api/dns*', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, query: { name: 'example.com' }, results: [{ name: 'example.com', type: 'TXT', resolver: 'Cloudflare (1.1.1.1)', source: 'https://cloudflare-dns.com/dns-query', status: 'NOERROR', timeMs: 12, answers: [{ name: 'example.com', type: 'TXT', ttl: 300, value: `v=spf1 ${'include:_spf.very-long-provider.example '.repeat(6)}-all` }] }] }) })); await run({ name: 'example.com' })(page); }],
  ['docs', '/docs/'],
  ['privacy', '/privacy/'],
];

for (const w of WIDTHS) {
  test(`screenshots at ${w}px`, async ({ page }) => {
    test.setTimeout(120000);
    await page.setViewportSize({ width: w, height: 900 });
    for (const [name, path, act] of PAGES) {
      await page.goto(path);
      if (act) await act(page);
      await page.screenshot({ path: `test-results/screens/${w}-${name}.png`, fullPage: true });
    }
    await page.goto('/');
    await page.click('.menu-toggle');
    await page.screenshot({ path: `test-results/screens/${w}-menu-open.png` });
  });
}
