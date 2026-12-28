import { readFileSync } from 'node:fs';

export const VIEWPORTS = [
  { name: '320', width: 320, height: 640 },
  { name: '375', width: 375, height: 667 },
  { name: '768-portrait', width: 768, height: 1024 },
  { name: '1024-landscape', width: 1024, height: 768 },
  { name: '1440', width: 1440, height: 900 },
  { name: '1920', width: 1920, height: 1080 },
  { name: '2560-ultrawide', width: 2560, height: 1080 },
];

/** Routes come from the generated sitemap, so new pages are covered automatically. */
export const ROUTES = [...readFileSync('public/sitemap.xml', 'utf8').matchAll(/<loc>https?:\/\/[^/]+(\/[^<]*)<\/loc>/g)].map((m) => m[1]);

/** Real inputs for every tool (queries go to real public services). */
export const TOOL_CASES = [
  { path: '/dns-checker/', fill: { name: 'cloudflare.com' }, expect: /A records/ },
  { path: '/whois-rdap-lookup/', fill: { name: 'example.org' }, expect: /Registrar/ },
  { path: '/dns-records-checker/', fill: { name: 'cloudflare.com' }, expect: /Records/ },
  { path: '/http-headers-checker/', fill: { url: 'https://example.com' }, expect: /Security headers/ },
  { path: '/http-status-checker/', fill: { url: 'http://github.com' }, expect: /Redirect chain/ },
  { path: '/ssl-certificate-checker/', fill: { host: 'github.com' }, expect: /Leaf certificate/ },
  { path: '/nameserver-checker/', fill: { name: 'cloudflare.com' }, expect: /Authoritative nameservers/ },
  { path: '/ip-lookup/', fill: { ip: '8.8.8.8' }, expect: /AS15169/ },
  { path: '/cname-checker/', fill: { name: 'www.github.com' }, expect: /CNAME chain/ },
  { path: '/dns-propagation-checker/', fill: { name: 'example.com' }, expect: /answers for example\.com/ },
];

export function watchConsole(page) {
  const errors = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('requestfailed', (r) => { if (!r.failure()?.errorText.includes('ABORTED')) errors.push(`requestfailed: ${r.url()} ${r.failure()?.errorText}`); });
  page.on('response', (r) => { if (r.status() >= 400 && !r.url().includes('/api/')) errors.push(`http ${r.status()}: ${r.url()}`); });
  return errors;
}

export async function runTool(page, { path, fill }) {
  await page.goto(path);
  for (const [name, value] of Object.entries(fill)) await page.fill(`[name="${name}"]`, value);
  await page.click('#submit-btn');
  await page.waitForFunction(() => ['result', 'error'].includes(document.getElementById('results').dataset.state), null, { timeout: 40000 });
}

export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
