import { readFileSync } from 'node:fs';

export const VIEWPORTS = [
  { name: '320', width: 320, height: 640 },
  { name: '360', width: 360, height: 740 },
  { name: '375', width: 375, height: 667 },
  { name: '390', width: 390, height: 844 },
  { name: '430', width: 430, height: 932 },
  { name: '768', width: 768, height: 1024 },
  { name: '1024', width: 1024, height: 768 },
  { name: '1280', width: 1280, height: 800 },
  { name: '1440', width: 1440, height: 900 },
  { name: '1920', width: 1920, height: 1080 },
  { name: '2560-ultrawide', width: 2560, height: 1080 },
];

/** Pairs of elements inside `selectors` groups that overlap by more than 2px in both axes. */
export const findOverlaps = () => {
  const groups = ['.header-bar > *', '.header-nav > *', '.tool-form > *', '.actions > *', '.footer-grid > *', '.footer-bottom > *', '.menu-grid > *', '.tool-grid > *', '.tool-docs > *', '.result-head > *', '.result-tools > *'];
  const out = [];
  for (const sel of groups) {
    const els = [...document.querySelectorAll(sel)].filter((e) => e.getBoundingClientRect().width > 0 && getComputedStyle(e).visibility !== 'hidden');
    for (let i = 0; i < els.length; i++) {
      for (let j = i + 1; j < els.length; j++) {
        const a = els[i].getBoundingClientRect();
        const b = els[j].getBoundingClientRect();
        const w = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (w > 2 && h > 2) out.push(`${sel}: ${els[i].className || els[i].tagName} overlaps ${els[j].className || els[j].tagName}`);
      }
    }
  }
  return out;
};

/** Routes come from the generated sitemap, so new pages are covered automatically. */
/** Local-only: a distinct client address per worker stops the local per-client API rate limit from interfering. Cloudflare rejects spoofed CF-Connecting-IP headers, so it is never sent to a live site. */
export const clientIpHeaders = (n) => (process.env.PW_BASE_URL ? {} : { 'cf-connecting-ip': `198.51.100.${n}` });

export const ROUTES = [...readFileSync('public/sitemap.xml', 'utf8').matchAll(/<loc>https?:\/\/[^/]+(\/[^<]*)<\/loc>/g)].map((m) => m[1]);

/** Real inputs for every tool (queries go to real public services). */
export const TOOL_CASES = [
  { path: '/dns-checker/', fill: { name: 'cloudflare.com', legacy: true }, expect: /A records/ },
  { path: '/whois-rdap-lookup/', fill: { name: 'example.org', legacy: true }, expect: /Registrar/ },
  { path: '/dns-records-checker/', fill: { name: 'cloudflare.com', legacy: true }, expect: /Records/ },
  { path: '/http-headers-checker/', fill: { url: 'https://example.com', legacy: true }, expect: /Security headers/ },
  { path: '/http-status-checker/', fill: { url: 'http://github.com', legacy: true }, expect: /Redirect chain/ },
  { path: '/ssl-certificate-checker/', fill: { host: 'github.com', legacy: true }, expect: /Leaf certificate/ },
  { path: '/nameserver-checker/', fill: { name: 'cloudflare.com', legacy: true }, expect: /Authoritative nameservers/ },
  { path: '/ip-lookup/', fill: { ip: '8.8.8.8', legacy: true }, expect: /AS15169/ },
  { path: '/cname-checker/', fill: { name: 'www.github.com', legacy: true }, expect: /CNAME chain/ },
  { path: '/dns-propagation-checker/', fill: { name: 'example.com', legacy: true }, expect: /answers for example\.com/ },
  // one representative of every other category (server tools hit real services; the word counter runs in the browser)
  { path: '/redirect-checker/', fill: { url: 'http://github.com' }, expect: /Request chain/ },
  { path: '/meta-tag-checker/', fill: { url: 'https://example.org' }, expect: /Essentials/ },
  { path: '/http-security-headers-checker/', fill: { url: 'https://github.com' }, expect: /Security headers/ },
  { path: '/mx-lookup/', fill: { domain: 'github.com' }, expect: /Mail servers/ },
  { path: '/ai-crawler-checker/', fill: { url: 'https://www.cloudflare.com' }, expect: /Access for/ },
  { path: '/word-counter/', fill: { text: 'Hello world. Two short sentences.' }, expect: /Counts/, client: true },
];

// Against a live Cloudflare-served site (PW_BASE_URL) Cloudflare injects scripts of its own: Web Analytics beacons and an inline
// bot-detection script whose body changes on every request (so no CSP hash can allow it). Those messages are not the site's.
// Local and CI runs use wrangler, which injects nothing, and stay fully strict.
const REMOTE = Boolean(process.env.PW_BASE_URL);
const CLOUDFLARE_INJECTED = [/cloudflareinsights\.com/, /Executing inline script violates the following Content Security Policy/, /^Failed to load resource: net::ERR_CONNECTION_REFUSED$/];
const ignorable = (text) => REMOTE && CLOUDFLARE_INJECTED.some((re) => re.test(text));

export function watchConsole(page) {
  const errors = [];
  const add = (label, raw) => { if (!ignorable(raw)) errors.push(`${label}: ${raw}`); };
  page.on('console', (m) => { if (m.type() === 'error') add('console', m.text()); });
  page.on('pageerror', (e) => add('pageerror', e.message));
  page.on('requestfailed', (r) => { if (!r.failure()?.errorText.includes('ABORTED')) add('requestfailed', `${r.url()} ${r.failure()?.errorText}`); });
  page.on('response', (r) => { if (r.status() >= 400 && !r.url().includes('/api/')) add('http', `${r.status()}: ${r.url()}`); });
  return errors;
}

export async function runTool(page, { path, fill }) {
  await page.goto(path);
  for (const [name, value] of Object.entries(fill)) await page.fill(`[name="${name}"]`, value);
  await page.click('#submit-btn');
  await page.waitForFunction(() => ['result', 'error'].includes(document.getElementById('results').dataset.state), null, { timeout: 40000 });
}

export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
