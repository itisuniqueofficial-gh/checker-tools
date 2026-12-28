// Verifies the security headers of a DEPLOYED site with real HTTP requests.
//   node scripts/verify-headers.js [baseUrl]        (default: https://checker.itisuniqueofficial.com)
// Effective values are compared with src/core/security-headers.js. The only tolerated differences are the ones the
// Cloudflare zone applies on top of the repo (managed "Add security headers" transform, zone HSTS); they are listed
// in ZONE_TOLERANCE and reported as notes so a change in them is visible.
import { createHash } from 'node:crypto';
import { API_SECURITY_HEADERS, PERMISSIONS_POLICY, RESOURCE_CSP, documentCsp, lintCsp } from '../src/core/security-headers.js';
import { BOOT_HASH } from './lib/templates.js';

const base = (process.argv[2] || 'https://checker.itisuniqueofficial.com').replace(/\/$/, '');
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 CheckerToolsHeaderAudit/1.0';
const problems = [];
const notes = [];
const fail = (m) => problems.push(m);
const note = (m) => { if (!notes.includes(m)) notes.push(m); };

// Differences the Cloudflare zone introduces (account-owned settings, not controlled by this repository).
const ZONE_TOLERANCE = {
  'x-frame-options': ['DENY', 'SAMEORIGIN'], // managed transform "Add security headers" forces SAMEORIGIN
  'x-xss-protection': ['0', '1; mode=block'], // same transform forces the deprecated value
};

async function get(path, { headers = {}, redirect = 'manual', method = 'GET' } = {}) {
  const res = await fetch(`${base}${path}`, { headers: { 'user-agent': UA, ...headers }, redirect, method });
  const body = method === 'HEAD' ? '' : await res.text();
  return { res, body, h: (n) => res.headers.get(n) };
}

function expectHeader(label, got, want) {
  if (got !== want) fail(`${label}: expected "${want}" but got "${got}"`);
}

function expectTolerated(label, name, got, want) {
  if (got === want) return;
  if ((ZONE_TOLERANCE[name] || []).includes(got)) { note(`${name}: "${got}" is set by the Cloudflare zone (repo value "${want}")`); return; }
  fail(`${label}: ${name} is "${got}", expected "${want}"`);
}

function noDuplicates(label, h) {
  for (const name of ['x-content-type-options', 'referrer-policy', 'x-frame-options', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'access-control-allow-origin']) {
    const v = h(name);
    if (v && v.includes(',')) fail(`${label}: ${name} appears more than once or is comma-joined: "${v}"`);
  }
  const hsts = h('strict-transport-security');
  if (hsts && (hsts.match(/max-age=/g) || []).length > 1) fail(`${label}: duplicate Strict-Transport-Security: "${hsts}"`);
  for (const leak of ['x-powered-by', 'x-aspnet-version', 'x-generator', 'x-runtime', 'via']) if (h(leak)) fail(`${label}: leaks ${leak}: ${h(leak)}`);
  const server = h('server');
  if (server && !/^cloudflare$/i.test(server)) fail(`${label}: server header exposes "${server}"`);
}

function checkHsts(label, h) {
  const v = h('strict-transport-security') || '';
  const age = Number(/max-age=(\d+)/.exec(v)?.[1] || 0);
  if (!age) fail(`${label}: Strict-Transport-Security missing`);
  else if (age < 15552000) fail(`${label}: HSTS max-age ${age} is under six months`);
  if (age && age < 31536000) note(`HSTS max-age ${age}s (< 1 year) comes from the Cloudflare zone setting; preload eligibility needs >= 31536000`);
  if (/includesubdomains/i.test(v)) note('HSTS includeSubDomains is set by the Cloudflare zone (applies to every subdomain of the zone)');
}

function checkDocument(path, { res, body, h }) {
  const label = `HTML ${path}`;
  if (res.status !== (path === '/__no_such_page__/' ? 404 : 200)) fail(`${label}: status ${res.status}`);
  const csp = h('content-security-policy') || '';
  expectHeader(`${label} CSP`, csp, documentCsp([BOOT_HASH]));
  for (const p of lintCsp(csp)) fail(`${label}: CSP ${p}`);
  expectHeader(`${label} nosniff`, h('x-content-type-options'), 'nosniff');
  expectHeader(`${label} referrer-policy`, h('referrer-policy'), 'same-origin');
  expectHeader(`${label} permissions-policy`, h('permissions-policy'), PERMISSIONS_POLICY);
  expectHeader(`${label} COOP`, h('cross-origin-opener-policy'), 'same-origin');
  expectHeader(`${label} CORP`, h('cross-origin-resource-policy'), 'same-origin');
  expectTolerated(label, 'x-frame-options', h('x-frame-options'), 'DENY');
  expectTolerated(label, 'x-xss-protection', h('x-xss-protection'), '0');
  if (h('access-control-allow-origin')) fail(`${label}: unexpected Access-Control-Allow-Origin ${h('access-control-allow-origin')}`);
  if (h('cross-origin-embedder-policy')) fail(`${label}: COEP must not be set (would block the analytics beacon)`);
  if (!/^text\/html/.test(h('content-type') || '')) fail(`${label}: content-type ${h('content-type')}`);
  checkHsts(label, h);
  noDuplicates(label, h);
  // Inline scripts present in the delivered HTML: ours must match the hash; anything else was injected by Cloudflare.
  for (const m of body.matchAll(/<script(?![^>]*(?:src=|type="application\/ld\+json"))[^>]*>([\s\S]*?)<\/script>/g)) {
    const hash = `sha256-${createHash('sha256').update(m[1]).digest('base64')}`;
    if (hash !== BOOT_HASH) note('An inline script that is not ours is injected into HTML by Cloudflare (bot detection); the CSP blocks it by design');
  }
  return body;
}

function checkApiHeaders(label, { res, h }) {
  expectHeader(`${label} CSP`, h('content-security-policy'), RESOURCE_CSP);
  expectHeader(`${label} nosniff`, h('x-content-type-options'), 'nosniff');
  expectHeader(`${label} referrer-policy`, h('referrer-policy'), API_SECURITY_HEADERS['Referrer-Policy']);
  expectHeader(`${label} CORP`, h('cross-origin-resource-policy'), 'same-origin');
  expectHeader(`${label} x-robots-tag`, h('x-robots-tag'), 'noindex');
  expectTolerated(label, 'x-frame-options', h('x-frame-options'), 'DENY');
  if (h('access-control-allow-origin')) fail(`${label}: API must not send Access-Control-Allow-Origin`);
  if (!/^application\/json/.test(h('content-type') || '')) fail(`${label}: content-type ${h('content-type')}`);
  checkHsts(label, h);
  noDuplicates(label, h);
  void res;
}

const pages = ['/', '/dns-checker/', '/whois-rdap-lookup/', '/dns-records-checker/', '/http-headers-checker/', '/http-status-checker/', '/ssl-certificate-checker/', '/nameserver-checker/', '/ip-lookup/', '/cname-checker/', '/dns-propagation-checker/', '/docs/', '/privacy/', '/__no_such_page__/'];
let homeBody = '';
for (const p of pages) {
  const r = await get(p);
  const body = checkDocument(p, r);
  if (p === '/') homeBody = body;
}

// Assets referenced by the home page.
const assetPaths = [...new Set([...homeBody.matchAll(/(?:href|src)="(\/assets\/[^"]+)"/g)].map((m) => m[1]))];
const fontPath = assetPaths.find((a) => a.endsWith('.woff2'));
const jsPath = assetPaths.find((a) => a.endsWith('.js'));
const cssPath = assetPaths.find((a) => a.endsWith('.css'));
if (!fontPath || !jsPath || !cssPath) fail('home page does not reference the expected font, script and stylesheet');
for (const [path, type] of [[cssPath, /^text\/css/], [jsPath, /javascript/], [fontPath, /^font\/woff2/]].filter(([p]) => p)) {
  const { res, h } = await get(path);
  const label = `asset ${path}`;
  if (res.status !== 200) fail(`${label}: status ${res.status}`);
  if (!type.test(h('content-type') || '')) fail(`${label}: content-type ${h('content-type')}`);
  expectHeader(`${label} nosniff`, h('x-content-type-options'), 'nosniff');
  expectHeader(`${label} CORP`, h('cross-origin-resource-policy'), 'same-origin');
  if (!/max-age=31536000/.test(h('cache-control') || '') || !/immutable/.test(h('cache-control') || '')) fail(`${label}: cache-control ${h('cache-control')}`);
  if (h('access-control-allow-origin')) fail(`${label}: unexpected Access-Control-Allow-Origin ${h('access-control-allow-origin')}`);
  noDuplicates(label, h);
}

// Public files.
for (const [path, type, cors, corp] of [['/llms.txt', /^text\/plain/, '*', 'cross-origin'], ['/openapi.json', /^application\/json/, '*', 'cross-origin'], ['/robots.txt', /^text\/plain/, null, 'cross-origin'], ['/sitemap.xml', /xml/, null, 'cross-origin'], ['/og-image.png', /^image\/png/, null, 'cross-origin'], ['/favicon.svg', /^image\/svg/, null, 'cross-origin']]) {
  const { res, h } = await get(path);
  const label = `file ${path}`;
  if (res.status !== 200) fail(`${label}: status ${res.status}`);
  if (!type.test(h('content-type') || '')) fail(`${label}: content-type ${h('content-type')}`);
  expectHeader(`${label} CSP`, h('content-security-policy'), RESOURCE_CSP);
  expectHeader(`${label} nosniff`, h('x-content-type-options'), 'nosniff');
  expectHeader(`${label} CORP`, h('cross-origin-resource-policy'), corp);
  expectHeader(`${label} ACAO`, h('access-control-allow-origin'), cors);
  noDuplicates(label, h);
}

// API: success, validation error, unknown route, cross-origin refusal.
checkApiHeaders('API success', await get('/api/dns?name=example.com&type=A'));
checkApiHeaders('API validation error', await get('/api/dns?name=bad..name'));
checkApiHeaders('API SSRF refusal', await get('/api/headers?url=http://169.254.169.254/'));
const cross = await get('/api/dns?name=example.com', { headers: { origin: 'https://evil.example' } });
if (cross.res.status !== 403) fail(`API cross-origin request returned ${cross.res.status}, expected 403`);
checkApiHeaders('API cross-origin 403', cross);
const preflight = await get('/api/dns', { method: 'OPTIONS' });
if (preflight.res.status !== 204 || preflight.h('access-control-allow-origin')) fail(`API OPTIONS: status ${preflight.res.status}, ACAO ${preflight.h('access-control-allow-origin')}`);
const post = await get('/api/dns?name=example.com', { method: 'POST' });
if (post.res.status !== 405) fail(`API POST returned ${post.res.status}, expected 405`);
const unknown = await get('/api/no-such-endpoint');
if (unknown.res.status !== 404) fail(`unknown API route returned ${unknown.res.status}`);

// HTTP -> HTTPS (only meaningful for https deployments).
if (base.startsWith('https://')) {
  try {
    const r = await fetch(base.replace('https://', 'http://') + '/', { redirect: 'manual', headers: { 'user-agent': UA } });
    const loc = r.headers.get('location') || '';
    if (![301, 302, 307, 308].includes(r.status) || !loc.startsWith('https://')) fail(`http:// does not redirect to https:// (status ${r.status}, location ${loc})`);
  } catch (e) {
    note(`http:// request failed (${e.cause?.code || e.message}); port 80 may be closed`);
  }
}

console.log(`Header verification for ${base}`);
for (const n of notes) console.log(`  note: ${n}`);
if (problems.length) {
  console.error(`FAILED (${problems.length}):\n- ${problems.join('\n- ')}`);
  process.exit(1);
}
console.log(`OK: ${pages.length} documents, 3 assets, 6 public files and 7 API responses verified.`);
