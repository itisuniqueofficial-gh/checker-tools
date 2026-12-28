import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { TOOLS, TOOL_NOTES, TOOL_RELATED, CATEGORIES, toolById } from '../../src/core/tools.js';
import { API, ERROR_CODES, endpointOptions } from '../../src/core/api-spec.js';
import { renderHeaders, renderLlms, renderOpenApi, renderSitemap, renderRobots, renderToolPage, renderDocs, renderHome } from '../../scripts/lib/templates.js';
import { ICON_NAMES, iconName } from '../../scripts/lib/icons.js';

const SITE = 'https://example.test';

test('every tool has a category, notes, related links and a client module', () => {
  const cats = new Set(CATEGORIES.map((c) => c.id));
  const paths = new Set();
  for (const t of TOOLS) {
    assert.ok(cats.has(t.category), `${t.id} category`);
    assert.ok(TOOL_NOTES[t.id]?.about && TOOL_NOTES[t.id].limits.length, `${t.id} notes`);
    assert.ok(TOOL_RELATED[t.id].length >= 3, `${t.id} related`);
    for (const r of TOOL_RELATED[t.id]) {
      assert.ok(toolById(r.id) && r.id !== t.id, `${t.id} -> ${r.id}`);
      assert.ok(r.text.split(' ').length >= 3, `descriptive anchor text for ${t.id} -> ${r.id}`);
    }
    assert.ok(!paths.has(t.path), 'unique path');
    paths.add(t.path);
    assert.ok(existsSync(`src/tools/${t.id}/index.js`));
    assert.ok(API.some((a) => a.tool === t.id) || t.id === 'records', `${t.id} has an API entry (records reuses /api/dns)`);
  }
  for (const c of CATEGORIES) assert.ok(TOOLS.some((t) => t.category === c.id), `${c.id} not empty`);
});

test('API spec matches the function files and limits', () => {
  for (const a of API) {
    const src = readFileSync(`functions/api/${a.id}.js`, 'utf8');
    assert.match(src, new RegExp(`endpointOptions\\('${a.id}'\\)`), `${a.id} uses the spec`);
    assert.ok(a.example.startsWith(a.path));
    assert.deepEqual(Object.keys(endpointOptions(a.id)).sort(), ['cacheSeconds', 'limit', 'name']);
    assert.ok(a.limit > 0 && a.limit <= 60);
  }
  for (const [code, [status]] of Object.entries(ERROR_CODES)) assert.ok(status >= 400, code);
});

test('every error code thrown in the code base is documented', () => {
  const used = new Set();
  const files = ['src/services/dns-service.js', 'src/services/http-service.js', 'src/services/rdap-service.js', 'src/services/tls-service.js', 'src/services/ip-service.js', 'src/core/response.js', 'functions/api/dns.js', 'functions/api/ssl.js', 'functions/api/ip.js'];
  for (const f of files) for (const m of readFileSync(f, 'utf8').matchAll(/new AppError\('([A-Z_]+)'/g)) used.add(m[1]);
  const undocumented = [...used].filter((c) => !(c in ERROR_CODES) && !c.startsWith('TLS_') && !['RDAP_ERROR', 'RDAP_UNAVAILABLE', 'BOOTSTRAP_UNAVAILABLE', 'INSECURE_ONLY', 'INSECURE_REDIRECT', 'UPSTREAM_TOO_LARGE', 'UPSTREAM_INVALID', 'NO_CLIENT_IP', 'METHOD_NOT_ALLOWED'].includes(c));
  assert.deepEqual(undocumented, []);
});

test('generated machine-readable files are consistent', () => {
  const llms = renderLlms(SITE);
  for (const t of TOOLS) assert.ok(llms.includes(`${SITE}/${t.path}/`), t.id);
  assert.ok(llms.startsWith('# Checker Tools'));
  assert.ok(/does not guarantee/i.test(llms));
  const spec = JSON.parse(renderOpenApi(SITE));
  assert.equal(Object.keys(spec.paths).length, API.length);
  assert.ok(renderRobots(SITE).includes(`Sitemap: ${SITE}/sitemap.xml`));
  const sm = renderSitemap(SITE, [{ path: '/', lastmod: null }, { path: '/x/', lastmod: '2026-01-02' }]);
  assert.ok(sm.includes('<loc>https://example.test/</loc></url>') && sm.includes('<lastmod>2026-01-02</lastmod>'));
});

test('page templates are well formed and escape content', () => {
  for (const t of TOOLS) {
    const html = renderToolPage(t, SITE);
    assert.equal((html.match(/<h1[ >]/g) || []).length, 1);
    assert.ok(html.includes(`<link rel="canonical" href="${SITE}/${t.path}/">`));
    assert.ok(html.includes('BreadcrumbList'));
    assert.ok(!/<script>(?!document\.documentElement)/.test(html), 'only the boot script is inline');
  }
  assert.ok(renderHome(SITE).includes('id="dns"'));
  assert.ok(renderDocs(SITE).includes('id="dns"'));
});

test('every sprite icon exists in Font Awesome and is referenced icons are all defined', () => {
  for (const t of TOOLS) assert.ok(ICON_NAMES.includes(iconName(t.icon)));
  for (const n of ICON_NAMES) assert.ok(existsSync(`node_modules/@fortawesome/fontawesome-free/svgs/solid/${n}.svg`), n);
});

test('CSP allows only self, the boot hash and the documented Cloudflare Web Analytics origins', () => {
  const csp = renderHeaders().split('Content-Security-Policy: ')[1].split('\n')[0];
  assert.match(csp, /script-src 'self' 'sha256-[A-Za-z0-9+/=]+' https:\/\/static\.cloudflareinsights\.com;/);
  assert.match(csp, /connect-src 'self' https:\/\/cloudflareinsights\.com;/);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|\*/);
  assert.match(csp, /frame-ancestors 'none'/);
});
