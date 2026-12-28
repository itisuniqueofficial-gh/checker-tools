// Static build: copies shared source to public/ and generates every HTML page, the
// sitemap, robots.txt, llms.txt, openapi.json and _headers from the registries.
// No bundler: browsers load the ES modules directly.
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TOOLS } from '../src/core/tools.js';
import { ACTIVE_CATEGORIES } from './lib/templates.js';
import { SITE } from '../src/core/constants.js';
import { hubUrl } from '../src/core/tools.js';
import { assets, renderHub, renderToolsIndex, render404, renderDocs, renderHeaders, renderHome, renderLlms, renderOpenApi, renderPrivacy, renderRobots, renderSitemap, renderToolPage, toolUrl } from './lib/templates.js';
import { canUseGitDates, lastModified } from './lib/git-dates.js';
import { buildVendors, vendorFingerprint } from './lib/vendor.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pub = join(root, 'public');
const siteUrl = (process.env.SITE_URL || SITE.url).replace(/\/$/, '');

const GENERATED = ['assets', 'sitemap.xml', 'robots.txt', 'llms.txt', 'openapi.json', 'index.html', '_headers', '404.html', 'docs', 'privacy', 'tools', ...ACTIVE_CATEGORIES.map((c) => c.path), ...TOOLS.map((t) => t.path)];
for (const p of GENERATED) rmSync(join(pub, p), { recursive: true, force: true });

// Content-hashed asset directory: every change gets new URLs, so a stale edge or browser cache can never
// pair new HTML with old CSS/JS, and the files can be cached as immutable.
const FONT = join(root, 'node_modules/@fontsource-variable/inter');
const FONT_FILE = 'inter-latin-wght-normal.woff2';
const listFiles = (dir) => readdirSync(dir).sort().flatMap((n) => { const p = join(dir, n); return statSync(p).isDirectory() ? listFiles(p) : [p]; });
const hash = createHash('sha256');
for (const f of listFiles(join(root, 'src'))) hash.update(f.slice(root.length)).update(readFileSync(f));
hash.update(readFileSync(join(FONT, 'files', FONT_FILE)));
hash.update(vendorFingerprint());
const assetHash = hash.digest('hex').slice(0, 10);
assets.base = `/assets/${assetHash}`;
// Server-only code (Workers handlers, services, provider adapters, the catalog) is never shipped to browsers.
const SERVER_ONLY_DIRS = ['styles', 'server', 'services', 'providers', 'catalog'].map((d) => join(root, 'src', d));
const SERVER_ONLY_FILES = ['api-spec.js', 'tools.js', 'response.js', 'security-headers.js', 'http-util.js', 'x509.js', 'cache.js'].map((f) => join(root, 'src/core', f));
cpSync(join(root, 'src'), join(pub, assets.base, 'js'), { recursive: true, filter: (src) => !SERVER_ONLY_DIRS.some((d) => src === d || src.startsWith(`${d}/`)) && !SERVER_ONLY_FILES.includes(src) });

// Vendored libraries (client tools) are bundled next to the copied modules: src/core/vendor.js imports ../vendor/<name>.js.
await buildVendors(join(pub, assets.base, 'js/vendor'));

/** Inline `@import "x.css";` lines recursively, preserving order, so the browser fetches one stylesheet. */
const bundleCss = (file, seen = new Set()) => {
  const path = resolve(file);
  if (seen.has(path)) throw new Error(`Circular CSS import: ${path}`);
  seen.add(path);
  return readFileSync(path, 'utf8').replace(/@import\s+"([^"]+)";\s*/g, (_, rel) => `${bundleCss(join(dirname(path), rel), new Set(seen)).trim()}\n\n`);
};
mkdirSync(join(pub, assets.base, 'css'), { recursive: true });
// Comments document the source; the served file drops them (no string in our CSS contains "/*").
const servedCss = bundleCss(join(root, 'src/styles/main.css')).replace(/\/\*[\s\S]*?\*\//g, '').replace(/\n\s*\n+/g, '\n');
writeFileSync(join(pub, assets.base, 'css/main.css'), `${servedCss.trim()}\n`);

mkdirSync(join(pub, assets.base, 'fonts'), { recursive: true });
cpSync(join(FONT, 'files', FONT_FILE), join(pub, assets.base, 'fonts', FONT_FILE));
cpSync(join(FONT, 'LICENSE'), join(pub, assets.base, 'fonts', 'Inter-LICENSE.txt'));

const write = (rel, text) => {
  const file = join(pub, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
};

// No placeholder pages: every published tool must have a real implementation.
const { HANDLERS } = await import('../src/server/index.js');
for (const tool of TOOLS) {
  const where = tool.mode === 'legacy' ? join(root, 'src/tools', tool.id, 'index.js') : tool.mode === 'client' ? join(root, 'src/client-tools', `${tool.id}.js`) : null;
  if (where && !existsSync(where)) throw new Error(`Tool "${tool.id}" has no implementation (${where})`);
  if (tool.mode === 'server' && typeof HANDLERS[tool.id] !== 'function') throw new Error(`Tool "${tool.id}" has no server handler`);
  write(`${toolUrl(tool).slice(1)}index.html`, renderToolPage(tool, siteUrl));
}
for (const c of ACTIVE_CATEGORIES) write(`${c.path}/index.html`, renderHub(c, siteUrl));
write('tools/index.html', renderToolsIndex(siteUrl));
write('index.html', renderHome(siteUrl));
write('docs/index.html', renderDocs(siteUrl));
write('privacy/index.html', renderPrivacy(siteUrl));
write('404.html', render404(siteUrl));

// lastmod only when git history is complete (a shallow clone would give every page the same, misleading date).
const dates = canUseGitDates();
const shared = ['scripts/lib/templates.js', 'src/core/tools.js', 'src/styles/main.css'];
const mod = (files) => (dates ? lastModified(files) : null);
const toolFiles = (t) => (t.mode === 'legacy' ? [`src/tools/${t.id}`, `functions/api/${t.id}.js`] : [t.mode === 'client' ? `src/client-tools/${t.id}.js` : 'src/server/checks', 'src/catalog']);
const pages = [
  { path: '/', lastmod: mod([...shared, 'src/core/constants.js']) },
  { path: '/tools/', lastmod: mod([...shared, 'src/catalog']) },
  ...ACTIVE_CATEGORIES.map((c) => ({ path: hubUrl(c), lastmod: mod([...shared, 'src/catalog']) })),
  ...TOOLS.map((t) => ({ path: toolUrl(t), lastmod: mod([...shared, ...toolFiles(t)]) })),
  { path: '/docs/', lastmod: mod([...shared, 'src/core/api-spec.js']) },
  { path: '/privacy/', lastmod: mod(shared) },
];
write('sitemap.xml', renderSitemap(siteUrl, pages));
write('robots.txt', renderRobots(siteUrl));
write('llms.txt', renderLlms(siteUrl));
write('openapi.json', `${renderOpenApi(siteUrl)}\n`);
write('_headers', renderHeaders());
console.log(`Built ${pages.length} indexable pages for ${siteUrl} (assets ${assets.base})${dates ? '' : ' (no lastmod: shallow git history)'}`);
