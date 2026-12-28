// Static build: copies shared source to public/ and generates every HTML page, the
// sitemap, robots.txt, llms.txt, openapi.json and _headers from the registries.
// No bundler: browsers load the ES modules directly.
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TOOLS } from '../src/core/tools.js';
import { API } from '../src/core/api-spec.js';
import { SITE } from '../src/core/constants.js';
import { assets, render404, renderDocs, renderHeaders, renderHome, renderLlms, renderOpenApi, renderPrivacy, renderRobots, renderSitemap, renderToolPage, toolUrl } from './lib/templates.js';
import { canUseGitDates, lastModified } from './lib/git-dates.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pub = join(root, 'public');
const siteUrl = (process.env.SITE_URL || SITE.url).replace(/\/$/, '');

const GENERATED = ['assets', 'sitemap.xml', 'robots.txt', 'llms.txt', 'openapi.json', 'index.html', '_headers', '404.html', 'docs', 'privacy', ...TOOLS.map((t) => t.path)];
for (const p of GENERATED) rmSync(join(pub, p), { recursive: true, force: true });

// Content-hashed asset directory: every change gets new URLs, so a stale edge or browser cache can never
// pair new HTML with old CSS/JS, and the files can be cached as immutable.
const listFiles = (dir) => readdirSync(dir).sort().flatMap((n) => { const p = join(dir, n); return statSync(p).isDirectory() ? listFiles(p) : [p]; });
const hash = createHash('sha256');
for (const f of listFiles(join(root, 'src'))) hash.update(f.slice(root.length)).update(readFileSync(f));
const assetHash = hash.digest('hex').slice(0, 10);
assets.base = `/assets/${assetHash}`;
cpSync(join(root, 'src'), join(pub, assets.base, 'js'), { recursive: true, filter: (s) => !s.includes('/src/styles') });
cpSync(join(root, 'src/styles'), join(pub, assets.base), { recursive: true });
// styles live at <hash>/css/site.css
mkdirSync(join(pub, assets.base, 'css'), { recursive: true });
cpSync(join(pub, assets.base, 'site.css'), join(pub, assets.base, 'css/site.css'));
rmSync(join(pub, assets.base, 'site.css'));

const write = (rel, text) => {
  const file = join(pub, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
};

for (const tool of TOOLS) {
  if (!existsSync(join(root, 'src/tools', tool.id, 'index.js'))) throw new Error(`Missing client module for tool "${tool.id}"`);
  write(`${toolUrl(tool).slice(1)}index.html`, renderToolPage(tool, siteUrl));
}
write('index.html', renderHome(siteUrl));
write('docs/index.html', renderDocs(siteUrl));
write('privacy/index.html', renderPrivacy(siteUrl));
write('404.html', render404(siteUrl));

// lastmod only when git history is complete (a shallow clone would give every page the same, misleading date).
const dates = canUseGitDates();
const shared = ['scripts/lib/templates.js', 'src/core/tools.js', 'public/assets/css/site.css'];
const mod = (files) => (dates ? lastModified(files) : null);
const pages = [
  { path: '/', lastmod: mod([...shared, 'src/core/constants.js']) },
  ...TOOLS.map((t) => ({
    path: toolUrl(t),
    lastmod: mod([...shared, `src/tools/${t.id}`, ...API.filter((a) => a.tool === t.id).map((a) => `functions/api/${a.id}.js`)]),
  })),
  { path: '/docs/', lastmod: mod([...shared, 'src/core/api-spec.js']) },
  { path: '/privacy/', lastmod: mod(shared) },
];
write('sitemap.xml', renderSitemap(siteUrl, pages));
write('robots.txt', renderRobots(siteUrl));
write('llms.txt', renderLlms(siteUrl));
write('openapi.json', `${renderOpenApi(siteUrl)}\n`);
write('_headers', renderHeaders());
console.log(`Built ${pages.length} indexable pages for ${siteUrl} (assets ${assets.base})${dates ? '' : ' (no lastmod: shallow git history)'}`);
