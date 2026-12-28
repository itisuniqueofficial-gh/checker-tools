// Static build: copies shared source to public/, vendors Font Awesome, and
// generates HTML pages, sitemap and headers from the tool registry.
// No bundler: browsers load the ES modules directly.
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TOOLS } from '../src/core/tools.js';
import { SITE } from '../src/core/constants.js';
import { render404, renderHeaders, renderHome, renderSitemap, renderToolPage, toolUrl } from './lib/templates.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pub = join(root, 'public');
const siteUrl = (process.env.SITE_URL || SITE.url).replace(/\/$/, '');

for (const p of ['assets/js', 'assets/vendor', 'sitemap.xml', 'index.html', '_headers', '404.html', ...TOOLS.map((t) => t.path)]) {
  rmSync(join(pub, p), { recursive: true, force: true });
}

cpSync(join(root, 'src'), join(pub, 'assets/js'), { recursive: true });

const fa = join(root, 'node_modules/@fortawesome/fontawesome-free');
const faOut = join(pub, 'assets/vendor/fontawesome');
mkdirSync(join(faOut, 'css'), { recursive: true });
mkdirSync(join(faOut, 'webfonts'), { recursive: true });
for (const f of ['fontawesome.min.css', 'solid.min.css']) cpSync(join(fa, 'css', f), join(faOut, 'css', f));
for (const f of readdirSync(join(fa, 'webfonts'))) {
  if (f.startsWith('fa-solid-900') && f.endsWith('.woff2')) cpSync(join(fa, 'webfonts', f), join(faOut, 'webfonts', f));
}
if (existsSync(join(fa, 'LICENSE.txt'))) cpSync(join(fa, 'LICENSE.txt'), join(faOut, 'LICENSE.txt'));

const write = (rel, text) => {
  const file = join(pub, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
};
write('index.html', renderHome(siteUrl));
write('404.html', render404(siteUrl));
for (const tool of TOOLS) {
  if (!existsSync(join(root, 'src/tools', tool.id, 'index.js'))) throw new Error(`Missing client module for tool "${tool.id}"`);
  write(`${toolUrl(tool).slice(1)}index.html`, renderToolPage(tool, siteUrl));
}
write('sitemap.xml', renderSitemap(siteUrl, new Date().toISOString().slice(0, 10)));
write('_headers', renderHeaders());
console.log(`Built ${TOOLS.length} tool pages for ${siteUrl}`);
