// Cloudflare Pages compatibility checks on the repository and the build output.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

const problems = [];
const fail = (m) => problems.push(m);

// 1. Configuration
const toml = readFileSync('wrangler.toml', 'utf8');
if (!/pages_build_output_dir\s*=\s*"public"/.test(toml)) fail('wrangler.toml must set pages_build_output_dir = "public"');
if (!/compatibility_date\s*=/.test(toml)) fail('wrangler.toml must set compatibility_date');
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
if (!pkg.scripts?.build) fail('package.json needs a build script');

// 2. Build output exists and is complete
for (const f of ['index.html', '404.html', 'docs/index.html', 'privacy/index.html', 'sitemap.xml', 'robots.txt', 'llms.txt', 'openapi.json', '_headers', '_routes.json', 'favicon.svg', 'og-image.png']) {
  if (!existsSync(join('public', f))) fail(`public/${f} missing (run npm run build)`);
}
const routes = JSON.parse(readFileSync('public/_routes.json', 'utf8'));
if (routes.version !== 1 || !routes.include?.includes('/api/*')) fail('_routes.json must route /api/* to Functions');

// 3. Functions: one onRequest export each, no Node built-ins, no secrets
const NODE_IMPORT = /from\s+['"](node:[^'"]+|fs|path|child_process|net|http|https|crypto|os|stream)['"]/;
const walk = (dir, out = []) => {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (p.endsWith('.js')) out.push(p);
  }
  return out;
};
for (const f of walk('functions')) {
  const src = readFileSync(f, 'utf8');
  if (!/export (const|async function|function) onRequest/.test(src)) fail(`${f} must export onRequest`);
  if (NODE_IMPORT.test(src)) fail(`${f} imports a Node built-in`);
}
for (const f of walk('src')) {
  if (NODE_IMPORT.test(readFileSync(f, 'utf8'))) fail(`${f} imports a Node built-in (src/ runs in Workers and browsers)`);
}

const headers = existsSync('public/_headers') ? readFileSync('public/_headers', 'utf8') : '';
// 4. HTML: internal links resolve, no inline script/style/handlers (CSP)
const htmlFiles = [];
(function collect(dir) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) { if (n !== 'assets') collect(p); } else if (p.endsWith('.html')) htmlFiles.push(p);
  }
})('public');
const resolves = (href) => {
  const clean = href.split('#')[0].split('?')[0];
  if (!clean || clean === '/') return existsSync('public/index.html');
  const p = join('public', clean);
  return existsSync(p) && (statSync(p).isFile() || existsSync(join(p, 'index.html')));
};
for (const f of htmlFiles) {
  const html = readFileSync(f, 'utf8');
  for (const m of html.matchAll(/(?:href|src)="(\/[^"]*)"/g)) if (!resolves(m[1])) fail(`${f}: broken internal reference ${m[1]}`);
  for (const m of html.matchAll(/href="([^"]+)"/g)) if (/^javascript:/i.test(m[1])) fail(`${f}: javascript: URL`);
  // The only allowed inline script is the one-line `js` class setter, whose hash is in the CSP.
  const inline = [...html.matchAll(/<script(?![^>]*(?:src=|type="application\/ld\+json"))[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  for (const body of inline) {
    const hash = `sha256-${createHash('sha256').update(body).digest('base64')}`;
    if (!headers.includes(`'${hash}'`)) fail(`${f}: inline script is not covered by the CSP hash`);
  }
  if (/<style[\s>]/.test(html) || /\sstyle="/.test(html)) fail(`${f}: inline style violates CSP`);
  if (/\son[a-z]+="/.test(html)) fail(`${f}: inline event handler violates CSP`);
  for (const [tag, re] of [['title', /<title>[^<]+<\/title>/], ['description', /<meta name="description" content="[^"]+"/], ['canonical', /<link rel="canonical" href="https?:\/\/[^"]+"/], ['og:title', /property="og:title"/], ['h1', /<h1[ >]/]]) {
    if (!re.test(html)) fail(`${f}: missing ${tag}`);
  }
}
if (!/script-src 'self' '[^']+' https:\/\/static\.cloudflareinsights\.com;/.test(headers)) fail('_headers: CSP script-src must be self + boot hash + static.cloudflareinsights.com only');
if (/unsafe-inline|unsafe-eval/.test(headers)) fail('_headers: CSP must not contain unsafe-inline or unsafe-eval');
// 5. Module graph: every relative import in the copied client code exists
const assetDirs = readdirSync('public/assets');
if (assetDirs.length !== 1) fail('public/assets must contain exactly one hashed build directory');
const assetRoot = join('public/assets', assetDirs[0]);
if (!existsSync(join(assetRoot, 'css/main.css'))) fail('hashed css/main.css missing');
if (!existsSync(join(assetRoot, 'fonts/inter-latin-wght-normal.woff2'))) fail('self-hosted font missing');
if (/@import/.test(readFileSync(join(assetRoot, 'css/main.css'), 'utf8'))) fail('main.css still contains @import (bundling failed)');
if (!/immutable/.test(headers.split('/assets/*')[1]?.split('\n/')[0] || '')) fail('_headers: /assets/* must be immutable');
for (const f of walk(join(assetRoot, 'js'))) {
  const src = readFileSync(f, 'utf8');
  for (const m of src.matchAll(/(?:from|import)\s+['"](\.[^'"]+)['"]/g)) {
    if (!existsSync(join(f, '..', m[1]))) fail(`${f}: unresolved import ${m[1]}`);
  }
}
// 6. No obvious committed secrets
const SECRET = /(api[_-]?key|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_-]{16,}['"]/i;
for (const f of [...walk('src'), ...walk('functions'), ...walk('scripts')]) {
  if (SECRET.test(readFileSync(f, 'utf8'))) fail(`${f}: possible hardcoded secret`);
}

if (problems.length) {
  console.error(`Pages compatibility check failed:\n- ${problems.join('\n- ')}`);
  process.exit(1);
}
console.log(`Pages compatibility OK (${htmlFiles.length} HTML pages checked).`);
