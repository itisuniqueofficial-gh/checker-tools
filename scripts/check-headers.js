// Static validation of the generated public/_headers against the built site.
// Fails the build when a served file has no (or more than one) header rule, a CSP is weak or does not cover an
// inline script, a header is duplicated, a required header is missing, or Pages limits are exceeded.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { RESOURCE_CSP, lintCsp, parseCsp } from '../src/core/security-headers.js';

const problems = [];
const fail = (m) => problems.push(m);

if (!existsSync('public/_headers')) {
  console.error('public/_headers missing (run npm run build)');
  process.exit(1);
}
const text = readFileSync('public/_headers', 'utf8');

// ---- parse
const rules = [];
for (const [i, line] of text.split('\n').entries()) {
  if (line.length > 2000) fail(`_headers line ${i + 1} exceeds 2000 characters (Pages limit)`);
  if (!line.trim() || line.trim().startsWith('#')) continue;
  if (!/^\s/.test(line)) {
    rules.push({ path: line.trim(), set: {}, detach: [] });
    continue;
  }
  const body = line.trim();
  const cur = rules[rules.length - 1];
  if (!cur) { fail('header line before any path'); continue; }
  if (body.startsWith('!')) { cur.detach.push(body.slice(1).trim().toLowerCase()); continue; }
  const idx = body.indexOf(':');
  const name = body.slice(0, idx).trim().toLowerCase();
  if (name in cur.set) fail(`${cur.path}: duplicate header ${name}`);
  cur.set[name] = body.slice(idx + 1).trim();
}
if (rules.length > 100) fail(`_headers has ${rules.length} rules (Pages limit 100)`);

// ---- every served URL matches exactly one rule
const toRegex = (p) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
const urls = [];
(function walk(dir) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) { walk(p); continue; }
    const rel = `/${relative('public', p)}`;
    if (['/_headers', '/_routes.json'].includes(rel)) continue;
    urls.push(rel.endsWith('/index.html') ? rel.slice(0, -'index.html'.length) : rel);
  }
})('public');
const match = (url) => rules.filter((r) => toRegex(r.path).test(url));
for (const url of urls) {
  const m = match(url);
  if (m.length !== 1) fail(`${url}: matches ${m.length} header rules (${m.map((r) => r.path).join(', ') || 'none'}); it must match exactly one`);
}

// ---- document rules
const inlineHashes = new Set();
for (const url of urls.filter((u) => u.endsWith('/') || u.endsWith('.html'))) {
  const file = join('public', url.endsWith('/') ? `${url}index.html` : url);
  const html = readFileSync(file, 'utf8');
  for (const m of html.matchAll(/<script(?![^>]*(?:src=|type="application\/ld\+json"))[^>]*>([\s\S]*?)<\/script>/g)) inlineHashes.add(`sha256-${createHash('sha256').update(m[1]).digest('base64')}`);
  if (/\sstyle="|<style[\s>]/.test(html)) fail(`${url}: inline style (blocked by style-src 'self')`);
  if (/\son[a-z]+="/.test(html)) fail(`${url}: inline event handler (blocked by script-src)`);
  for (const m of html.matchAll(/(?:src|href|action)="(https?:\/\/[^"]+)"/g)) {
    const u = new URL(m[1]);
    if (/\.(js|css|woff2?|png|jpe?g|svg|gif|webp)$/i.test(u.pathname) && !m[0].startsWith('href="') ) fail(`${url}: external resource ${m[1]} would violate the CSP`);
    if (m[0].startsWith('src="')) fail(`${url}: external src ${m[1]}`);
  }
}
const REQUIRED_DOC = ['content-security-policy', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'strict-transport-security', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'x-frame-options', 'x-xss-protection'];
const docRules = rules.filter((r) => ['/', '/*/', '/404.html'].includes(r.path));
if (docRules.length !== 3) fail('expected document rules for /, /*/ and /404.html');
for (const r of docRules) {
  for (const h of REQUIRED_DOC) if (!(h in r.set)) fail(`${r.path}: missing ${h}`);
  const csp = r.set['content-security-policy'] || '';
  for (const p of lintCsp(csp)) fail(`${r.path}: CSP ${p}`);
  const d = parseCsp(csp);
  const hashes = (d['script-src'] || []).filter((v) => v.startsWith("'sha256-")).map((v) => v.slice(1, -1));
  for (const h of inlineHashes) if (!hashes.includes(h)) fail(`${r.path}: inline script ${h} is not allowed by the CSP`);
  for (const h of hashes) if (!inlineHashes.has(h)) fail(`${r.path}: CSP allows hash ${h} that matches no inline script (stale)`);
  if (r.set['x-xss-protection'] !== '0') fail(`${r.path}: X-XSS-Protection must be 0`);
  if (r.set['x-frame-options'] !== 'DENY') fail(`${r.path}: X-Frame-Options must be DENY`);
  if (!r.detach.includes('access-control-allow-origin')) fail(`${r.path}: must detach Access-Control-Allow-Origin`);
  if ('access-control-allow-origin' in r.set) fail(`${r.path}: must not set Access-Control-Allow-Origin`);
  if (/includesubdomains|preload/i.test(r.set['strict-transport-security'] || '')) fail(`${r.path}: HSTS must not use includeSubDomains/preload from the repo (zone-owned)`);
  if (parseInt(/max-age=(\d+)/.exec(r.set['strict-transport-security'] || '')?.[1] || '0', 10) < 31536000) fail(`${r.path}: HSTS max-age must be at least one year`);
}

// ---- file rules
for (const r of rules.filter((x) => !['/', '/*/', '/404.html', '/assets/*'].includes(x.path))) {
  if (r.set['content-security-policy'] !== RESOURCE_CSP) fail(`${r.path}: CSP must be the resource CSP`);
  if (r.set['x-content-type-options'] !== 'nosniff') fail(`${r.path}: nosniff missing`);
  const cors = r.set['access-control-allow-origin'];
  if (cors && !['/llms.txt', '/openapi.json'].includes(r.path)) fail(`${r.path}: Access-Control-Allow-Origin only allowed for llms.txt and openapi.json`);
  if (!cors && !r.detach.includes('access-control-allow-origin')) fail(`${r.path}: must detach the Pages default Access-Control-Allow-Origin`);
}
const assets = rules.find((r) => r.path === '/assets/*');
if (!assets || !/immutable/.test(assets.set['cache-control'] || '') || assets.set['x-content-type-options'] !== 'nosniff' || assets.set['cross-origin-resource-policy'] !== 'same-origin') fail('/assets/*: needs immutable cache, nosniff and same-origin CORP');

// ---- nothing that leaks implementation details
for (const r of rules) for (const h of ['server', 'x-powered-by', 'x-aspnet-version']) if (h in r.set) fail(`${r.path}: must not set ${h}`);

if (problems.length) {
  console.error(`Security header checks failed (${problems.length}):\n- ${problems.join('\n- ')}`);
  process.exit(1);
}
console.log(`Security headers OK: ${rules.length} rules cover ${urls.length} served files, ${inlineHashes.size} inline script hash(es) verified.`);
