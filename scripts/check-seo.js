// Validates the built site (public/): metadata, canonicals, sitemap, robots, structured data,
// internal links, orphan pages, heading structure, llms.txt and openapi.json consistency.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { SITE, DNS_TYPE_LIST } from '../src/core/constants.js';
import { TOOLS } from '../src/core/tools.js';
import { API, API_LEGACY } from '../src/core/api-spec.js';

const siteUrl = (process.env.SITE_URL || SITE.url).replace(/\/$/, '');
const problems = [];
const fail = (m) => problems.push(m);
const read = (p) => readFileSync(join('public', p), 'utf8');

const files = [];
(function walk(dir) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) { if (n !== 'assets') walk(p); } else if (p.endsWith('.html')) files.push(p);
  }
})('public');
const routeOf = (f) => `/${f.replace(/^public\//, '').replace(/index\.html$/, '')}`.replace(/\/404\.html$/, '/404.html');

const pages = files.map((f) => {
  const html = readFileSync(f, 'utf8');
  const meta = (re) => re.exec(html)?.[1];
  return {
    file: f, route: routeOf(f), html,
    title: meta(/<title>([^<]*)<\/title>/),
    description: meta(/<meta name="description" content="([^"]*)"/),
    canonical: meta(/<link rel="canonical" href="([^"]*)"/),
    robots: meta(/<meta name="robots" content="([^"]*)"/),
  };
});
const indexable = pages.filter((p) => p.robots && !/noindex/.test(p.robots));

// ---- per page metadata
const seen = { title: new Map(), description: new Map(), canonical: new Map() };
for (const p of pages) {
  const at = p.route;
  if (!p.title || p.title.length > 70) fail(`${at}: title missing or over 70 characters (${p.title?.length})`);
  if (!p.description || p.description.length < 50 || p.description.length > 180) fail(`${at}: description missing or not 50-180 characters (${p.description?.length})`);
  if (p.canonical !== `${siteUrl}${p.route}`) fail(`${at}: canonical is ${p.canonical}, expected ${siteUrl}${p.route}`);
  if ((p.html.match(/<link rel="canonical"/g) || []).length !== 1) fail(`${at}: needs exactly one canonical link`);
  if (!p.robots) fail(`${at}: missing robots meta`);
  if (!/<html lang="en">/.test(p.html)) fail(`${at}: missing html lang`);
  for (const k of ['og:title', 'og:description', 'og:url', 'og:image', 'og:image:alt', 'og:type', 'og:site_name']) if (!p.html.includes(`property="${k}"`)) fail(`${at}: missing ${k}`);
  for (const k of ['twitter:card', 'twitter:title', 'twitter:description', 'twitter:image', 'twitter:image:alt']) if (!p.html.includes(`name="${k}"`)) fail(`${at}: missing ${k}`);
  if (!p.html.includes(`content="${siteUrl}/og-image.png"`)) fail(`${at}: og:image must be absolute`);
  if ((p.html.match(/<h1[ >]/g) || []).length !== 1) fail(`${at}: needs exactly one h1`);
  if ((p.html.match(/<main[ >]/g) || []).length !== 1) fail(`${at}: needs exactly one main landmark`);
  for (const [k, v] of [['title', p.title], ['description', p.description], ['canonical', p.canonical]]) {
    if (seen[k].has(v)) fail(`${at}: duplicate ${k} with ${seen[k].get(v)}`);
    seen[k].set(v, at);
  }
  // heading order inside <main>
  const main = /<main[\s\S]*<\/main>/.exec(p.html)?.[0] || '';
  let prev = 0;
  for (const m of main.matchAll(/<h([1-6])[ >]/g)) {
    const lvl = Number(m[1]);
    if (prev && lvl > prev + 1) fail(`${at}: heading jumps from h${prev} to h${lvl}`);
    prev = lvl;
  }
  for (const m of p.html.matchAll(/<img\b[^>]*>/g)) if (!/\salt="/.test(m[0])) fail(`${at}: <img> without alt`);
  for (const m of p.html.matchAll(/<a\b[^>]*href="[^"]*"[^>]*>([\s\S]*?)<\/a>/g)) {
    const text = m[1].replace(/<[^>]+>/g, '').trim();
    if (!text) fail(`${at}: link with no text: ${m[0].slice(0, 80)}`);
    if (/^(click here|here|read more|more|link|this)$/i.test(text)) fail(`${at}: non-descriptive link text "${text}"`);
  }
  // structured data
  const blocks = [...p.html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  if (p.robots && !/noindex/.test(p.robots) && blocks.length !== 1) fail(`${at}: expected one JSON-LD block`);
  for (const b of blocks) {
    let ld;
    try { ld = JSON.parse(b); } catch { fail(`${at}: invalid JSON-LD`); continue; }
    const graph = ld['@graph'] || [];
    const types = graph.map((n) => n['@type']);
    if (ld['@context'] !== 'https://schema.org') fail(`${at}: JSON-LD @context`);
    if (!types.includes('WebSite') || !types.includes('WebPage')) fail(`${at}: JSON-LD needs WebSite and WebPage`);
    const crumbs = graph.find((n) => n['@type'] === 'BreadcrumbList');
    const visible = [...main.matchAll(/<nav class="breadcrumbs"[\s\S]*?<\/nav>/g)][0]?.[0];
    if (p.route !== '/') {
      if (!crumbs || !visible) fail(`${at}: breadcrumb list missing (visible or JSON-LD)`);
      else {
        const names = [...visible.matchAll(/<(?:a|span)[^>]*>([^<]+)<\/(?:a|span)>/g)].map((m) => m[1].replace(/&amp;/g, '&'));
        const ldNames = crumbs.itemListElement.map((i) => i.name);
        if (JSON.stringify(names) !== JSON.stringify(ldNames)) fail(`${at}: JSON-LD breadcrumb ${ldNames} differs from visible ${names}`);
        crumbs.itemListElement.forEach((i, idx) => { if (i.position !== idx + 1 || !i.item.startsWith(`${siteUrl}/`)) fail(`${at}: bad breadcrumb item ${JSON.stringify(i)}`); });
      }
    }
    const tool = TOOLS.find((t) => p.route === `/${t.path}/`);
    if (tool) {
      const app = graph.find((n) => n['@type'] === 'WebApplication');
      if (!app || app.name !== tool.title || app.offers?.price !== '0') fail(`${at}: WebApplication structured data incorrect`);
      if (JSON.stringify(ld).match(/aggregateRating|"@type":"Review"|reviewRating/i)) fail(`${at}: ratings/reviews must never be added`);
    }
  }
}

// ---- sitemap
const sitemap = read('sitemap.xml');
const locs = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
if (new Set(locs).size !== locs.length) fail('sitemap: duplicate URLs');
const expected = indexable.map((p) => `${siteUrl}${p.route}`).sort();
if (JSON.stringify([...locs].sort()) !== JSON.stringify(expected)) fail(`sitemap: URLs differ from indexable pages.\n  sitemap: ${[...locs].sort()}\n  pages:   ${expected}`);
for (const m of sitemap.matchAll(/<lastmod>([^<]+)<\/lastmod>/g)) if (!/^\d{4}-\d{2}-\d{2}$/.test(m[1])) fail(`sitemap: bad lastmod ${m[1]}`);
if (locs.some((l) => l.includes('/api/') || l.includes('404'))) fail('sitemap: contains non-indexable URL');

// ---- robots.txt
const robots = read('robots.txt');
if (!robots.includes(`Sitemap: ${siteUrl}/sitemap.xml`)) fail('robots.txt: wrong Sitemap line');
if (!/Disallow: \/api\//.test(robots)) fail('robots.txt: /api/ must be disallowed');
if (/Disallow: \/\s*$/m.test(robots)) fail('robots.txt: blocks the whole site');

// ---- internal links, fragments, orphans, click depth
const byRoute = new Map(pages.map((p) => [p.route, p]));
const staticFiles = ['/llms.txt', '/openapi.json', '/sitemap.xml', '/robots.txt', '/favicon.svg', '/og-image.png'];
const links = new Map();
for (const p of pages) {
  const out = new Set();
  for (const m of p.html.matchAll(/<a\b[^>]*href="([^"]+)"/g)) {
    const href = m[1];
    if (/^(https?:|mailto:)/.test(href)) continue;
    const [path, frag] = href.split('#');
    const route = path || p.route;
    const target = byRoute.get(route);
    if (!target && !staticFiles.includes(route)) { fail(`${p.route}: link to unknown page ${href}`); continue; }
    if (frag && target && !new RegExp(`\\sid="${frag}"`).test(target.html)) fail(`${p.route}: fragment #${frag} not found in ${route}`);
    if (target) out.add(route);
  }
  links.set(p.route, out);
}
const depth = new Map([['/', 0]]);
for (const queue = ['/']; queue.length;) {
  const cur = queue.shift();
  for (const next of links.get(cur) || []) if (!depth.has(next)) { depth.set(next, depth.get(cur) + 1); queue.push(next); }
}
for (const p of indexable) {
  if (!depth.has(p.route)) fail(`orphan page: ${p.route} is not reachable from the home page`);
  else if (depth.get(p.route) > 2) fail(`${p.route}: more than 2 clicks from home`);
}
for (const t of TOOLS) {
  const inbound = pages.filter((p) => p.route !== `/${t.path}/` && links.get(p.route)?.has(`/${t.path}/`)).length;
  if (inbound < 5) fail(`/${t.path}/: only ${inbound} pages link to it`);
}

// ---- llms.txt and openapi.json
const llms = read('llms.txt');
if (!llms.startsWith('# ')) fail('llms.txt: must start with an H1');
for (const t of TOOLS) if (!llms.includes(`${siteUrl}/${t.path}/`)) fail(`llms.txt: missing ${t.title}`);
for (const a of API_LEGACY) if (!llms.includes(a.path)) fail(`llms.txt: missing endpoint ${a.path}`);
if (!llms.includes('/api/check/{id}')) fail('llms.txt: missing the /api/check/{id} route');
for (const t of DNS_TYPE_LIST) if (!new RegExp(`\\b${t}\\b`).test(llms)) fail(`llms.txt: missing DNS type ${t}`);
for (const m of llms.matchAll(/\]\((https?:\/\/[^)]+)\)/g)) {
  if (!m[1].startsWith(siteUrl) && !m[1].startsWith('https://')) fail(`llms.txt: bad link ${m[1]}`);
  if (m[1].startsWith(siteUrl)) {
    const route = m[1].slice(siteUrl.length).split('#')[0] || '/';
    if (!byRoute.has(route) && !staticFiles.includes(route)) fail(`llms.txt: dead link ${m[1]}`);
  }
}
if (!/limitations/i.test(llms) || !/privacy/i.test(llms)) fail('llms.txt: must describe limitations and privacy');
if (/(secret|api[_-]?key|token)\s*[:=]/i.test(llms)) fail('llms.txt: looks like it contains a secret');
let spec;
try { spec = JSON.parse(read('openapi.json')); } catch { fail('openapi.json: invalid JSON'); }
if (spec) {
  if (!spec.openapi?.startsWith('3.1')) fail('openapi.json: version');
  if (JSON.stringify(Object.keys(spec.paths).sort()) !== JSON.stringify(API.map((a) => a.path).sort())) fail('openapi.json: paths differ from API spec');
  for (const a of API_LEGACY) if (!existsSync(join('functions/api', `${a.id}.js`))) fail(`API ${a.id}: functions/api/${a.id}.js missing`);
}

if (problems.length) {
  console.error(`SEO/link checks failed (${problems.length}):\n- ${problems.join('\n- ')}`);
  process.exit(1);
}
console.log(`SEO checks OK: ${pages.length} pages (${indexable.length} indexable), ${locs.length} sitemap URLs, max click depth ${Math.max(...depth.values())}.`);
