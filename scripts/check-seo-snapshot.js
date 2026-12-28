// SEO regression guard for frontend changes. Extracts, from every generated HTML page, the facts search engines and
// social platforms read (title, meta description, robots, canonical, Open Graph and Twitter tags, JSON-LD) plus the
// set of internal link destinations, and compares them with tests/fixtures/seo-snapshot.json.
//   node scripts/check-seo-snapshot.js           compare (part of npm run verify)
//   node scripts/check-seo-snapshot.js --write   record a new baseline (only when an SEO change is intended)
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SNAPSHOT = 'tests/fixtures/seo-snapshot.json';
const pages = [];
(function walk(dir) {
  for (const n of readdirSync(dir).sort()) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) { if (n !== 'assets') walk(p); } else if (p.endsWith('.html')) pages.push(p);
  }
})('public');

const decode = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
function extract(html) {
  const head = html.slice(0, html.indexOf('</head>'));
  const meta = {};
  for (const m of head.matchAll(/<meta\s+(name|property)="([^"]+)"\s+content="([^"]*)">/g)) meta[`${m[1]}:${m[2]}`] = decode(m[3]);
  const links = new Set();
  for (const m of html.slice(html.indexOf('<body')).matchAll(/<a\s[^>]*href="([^"]+)"/g)) {
    const href = decode(m[1]);
    if (href.startsWith('#') || /^[a-z]+:/i.test(href)) continue; // same-page anchors and external links
    links.add(href.split('#')[0]);
  }
  return {
    title: decode(/<title>([^<]*)<\/title>/.exec(head)?.[1] ?? ''),
    canonical: /<link rel="canonical" href="([^"]+)">/.exec(head)?.[1] ?? null,
    meta,
    jsonLd: [...head.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])),
    links: [...links].sort(),
  };
}

const now = Object.fromEntries(pages.map((p) => [p.replace(/^public/, ''), extract(readFileSync(p, 'utf8'))]));
if (process.argv.includes('--write')) {
  writeFileSync(SNAPSHOT, `${JSON.stringify(now, null, 1)}\n`);
  console.log(`SEO snapshot written for ${pages.length} pages.`);
  process.exit(0);
}
const base = JSON.parse(readFileSync(SNAPSHOT, 'utf8'));
const problems = [];
for (const page of new Set([...Object.keys(base), ...Object.keys(now)])) {
  if (!base[page]) { problems.push(`${page}: new page`); continue; }
  if (!now[page]) { problems.push(`${page}: page removed`); continue; }
  for (const key of ['title', 'canonical', 'meta', 'jsonLd', 'links']) {
    if (JSON.stringify(base[page][key]) !== JSON.stringify(now[page][key])) problems.push(`${page}: ${key} changed\n    was: ${JSON.stringify(base[page][key]).slice(0, 300)}\n    now: ${JSON.stringify(now[page][key]).slice(0, 300)}`);
  }
}
if (problems.length) {
  console.error(`SEO snapshot differs (${problems.length}):\n- ${problems.join('\n- ')}\nIf the change is intended, run: node scripts/check-seo-snapshot.js --write`);
  process.exit(1);
}
console.log(`SEO snapshot OK: ${pages.length} pages unchanged (titles, descriptions, robots, canonicals, OG/Twitter, JSON-LD, internal links).`);
