// Fetching and parsing sitemaps (shared by the sitemap validator, the URL extractor and the crawler tools).
import { parseXml, childrenNamed, childText } from '../engines/xml.js';
import { parseRobots } from '../engines/robots.js';
import { http } from './helpers.js';

export const SITEMAP_MAX_BYTES = 5 * 1024 * 1024;
export const SITEMAP_LIMITS = { urls: 50000, bytes: 50 * 1024 * 1024 };

async function gunzip(bytes, max) {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) { await reader.cancel(); return { text: new TextDecoder().decode(concatChunks(chunks)), truncated: true }; }
    chunks.push(value);
  }
  return { text: new TextDecoder().decode(concatChunks(chunks)), truncated: false };
}
function concatChunks(chunks) {
  const out = new Uint8Array(chunks.reduce((a, c) => a + c.byteLength, 0));
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.byteLength; }
  return out;
}

const looksLikeHtml = (text) => /^\s*(<\?xml[^>]*>\s*)?<(!doctype\s+html|html[\s>])/i.test(text.slice(0, 1024));

/**
 * Fetch one sitemap URL. Returns { url, trace, text, truncated, compressed } (text is null when nothing usable came back).
 * `soft`: the URL came from content (robots.txt Sitemap line, a sitemap index), so a blocked URL is a per-file result.
 */
export async function fetchSitemapFile(url, ctx, { ua, soft = false } = {}) {
  const trace = await http(url, ctx, { ua, readBody: { maxBytes: SITEMAP_MAX_BYTES }, soft });
  if (!trace.body || trace.status !== 200) return { url, trace, text: null };
  const raw = trace.body.bytesRaw;
  const gz = raw && raw[0] === 0x1f && raw[1] === 0x8b;
  if (gz) {
    try { const { text, truncated } = await gunzip(raw, SITEMAP_MAX_BYTES * 2); return { url, trace, text, truncated: truncated || trace.body.truncated, compressed: true }; } catch { return { url, trace, text: null, error: 'The file looks gzip-compressed but could not be decompressed (it may be cut off).' }; }
  }
  // Many sites answer unknown paths with their HTML home page and status 200 (a soft 404); that is not a sitemap.
  if (looksLikeHtml(trace.body.text)) return { url, trace, text: null, error: `${url} returned an HTML page (HTTP 200), not a sitemap.` };
  return { url, trace, text: trace.body.text, truncated: trace.body.truncated, compressed: false };
}

/**
 * Locate a sitemap for a site: the given URL if it points to a file, otherwise /sitemap.xml and then the Sitemap lines in robots.txt.
 * @returns {Promise<{file: object|null, tried: string[]}>}
 */
export async function locateSitemap(inputUrl, ctx, { ua } = {}) {
  const u = new URL(inputUrl);
  const tried = [];
  const candidates = [];
  if (u.pathname !== '/' && u.pathname !== '') candidates.push(u.toString());
  else {
    candidates.push(new URL('/sitemap.xml', u).toString());
  }
  let file = null;
  for (const c of candidates) {
    tried.push(c);
    file = await fetchSitemapFile(c, ctx, { ua });
    if (file.text) return { file, tried };
  }
  if (u.pathname === '/' || u.pathname === '') {
    const robotsUrl = new URL('/robots.txt', u).toString();
    tried.push(robotsUrl);
    const r = await http(robotsUrl, ctx, { ua, readBody: { maxBytes: 600000 } });
    if (r.status === 200 && r.body) {
      for (const s of parseRobots(r.body.text).sitemaps.slice(0, 2)) {
        let target;
        try { target = new URL(s.url, u).toString(); } catch { continue; }
        if (tried.includes(target)) continue;
        tried.push(target);
        const f = await fetchSitemapFile(target, ctx, { ua, soft: true });
        if (f.text) return { file: f, tried };
        file = file ?? f;
      }
    }
  }
  return { file, tried };
}

const W3C_DATE = /^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-](\d{2}):(\d{2})))?)?)?$/;

/** W3C Datetime (the format sitemaps use) checked for shape and for a real calendar date and time. */
export function validLastmod(value) {
  const m = W3C_DATE.exec(String(value).trim());
  if (!m) return false;
  const [, y, mo, d, h, mi, sec, , tzh, tzm] = m;
  if (mo !== undefined && (Number(mo) < 1 || Number(mo) > 12)) return false;
  if (d !== undefined && (Number(d) < 1 || Number(d) > new Date(Date.UTC(Number(y), Number(mo), 0)).getUTCDate())) return false;
  if (h !== undefined && (Number(h) > 23 || Number(mi) > 59 || (sec !== undefined && Number(sec) > 59))) return false;
  if (tzh !== undefined && (Number(tzh) > 14 || Number(tzm) > 59)) return false;
  return true;
}
const FREQ = new Set(['always', 'hourly', 'daily', 'weekly', 'monthly', 'yearly', 'never']);

/** Parse sitemap XML into entries and a list of structural problems. */
export function parseSitemap(text) {
  const xml = parseXml(text);
  if (!xml.ok) return { ok: false, error: xml.error };
  const root = xml.root;
  const local = root.name.replace(/^.*:/, '');
  if (local !== 'urlset' && local !== 'sitemapindex') return { ok: false, error: { message: `Root element is <${root.name}>; a sitemap must start with <urlset> or <sitemapindex>.`, line: 1, column: 1 } };
  const kind = local;
  const itemName = kind === 'urlset' ? 'url' : 'sitemap';
  const problems = [];
  const entries = childrenNamed(root, itemName).map((el, i) => {
    const loc = childText(el, 'loc');
    const lastmod = childText(el, 'lastmod');
    const changefreq = childText(el, 'changefreq');
    const priority = childText(el, 'priority');
    const alternates = childrenNamed(el, 'link').filter((l) => l.attrs.hreflang).map((l) => ({ hreflang: l.attrs.hreflang, href: l.attrs.href }));
    const e = { index: i + 1, loc, lastmod, changefreq, priority, alternates };
    if (!loc) problems.push({ severity: 'high', entry: e, title: `<${itemName}> ${i + 1} has no <loc>`, remediation: 'Every entry needs an absolute URL in <loc>.' });
    return e;
  });
  const ns = root.attrs.xmlns;
  if (ns !== 'http://www.sitemaps.org/schemas/sitemap/0.9') problems.push({ severity: 'medium', title: 'Missing or wrong sitemap namespace', evidence: `xmlns="${ns ?? ''}"`, remediation: 'Declare xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" on the root element.' });
  return { ok: true, kind, entries, problems, namespace: ns };
}

/** Checks on parsed entries (shared by validator and extractor). */
export function checkEntries(parsed, { origin, bytes }) {
  const problems = [...parsed.problems];
  const { entries, kind } = parsed;
  if (entries.length === 0) problems.push({ severity: 'high', title: 'The sitemap lists no entries', remediation: 'Add <url> entries (or <sitemap> entries for an index).' });
  if (entries.length > SITEMAP_LIMITS.urls) problems.push({ severity: 'high', title: `More than ${SITEMAP_LIMITS.urls.toLocaleString('en-US')} entries (${entries.length})`, remediation: 'Split the sitemap and reference the parts from a sitemap index.' });
  if (bytes > SITEMAP_LIMITS.bytes) problems.push({ severity: 'high', title: 'Larger than 50 MB uncompressed', remediation: 'Split the sitemap into several files.' });
  const seen = new Set();
  const dups = [];
  const bad = { relative: [], longUrl: [], otherHost: [], date: [], freq: [], priority: [], http: [] };
  for (const e of entries) {
    if (!e.loc) continue;
    if (seen.has(e.loc)) dups.push(e.loc); seen.add(e.loc);
    let u;
    try { u = new URL(e.loc); } catch { bad.relative.push(e.loc); continue; }
    if (!/^https?:$/.test(u.protocol)) bad.relative.push(e.loc);
    if (e.loc.length > 2048) bad.longUrl.push(e.loc.slice(0, 80));
    if (origin && kind === 'urlset' && u.host !== new URL(origin).host) bad.otherHost.push(e.loc);
    if (origin && u.protocol === 'http:' && new URL(origin).protocol === 'https:') bad.http.push(e.loc);
    if (e.lastmod && !validLastmod(e.lastmod)) bad.date.push(`${e.loc} (${e.lastmod})`);
    if (e.changefreq && !FREQ.has(e.changefreq)) bad.freq.push(`${e.loc} (${e.changefreq})`);
    if (e.priority && !(Number(e.priority) >= 0 && Number(e.priority) <= 1)) bad.priority.push(`${e.loc} (${e.priority})`);
  }
  const sample = (a) => `${a.slice(0, 3).join('; ')}${a.length > 3 ? ` … and ${a.length - 3} more` : ''}`;
  if (bad.relative.length) problems.push({ severity: 'high', title: `${bad.relative.length} entries are not absolute http(s) URLs`, evidence: sample(bad.relative), remediation: 'Use fully qualified URLs including the scheme, for example https://example.com/page.' });
  if (dups.length) problems.push({ severity: 'low', title: `${dups.length} duplicate URL(s)`, evidence: sample(dups), remediation: 'List each URL once.' });
  if (bad.otherHost.length) problems.push({ severity: 'high', title: `${bad.otherHost.length} URL(s) on a different host than the sitemap`, evidence: sample(bad.otherHost), remediation: 'A sitemap may only list URLs on its own host unless cross-submission is set up in Search Console.' });
  if (bad.http.length) problems.push({ severity: 'medium', title: `${bad.http.length} http:// URL(s) in an https site's sitemap`, evidence: sample(bad.http), remediation: 'List the canonical https URLs.' });
  if (bad.longUrl.length) problems.push({ severity: 'medium', title: `${bad.longUrl.length} URL(s) longer than 2,048 characters`, evidence: sample(bad.longUrl), remediation: 'Shorten these URLs.' });
  if (bad.date.length) problems.push({ severity: 'medium', title: `${bad.date.length} invalid <lastmod> value(s)`, evidence: sample(bad.date), remediation: 'Use W3C date format, for example 2025-01-31 or 2025-01-31T09:00:00+00:00.' });
  if (bad.freq.length) problems.push({ severity: 'low', title: `${bad.freq.length} invalid <changefreq> value(s)`, evidence: sample(bad.freq), remediation: 'Allowed: always, hourly, daily, weekly, monthly, yearly, never. Google ignores this tag.' });
  if (bad.priority.length) problems.push({ severity: 'low', title: `${bad.priority.length} invalid <priority> value(s)`, evidence: sample(bad.priority), remediation: 'Priority must be between 0.0 and 1.0. Google ignores this tag.' });
  return problems;
}
