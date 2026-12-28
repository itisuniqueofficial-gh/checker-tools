// SEO category handlers: every result is derived from the live page, headers, robots.txt or sitemap that was actually fetched.
import { cell, finding, kvSection, makeReport, tableSection } from '../../core/report.js';
import { formatBytes, statusKind } from '../../core/formatters.js';
import { metaAll, metaContent, resolveUrl, srcsetUrls } from '../../engines/html-parser.js';
import { effectiveDirectives } from '../../engines/indexability.js';
import { isAllowed, parseRobots, ROBOTS_MAX_BYTES } from '../../engines/robots.js';
import { extractJsonLd, validateJsonLd } from '../../engines/schema.js';
import { keywordDensity } from '../../engines/text-analysis.js';
import { checkHreflang, hasCodeData } from '../../engines/hreflang.js';
import { checkEntries, fetchSitemapFile, locateSitemap, parseSitemap, SITEMAP_MAX_BYTES } from '../sitemap.js';
import { chainErrorFinding, connectionFailureReport, http, loadPage, notHtmlReport, pluralize, probeMany, trimTo } from '../helpers.js';

const toFindings = (issues) => issues.map((i) => finding(i.severity, i.title, { evidence: i.evidence, remediation: i.remediation }));

/** Shared preamble: load an HTML page or return the report explaining why there is none. */
async function withPage(values, ctx, fn, opts = {}) {
  const loaded = await loadPage(values.url, ctx, { ua: values.ua, ...opts });
  if (!loaded.isHtml) return notHtmlReport(loaded, values.url);
  return fn(loaded);
}

const pageNotes = (loaded) => (loaded.trace.body?.truncated ? [`Only the first ${formatBytes(loaded.trace.body.bytes)} of the page were read; content after that was not analyzed.`] : []);

/* ---------------------------------------------------------------- Meta tags */
const metaTagChecker = (values, ctx) => withPage(values, ctx, ({ page, trace, finalUrl }) => {
  const findings = [];
  const title = page.title;
  const desc = metaContent(page, 'description');
  const robots = effectiveDirectives(page, trace.headerMap['x-robots-tag'], 'googlebot');
  const canonical = page.links.find((l) => (l.rel || '').toLowerCase().split(/\s+/).includes('canonical'));
  const viewport = metaContent(page, 'viewport');
  const charset = page.meta.find((m) => m.charset)?.charset || (page.meta.find((m) => (m['http-equiv'] || '').toLowerCase() === 'content-type')?.content ?? null);
  if (!title) findings.push(finding('high', 'Missing <title>', { evidence: 'No non-empty <title> element was found.', remediation: 'Add a unique, descriptive <title> of roughly 30–60 characters.' }));
  else {
    if (title.length > 60) findings.push(finding('low', `Title is long (${title.length} characters)`, { evidence: title, remediation: 'Search results usually show about 50–60 characters (it depends on pixel width). Put the key words first.' }));
    if (title.length < 15) findings.push(finding('low', `Title is very short (${title.length} characters)`, { evidence: title, remediation: 'Describe the page in more detail so the result is meaningful in search.' }));
  }
  if (page.titleCount > 1) findings.push(finding('medium', `${page.titleCount} <title> elements`, { evidence: 'Only the first is used.', remediation: 'Keep exactly one <title> in <head>.' }));
  if (desc === null) findings.push(finding('medium', 'Missing meta description', { evidence: 'No <meta name="description"> found.', remediation: 'Add a unique description of about 70–160 characters. Search engines may still write their own snippet.' }));
  else if (!desc.trim()) findings.push(finding('medium', 'Empty meta description', { evidence: '<meta name="description" content="">', remediation: 'Write a unique summary of the page.' }));
  else {
    if (desc.length > 160) findings.push(finding('low', `Meta description is long (${desc.length} characters)`, { evidence: trimTo(desc, 220), remediation: 'Snippets are typically cut around 155–160 characters on desktop.' }));
    if (desc.length < 50) findings.push(finding('low', `Meta description is short (${desc.length} characters)`, { evidence: desc, remediation: 'Use the space to summarize what the page offers.' }));
  }
  if (metaAll(page, 'description').length > 1) findings.push(finding('low', 'Several meta descriptions', { evidence: `${metaAll(page, 'description').length} found.`, remediation: 'Keep one.' }));
  if (robots.noindex) findings.push(finding('high', 'Page is set to noindex', { evidence: robots.sources.map((s) => `${s.where}: ${s.value}`).join('; '), remediation: 'Remove noindex if this page should appear in search results.' }));
  if (!viewport) findings.push(finding('medium', 'Missing viewport meta tag', { evidence: 'No <meta name="viewport">.', remediation: 'Add <meta name="viewport" content="width=device-width, initial-scale=1"> for mobile-friendly rendering.' }));
  if (!page.lang) findings.push(finding('low', 'Missing lang attribute on <html>', { evidence: '<html> has no lang.', remediation: 'Add lang="en" (or the page language); it helps accessibility and language detection.' }));
  if (!charset && !/charset=/i.test(trace.contentType || '')) findings.push(finding('low', 'No character encoding declared', { evidence: 'Neither <meta charset> nor a charset in Content-Type.', remediation: 'Add <meta charset="utf-8"> within the first 1024 bytes of the document.' }));
  if (!canonical) findings.push(finding('low', 'No canonical link', { evidence: 'No <link rel="canonical">.', remediation: 'Add a self-referencing canonical to avoid duplicate-URL ambiguity.' }));
  const og = Object.fromEntries(['og:title', 'og:description', 'og:image', 'og:url', 'og:type', 'og:site_name'].map((k) => [k, metaContent(page, k)]));
  const tw = Object.fromEntries(['twitter:card', 'twitter:title', 'twitter:description', 'twitter:image'].map((k) => [k, metaContent(page, k)]));
  if (!og['og:title'] || !og['og:image']) findings.push(finding('low', 'Incomplete Open Graph tags', { evidence: `Missing: ${['og:title', 'og:description', 'og:image'].filter((k) => !og[k]).join(', ') || 'none of the main ones'}.`, remediation: 'Add og:title, og:description and og:image so shared links render a rich card.' }));
  if (!tw['twitter:card']) findings.push(finding('info', 'No twitter:card', { evidence: 'X/Twitter falls back to Open Graph tags but a card type is recommended.', remediation: 'Add <meta name="twitter:card" content="summary_large_image">.' }));
  const icon = page.links.find((l) => /(^|\s)icon(\s|$)/i.test(l.rel || ''));
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info' && f.severity !== 'low') ? undefined : findings.length ? 'warn' : 'pass',
    headline: `${findings.filter((f) => f.severity !== 'info').length} issue(s) found. Title: ${title ? `${title.length} chars` : 'missing'}, description: ${desc ? `${desc.length} chars` : 'missing'}.`,
    sections: [
      kvSection('Essentials', [['Title', title, true], ['Title length', title ? `${title.length} characters` : undefined], ['Meta description', desc || undefined, true], ['Description length', desc ? `${desc.length} characters` : undefined], ['Canonical', canonical?.href, true], ['Robots', robots.directives.join(', ') || 'No robots directives (indexable)'], ['Viewport', viewport, true], ['Language', page.lang], ['Charset', charset], ['Favicon link', icon?.href, true], ['Theme color', metaContent(page, 'theme-color')]]),
      kvSection('Open Graph', Object.entries(og).map(([k, v]) => [k, v || undefined, true])),
      kvSection('Twitter / X card', Object.entries(tw).map(([k, v]) => [k, v || undefined, true])),
      tableSection('All meta tags', [{ key: 'key', label: 'Name / property', mono: true }, { key: 'content', label: 'Content', mono: true }],
        page.meta.map((m) => ({ key: m.name || m.property || m['http-equiv'] || (m.charset ? 'charset' : '(other)'), content: m.content ?? m.charset ?? '' }))),
    ],
    notes: pageNotes({ trace }),
  });
});

/* ---------------------------------------------------------------- Canonical */
const canonicalChecker = (values, ctx) => withPage(values, ctx, async ({ page, trace, finalUrl }) => {
  const base = resolveUrl(page.base, finalUrl) || new URL(finalUrl);
  const tags = page.links.filter((l) => (l.rel || '').toLowerCase().split(/\s+/).includes('canonical'));
  const headerLink = (trace.headerMap.link || '').split(/,(?=\s*<)/).map((s) => /<([^>]*)>\s*;\s*rel="?canonical"?/i.exec(s)).filter(Boolean).map((m) => m[1]);
  const findings = [];
  // An empty href would resolve to the page itself and look self-referencing; it is an invalid declaration instead.
  const fromTags = tags.map((t) => ({ raw: t.href, url: (t.href ?? '').trim() ? resolveUrl(t.href, base) : null, source: 'html' }));
  // Google also reads rel="canonical" from the HTTP Link header (used for PDFs and other non-HTML files, and valid for HTML).
  const fromHeader = headerLink.map((h) => ({ raw: h, url: h.trim() ? resolveUrl(h, finalUrl) : null, source: 'header' }));
  const resolved = fromTags.length ? fromTags : fromHeader;
  const fin = new URL(finalUrl);
  const norm = (u) => { const c = new URL(u); c.hash = ''; return c.toString(); };
  if (!tags.length && !headerLink.length) findings.push(finding('medium', 'No canonical URL declared', { evidence: 'No <link rel="canonical"> and no Link: rel="canonical" header.', remediation: 'Add <link rel="canonical" href="https://…"> pointing to the preferred URL of this page (itself, if it is the preferred version).' }));
  if (tags.length > 1) {
    const distinct = new Set(resolved.map((r) => r.url?.toString()));
    findings.push(finding(distinct.size > 1 ? 'high' : 'low', `${tags.length} canonical tags${distinct.size > 1 ? ' that disagree' : ''}`, { evidence: resolved.map((r) => r.raw).join(' | '), remediation: 'Declare exactly one canonical URL; search engines ignore conflicting canonicals.' }));
  }
  const first = resolved[0];
  if (first) {
    if (!first.url) findings.push(finding('high', 'Canonical URL is invalid', { evidence: first.raw || '(empty href)', remediation: 'Use an absolute http(s) URL.' }));
    else {
      if (!/^https?:\/\//i.test(first.raw)) findings.push(finding('low', 'Canonical URL is relative', { evidence: first.raw, remediation: 'Use an absolute URL; relative canonicals are valid but easy to get wrong.' }));
      if (first.url.protocol === 'http:' && fin.protocol === 'https:') findings.push(finding('high', 'Canonical points to HTTP while the page is HTTPS', { evidence: first.url.toString(), remediation: 'Point the canonical to the https:// URL.' }));
      if (first.url.hostname !== fin.hostname) findings.push(finding('medium', 'Canonical points to a different host', { evidence: `${fin.hostname} → ${first.url.hostname}`, remediation: 'Only do this when the other host really is the preferred copy (for example syndicated content).' }));
      if (first.url.hash) findings.push(finding('low', 'Canonical contains a fragment', { evidence: first.url.hash, remediation: 'Remove the #fragment; it is ignored.' }));
      if (norm(first.url.toString()) !== norm(finalUrl) && first.url.hostname === fin.hostname) findings.push(finding('info', 'Canonical differs from the fetched URL', { evidence: `Fetched ${finalUrl}; canonical ${first.url}`, remediation: 'Expected for parameterized or duplicate URLs. For a preferred URL the canonical should point to itself.' }));
    }
  }
  if (first?.url && fromTags.length && fromHeader.length && fromHeader[0].url?.toString() !== first.url.toString()) findings.push(finding('medium', 'HTML and HTTP header canonicals differ', { evidence: `HTML ${first.url}; header ${headerLink[0]}`, remediation: 'Make both declarations identical, or use only one.' }));
  const robots = effectiveDirectives(page, trace.headerMap['x-robots-tag'], 'googlebot');
  if (first?.url && robots.noindex) findings.push(finding('medium', 'noindex combined with a canonical', { evidence: robots.sources.map((s) => s.value).join('; '), remediation: 'These send mixed signals. Use a canonical to consolidate duplicates or noindex to remove a page, not both.' }));
  let targetCheck = null;
  if (first?.url && norm(first.url.toString()) !== norm(finalUrl) && ctx.budget.remaining >= 5) {
    targetCheck = await http(first.url.toString(), ctx, { ua: values.ua, method: 'GET', followRedirects: true, soft: true });
    if (!targetCheck.status) findings.push(finding('high', 'Canonical URL is unreachable', { evidence: `${first.url}: ${targetCheck.error?.message}`, remediation: 'The canonical must return 200.' }));
    else if (chainErrorFinding(targetCheck)) findings.push(finding('high', 'Canonical URL does not reach a page', { evidence: `${first.url}: ${targetCheck.error.message}`, remediation: 'Point the canonical at a URL that answers 200 directly.' }));
    else if (targetCheck.status >= 400) findings.push(finding('high', `Canonical URL returns HTTP ${targetCheck.status}`, { evidence: String(first.url), remediation: 'Point the canonical at a page that returns 200.' }));
    else if (targetCheck.redirectCount > 0) findings.push(finding('medium', 'Canonical URL redirects', { evidence: `${first.url} → ${targetCheck.finalUrl}`, remediation: 'Use the final URL as canonical.' }));
  }
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: first?.url ? `Canonical${first.source === 'header' ? ' (from the Link header)' : ''}: ${first.url}${norm(first.url.toString()) === norm(finalUrl) ? ' (self-referencing)' : ''}.` : 'No valid canonical URL was found.',
    sections: [kvSection('Canonical declarations', [['Fetched URL', finalUrl, true], ['<link rel="canonical">', resolved.map((r) => r.raw).join('\n') || 'None', true], ['Link header', headerLink.join('\n') || 'None', true], ['Canonical target status', targetCheck?.status ? `HTTP ${targetCheck.status}` : undefined], ['Redirected from', trace.redirectCount ? trace.chain[0].url : undefined, true]])],
    notes: ['Canonical URLs are hints, not directives: search engines can choose a different URL.'],
  });
});

/* ---------------------------------------------------------------- robots.txt */
const BOTS = [['Googlebot', 'googlebot'], ['Bingbot', 'bingbot'], ['GPTBot (OpenAI)', 'gptbot'], ['Any other crawler (*)', 'zzz-unlisted-bot']];
async function robotsTxtChecker(values, ctx) {
  const origin = new URL(values.url).origin;
  const robotsUrl = `${origin}/robots.txt`;
  const t = await http(robotsUrl, ctx, { ua: values.ua, readBody: { maxBytes: ROBOTS_MAX_BYTES + 100000 } });
  if (!t.status) return connectionFailureReport(t, robotsUrl);
  const findings = [];
  if (t.status === 404 || t.status === 410) return makeReport({ status: 'info', target: robotsUrl, headline: `No robots.txt (HTTP ${t.status}): crawlers treat the whole site as crawlable.`, findings: [finding('info', 'robots.txt not found', { evidence: `${robotsUrl} returned ${t.status}.`, remediation: 'A robots.txt is optional. Add one to reference your sitemap and to restrict crawling of private or low-value sections.' })], sections: [] });
  if (t.status >= 500) return makeReport({ status: 'fail', target: robotsUrl, headline: `robots.txt returned HTTP ${t.status}.`, findings: [finding('high', `Server error for robots.txt (${t.status})`, { evidence: robotsUrl, remediation: 'Google treats a persistent 5xx on robots.txt as if the whole site is disallowed. Fix the error.' })] });
  const chainProblem = chainErrorFinding(t);
  if (chainProblem) findings.push(chainProblem);
  if (t.status !== 200) findings.push(finding('medium', `Unexpected status ${t.status}`, { evidence: robotsUrl, remediation: 'robots.txt should return 200 with text/plain.' }));
  const type = t.contentType || '';
  if (t.status === 200 && !/text\/plain/i.test(type)) findings.push(finding('medium', `Content-Type is ${type || 'missing'}`, { evidence: type || 'No Content-Type header', remediation: 'Serve robots.txt as text/plain; charset=utf-8. Some crawlers ignore other types.' }));
  const text = t.body?.text ?? '';
  if (/^\s*<(!doctype|html)/i.test(text)) findings.push(finding('high', 'robots.txt returns an HTML page', { evidence: trimTo(text.replace(/\s+/g, ' '), 100), remediation: 'This is usually a soft-404 or a login page. Serve a real robots.txt.' }));
  const parsed = parseRobots(text);
  if (parsed.truncated || t.body?.truncated) findings.push(finding('medium', 'robots.txt exceeds 500 KiB', { evidence: `${t.body?.truncated ? 'More than ' : ''}${formatBytes(t.body.bytes)} read; rules after 500 KiB were not evaluated.`, remediation: 'Google ignores content after 500 KiB. Consolidate rules.' }));
  for (const i of parsed.issues) findings.push(finding('low', `Line ${i.line}: ${i.problem}`, { evidence: i.text, remediation: 'Fix or remove the line.' }));
  if (!parsed.groups.length && t.status === 200) findings.push(finding('medium', 'No User-agent groups', { evidence: 'The file has no User-agent lines, so no rule applies.', remediation: 'Add "User-agent: *" followed by Allow/Disallow rules.' }));
  const star = parsed.groups.find((g) => g.agents.includes('*'));
  if (star?.rules.some((r) => r.type === 'disallow' && r.pattern === '/')) findings.push(finding('high', 'The whole site is disallowed for all crawlers', { evidence: `Line ${star.rules.find((r) => r.pattern === '/' && r.type === 'disallow').line}: Disallow: /`, remediation: 'Remove "Disallow: /" unless the site should not be crawled (for example a staging site).' }));
  if (!parsed.sitemaps.length) findings.push(finding('info', 'No Sitemap line', { evidence: 'robots.txt does not reference a sitemap.', remediation: 'Add "Sitemap: https://example.com/sitemap.xml" so crawlers find it.' }));
  for (const s of parsed.sitemaps) if (!/^https?:\/\//i.test(s.url)) findings.push(finding('medium', `Line ${s.line}: Sitemap URL is not absolute`, { evidence: s.url, remediation: 'Sitemap lines need full URLs.' }));
  if (parsed.groups.some((g) => g.crawlDelay !== null)) findings.push(finding('info', 'Crawl-delay is set', { evidence: 'Googlebot ignores Crawl-delay; Bing and some others honor it.' }));
  const pathInput = values.path ? (values.path.startsWith('/') ? values.path : `/${values.path}`) : (new URL(values.url).pathname + new URL(values.url).search) || '/';
  const tests = BOTS.map(([label, token]) => ({ label, ...isAllowed(parsed, token, pathInput) }));
  const blockedForGoogle = tests[0] && !tests[0].allowed;
  if (blockedForGoogle) findings.push(finding('medium', `${pathInput} is blocked for Googlebot`, { evidence: `Matched rule: ${tests[0].rule.type === 'disallow' ? 'Disallow' : 'Allow'}: ${tests[0].rule.pattern} (line ${tests[0].rule.line})`, remediation: 'Remove or narrow the rule if this URL should be crawled. Note robots.txt blocks crawling, not indexing.' }));
  return makeReport({
    target: robotsUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `robots.txt found: ${parsed.groups.length} user-agent group(s), ${parsed.groups.reduce((a, g) => a + g.rules.length, 0)} rule(s), ${parsed.sitemaps.length} sitemap(s). ${pathInput} is ${tests[0].allowed ? 'allowed' : 'blocked'} for Googlebot.`,
    sections: [
      tableSection(`Can crawlers fetch ${pathInput}?`, [{ key: 'bot', label: 'Crawler' }, { key: 'result', label: 'Result' }, { key: 'rule', label: 'Deciding rule', mono: true }],
        tests.map((x) => ({ bot: x.label, result: x.allowed ? cell('Allowed', 'ok') : cell('Blocked', 'err'), rule: x.rule ? `${x.rule.type === 'allow' ? 'Allow' : 'Disallow'}: ${x.rule.pattern} (line ${x.rule.line})` : x.agent ? `No matching rule (group: ${x.agent})` : 'No applicable group: allowed by default' }))),
      tableSection('User-agent groups', [{ key: 'agents', label: 'User-agent', mono: true }, { key: 'allow', label: 'Allow', num: true }, { key: 'disallow', label: 'Disallow', num: true }, { key: 'delay', label: 'Crawl-delay', num: true }],
        parsed.groups.map((g) => ({ agents: g.agents.join(', '), allow: g.rules.filter((r) => r.type === 'allow').length, disallow: g.rules.filter((r) => r.type === 'disallow' && r.pattern).length, delay: g.crawlDelay ?? '-' }))),
      ...(parsed.sitemaps.length ? [{ type: 'list', title: 'Sitemaps declared', items: parsed.sitemaps.map((s) => s.url) }] : []),
      { type: 'code', title: `robots.txt (${formatBytes(t.body?.bytes ?? 0)})`, text: trimTo(text, 8000) },
    ],
    notes: ['Rules are matched using the Robots Exclusion Protocol (RFC 9309): the most specific user-agent group applies, the longest matching path wins and Allow wins a tie. Each crawler may differ in details.'],
  });
}

/* ---------------------------------------------------------------- Sitemaps */
async function loadSitemap(values, ctx) {
  const { file, tried } = await locateSitemap(values.url, ctx, { ua: values.ua });
  if (!file?.text) {
    const t = file?.trace;
    return { report: makeReport({ status: 'fail', target: values.url, headline: `No sitemap found. Tried ${tried.join(', ')}.`, findings: [finding('high', 'Sitemap not found or unreadable', { evidence: file?.error || (t?.status ? `${file.url} returned HTTP ${t.status}` : t?.error?.message || 'No response.'), remediation: 'Publish a sitemap (usually /sitemap.xml) and reference it from robots.txt. Enter the exact sitemap URL if it lives elsewhere.' })] }) };
  }
  const parsed = parseSitemap(file.text);
  return { file, parsed, tried };
}
const sitemapBytes = (file) => new TextEncoder().encode(file.text).length;

/** A file cut at the read limit cannot be well-formed, so that is reported as a size limit, not as broken XML. */
function unparsableReport(file, parsed) {
  if (file.truncated) {
    return makeReport({ status: 'warn', target: file.url, headline: `The sitemap is larger than ${formatBytes(SITEMAP_MAX_BYTES)}, the most this tool reads, so it could not be parsed.`, findings: [finding('medium', 'Sitemap is larger than the read limit', { evidence: `Reading stopped after ${formatBytes(sitemapBytes(file))}; a partial XML document cannot be validated.`, remediation: 'Sitemaps may be up to 50 MB uncompressed. Split large sitemaps with a sitemap index, or validate this file locally.' })] });
  }
  return makeReport({ status: 'fail', target: file.url, headline: `The sitemap is not valid XML: ${parsed.error.message} (line ${parsed.error.line}, column ${parsed.error.column}).`, findings: [finding('critical', 'XML is not well-formed', { evidence: `Line ${parsed.error.line}, column ${parsed.error.column}: ${parsed.error.message}`, remediation: 'Fix the XML syntax; crawlers reject a sitemap that cannot be parsed.' })] });
}

async function xmlSitemapValidator(values, ctx) {
  const loaded = await loadSitemap(values, ctx);
  if (loaded.report) return loaded.report;
  const { file, parsed } = loaded;
  if (!parsed.ok) return unparsableReport(file, parsed);
  const bytes = sitemapBytes(file);
  const problems = checkEntries(parsed, { origin: new URL(file.trace.finalUrl).origin, bytes });
  const findings = toFindings(problems);
  const type = file.trace.contentType || '';
  if (!/xml|gzip|octet-stream/i.test(type)) findings.push(finding('low', `Content-Type is ${type || 'missing'}`, { evidence: type, remediation: 'Serve sitemaps as application/xml or text/xml.' }));
  if (file.truncated) findings.push(finding('medium', 'Sitemap is larger than the read limit', { evidence: `Only the first ${formatBytes(bytes)} could be validated.`, remediation: 'Sitemaps are limited to 50 MB uncompressed; check the rest with a local validator.' }));
  let sampleSection = [];
  if (parsed.kind === 'urlset') {
    const sample = parsed.entries.filter((e) => e.loc && /^https?:\/\//.test(e.loc)).slice(0, 5).map((e) => ({ url: e.loc }));
    const { results } = await probeMany(sample, ctx, { ua: values.ua });
    const bad = results.filter((r) => !r.status || r.status >= 300);
    for (const r of bad) findings.push(finding(r.status && r.status < 400 ? 'medium' : 'high', r.status ? `Sitemap URL returns HTTP ${r.status}` : 'Sitemap URL is unreachable', { evidence: r.status && r.location ? `${r.url} → ${r.location}` : r.url, remediation: 'Sitemaps should list only canonical URLs that return 200.' }));
    sampleSection = [tableSection(`HTTP check of the first ${results.length} URLs`, [{ key: 'status', label: 'Status', nowrap: true }, { key: 'url', label: 'URL', mono: true }], results.map((r) => ({ status: r.status ? cell(r.status, statusKind(r.status)) : cell('No response', 'err'), url: r.url })))];
  }
  const lastmods = parsed.entries.map((e) => e.lastmod).filter(Boolean).sort();
  return makeReport({
    target: file.url, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `${parsed.kind === 'sitemapindex' ? 'Sitemap index' : 'URL sitemap'} with ${parsed.entries.length.toLocaleString('en-US')} ${parsed.kind === 'sitemapindex' ? 'sitemaps' : 'URLs'}: ${findings.filter((f) => f.severity !== 'info').length} issue(s).`,
    sections: [kvSection('Sitemap', [['File', file.url, true], ['Type', parsed.kind === 'sitemapindex' ? 'Sitemap index' : 'URL set'], ['Entries', parsed.entries.length], ['Size (uncompressed)', formatBytes(bytes)], ['Compressed', file.compressed ? 'Yes (gzip)' : 'No'], ['With lastmod', parsed.entries.filter((e) => e.lastmod).length], ['Newest lastmod', lastmods.at(-1)], ['Oldest lastmod', lastmods[0]], ['Located via', loaded.tried.length > 1 ? loaded.tried.join(' → ') : 'Direct URL', true]]), ...sampleSection],
    notes: ['Google ignores <priority> and <changefreq>; <lastmod> is used only when it is consistently accurate.'],
  });
}

async function sitemapUrlExtractor(values, ctx) {
  const loaded = await loadSitemap(values, ctx);
  if (loaded.report) return loaded.report;
  const { file, parsed } = loaded;
  if (!parsed.ok) return unparsableReport(file, parsed);
  const max = values.max || 1000;
  let rows = [];
  const sources = [file.url];
  const notes = [];
  if (parsed.kind === 'sitemapindex') {
    for (const child of parsed.entries.filter((e) => e.loc).slice(0, 6)) {
      if (ctx.budget.remaining < 6) { notes.push('Stopped reading child sitemaps because of the per-request upstream limit.'); break; }
      const f = await fetchSitemapFile(child.loc, ctx, { ua: values.ua, soft: true });
      const p = f.text ? parseSitemap(f.text) : null;
      if (p?.ok && p.kind === 'urlset') { sources.push(child.loc); rows.push(...p.entries.map((e) => ({ ...e, source: child.loc }))); } else notes.push(`Child sitemap ${child.loc} could not be read: ${f.error || (f.trace?.status ? `HTTP ${f.trace.status}` : f.trace?.error?.message || 'no response')}${p && !p.ok ? ` (${f.truncated ? 'larger than the read limit' : p.error.message})` : ''}.`);
      if (rows.length >= max) break;
    }
    if (parsed.entries.length > 6) notes.push(`This index lists ${parsed.entries.length} sitemaps; the first 6 were read. Enter a child sitemap URL to extract the others.`);
  } else rows = parsed.entries.map((e) => ({ ...e, source: file.url }));
  const total = rows.length;
  rows = rows.slice(0, max);
  if (total > max) notes.push(`${total.toLocaleString('en-US')} URLs were found; the first ${max.toLocaleString('en-US')} are shown. Choose a higher limit to see more.`);
  return makeReport({
    status: 'info', target: file.url,
    headline: parsed.kind === 'sitemapindex'
      ? `${total.toLocaleString('en-US')} URL(s) extracted from ${pluralize(sources.length - 1, 'child sitemap')} of the sitemap index.`
      : `${total.toLocaleString('en-US')} URL(s) extracted from 1 sitemap file.`,
    sections: [tableSection('URLs', [{ key: 'loc', label: 'URL', mono: true }, { key: 'lastmod', label: 'Last modified', nowrap: true }, { key: 'changefreq', label: 'Change freq.' }, { key: 'priority', label: 'Priority', num: true }], rows.map((r) => ({ loc: r.loc, lastmod: r.lastmod || '-', changefreq: r.changefreq || '-', priority: r.priority || '-' })))],
    notes: [...notes, 'Use “Download CSV” to export the table.'],
  });
}

/* ---------------------------------------------------------------- hreflang */
const linkHeaderAlternates = (value, base) => {
  const out = [];
  for (const part of (value || '').split(/,(?=\s*<)/)) {
    const m = /<([^>]*)>(.*)/.exec(part);
    const lang = m && /hreflang="?([^";\s]+)"?/i.exec(m[2]);
    if (m && lang && /rel="?[^"]*\balternate\b/i.test(m[2])) out.push({ lang: lang[1], raw: m[1], url: resolveUrl(m[1], base), source: 'HTTP header' });
  }
  return out;
};
const hreflangChecker = (values, ctx) => withPage(values, ctx, async ({ page, trace, finalUrl }) => {
  const base = resolveUrl(page.base, finalUrl) || new URL(finalUrl);
  const alts = page.links.filter((l) => (l.rel || '').toLowerCase().split(/\s+/).includes('alternate') && l.hreflang).map((l) => ({ lang: l.hreflang, raw: l.href, url: resolveUrl(l.href, base), source: 'HTML' }));
  alts.push(...linkHeaderAlternates(trace.headerMap.link, new URL(finalUrl)));
  for (const a of alts) a.check = checkHreflang(a.lang);
  const findings = [];
  if (!alts.length) return makeReport({ status: 'info', target: finalUrl, headline: 'No hreflang annotations found.', findings: [finding('info', 'No hreflang found', { evidence: 'No <link rel="alternate" hreflang> and no Link header with hreflang.', remediation: 'Only needed for sites with the same content in several languages or regions. Sitemap-based hreflang is not checked by this tool.' })] });
  for (const sev of ['high', 'medium', 'low']) {
    const bad = alts.filter((a) => !a.check.ok && a.check.severity === sev);
    if (bad.length) findings.push(finding(sev, sev === 'high' ? `${pluralize(bad.length, 'invalid hreflang value')}` : `${pluralize(bad.length, 'hreflang value')} that search engines may not support`, { evidence: bad.map((b) => `${b.lang}: ${b.check.problem}`).join('; '), remediation: 'Use an ISO 639-1 language code, optionally a script and an ISO 3166-1 alpha-2 region (en, en-GB, zh-Hant-TW, pt-BR), or x-default.' }));
  }
  const relative = alts.filter((a) => !/^https?:\/\//i.test(a.raw || ''));
  if (relative.length) findings.push(finding('medium', 'Relative hreflang URLs', { evidence: relative.map((r) => r.raw).join(', '), remediation: 'Use fully qualified URLs.' }));
  const counts = {};
  for (const a of alts) counts[a.lang.toLowerCase()] = (counts[a.lang.toLowerCase()] || 0) + 1;
  const dupLangs = Object.entries(counts).filter(([, c]) => c > 1).map(([l]) => l);
  if (dupLangs.length) findings.push(finding('high', 'Language code used more than once', { evidence: dupLangs.join(', '), remediation: 'Each language-region code must point to exactly one URL.' }));
  const self = alts.find((a) => a.url && a.url.toString().replace(/#.*/, '') === finalUrl.replace(/#.*/, ''));
  if (!self) findings.push(finding('high', 'No self-referencing hreflang', { evidence: `${finalUrl} is not listed among its own alternates.`, remediation: 'Each page must list itself as one of its hreflang alternates.' }));
  if (!alts.some((a) => a.lang.toLowerCase() === 'x-default')) findings.push(finding('low', 'No x-default', { evidence: 'No hreflang="x-default" entry.', remediation: 'Add an x-default alternate for users whose language is not covered.' }));
  const rows = [];
  const others = alts.filter((a) => a.url && a !== self);
  const unique = [...new Map(others.map((a) => [a.url.toString(), a])).values()].slice(0, 6);
  const verdicts = new Map();
  for (const a of unique) {
    if (ctx.budget.remaining < 5) { verdicts.set(a.url.toString(), 'Not checked (upstream request limit)'); continue; }
    const p = await loadPage(a.url.toString(), ctx, { ua: values.ua, maxBytes: 300000, soft: true });
    if (!p.page) { verdicts.set(a.url.toString(), p.trace.status ? `HTTP ${p.trace.status}, no HTML` : `${p.trace.error?.category === 'BLOCKED' ? 'Not requested' : 'Unreachable'}: ${p.trace.error?.message}`); if (!p.trace.status || p.trace.status >= 400) findings.push(finding('high', 'hreflang target is not reachable', { evidence: `${a.lang}: ${a.url} → ${p.trace.status ?? p.trace.error?.message}`, remediation: 'Each alternate must return 200.' })); continue; }
    const pb = resolveUrl(p.page.base, p.finalUrl) || new URL(p.finalUrl);
    // A return link may be declared in the alternate's HTML or in its Link response header.
    const strip = (u) => u?.toString().replace(/#.*/, '');
    const back = p.page.links.some((l) => (l.rel || '').toLowerCase().split(/\s+/).includes('alternate') && l.hreflang && strip(resolveUrl(l.href, pb)) === strip(finalUrl))
      || linkHeaderAlternates(p.trace.headerMap.link, new URL(p.finalUrl)).some((x) => strip(x.url) === strip(finalUrl));
    verdicts.set(a.url.toString(), back ? 'Links back (reciprocal)' : 'Does not link back');
    if (!back) findings.push(finding('high', `Missing return link from ${a.lang}`, { evidence: `${a.url} does not list ${finalUrl} as an alternate.`, remediation: 'hreflang annotations must be reciprocal; otherwise search engines may ignore them.' }));
  }
  for (const a of alts) rows.push({ lang: a.lang, valid: a.check.ok ? cell('Valid', 'ok') : cell(a.check.severity === 'high' ? 'Invalid' : 'Unsupported', a.check.severity === 'high' ? 'err' : 'warn'), url: a.url?.toString() || a.raw, source: a.source, back: a === self ? 'This page' : verdicts.get(a.url?.toString()) || 'Not checked' });
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `${alts.length} hreflang alternate(s); ${findings.filter((f) => f.severity !== 'info' && f.severity !== 'low').length} serious issue(s).`,
    sections: [tableSection('hreflang annotations', [{ key: 'lang', label: 'Language', mono: true }, { key: 'valid', label: 'Code' }, { key: 'url', label: 'URL', mono: true }, { key: 'source', label: 'Declared in' }, { key: 'back', label: 'Return link' }], rows)],
    notes: ['Up to 6 alternates are fetched to verify return links. hreflang in XML sitemaps is not evaluated.', ...(hasCodeData() ? [] : ['This runtime has no ICU code data, so only the shape of each code was checked.'])],
  });
});

/* ---------------------------------------------------------------- Schema */
const schemaMarkupValidator = (values, ctx) => withPage(values, ctx, ({ page, finalUrl, trace }) => {
  const blocks = extractJsonLd(page);
  if (!blocks.length) return makeReport({ status: 'info', target: finalUrl, headline: 'No JSON-LD structured data found on this page.', findings: [finding('info', 'No JSON-LD', { evidence: 'No <script type="application/ld+json"> blocks.', remediation: 'Add JSON-LD for the page type (Article, Product, Organization, FAQPage, BreadcrumbList …) if you want rich results.' })], notes: ['Microdata and RDFa are not evaluated by this tool.', ...pageNotes({ trace })] });
  const findings = [];
  const rows = [];
  for (const b of blocks) {
    if (!b.ok) { findings.push(finding('critical', `JSON-LD block ${b.index + 1} is not valid JSON`, { evidence: `${b.error}${b.snippet ? ` — starts with: ${b.snippet}` : ''}`, remediation: 'Fix the JSON syntax (quotes, commas, brackets). Invalid JSON-LD is ignored entirely.' })); continue; }
    const v = validateJsonLd(b.data, `Block ${b.index + 1}`);
    findings.push(...toFindings(v.issues));
    for (const n of v.nodes) rows.push({ block: b.index + 1, type: n.type, name: n.name || '-', status: n.missingRequired.length ? cell('Required missing', 'err') : n.missingRecommended.length ? cell('Recommended missing', 'warn') : n.known ? cell('Complete', 'ok') : cell('Not checked', 'unknown'), missing: [...n.missingRequired.map((m) => `required: ${m}`), ...n.missingRecommended.map((m) => `recommended: ${m}`)].join('; ') || '-' });
  }
  const types = [...new Set(rows.map((r) => r.type))];
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `${blocks.length} JSON-LD block(s), ${rows.length} item(s) (${types.join(', ') || 'none'}): ${findings.filter((f) => ['critical', 'high'].includes(f.severity)).length} error(s).`,
    sections: [tableSection('Structured data items', [{ key: 'block', label: 'Block', num: true }, { key: 'type', label: 'Type', mono: true }, { key: 'name', label: 'Name' }, { key: 'status', label: 'Status' }, { key: 'missing', label: 'Missing properties' }], rows)],
    notes: ['This checks JSON-LD syntax and the properties Google documents as required or recommended for common types. It is not the full schema.org validator, does not check microdata or RDFa, and does not determine rich-result eligibility. Use Google\'s Rich Results Test and validator.schema.org for that.', ...pageNotes({ trace })],
  });
});

/* ---------------------------------------------------------------- Headings, images, links */
const headingStructureChecker = (values, ctx) => withPage(values, ctx, ({ page, finalUrl, trace }) => {
  const hs = page.headings;
  const findings = [];
  const h1s = hs.filter((h) => h.level === 1);
  if (!h1s.length) findings.push(finding('high', 'No <h1>', { evidence: `${hs.length} heading(s), none at level 1.`, remediation: 'Add one <h1> that states the main topic of the page.' }));
  if (h1s.length > 1) findings.push(finding('low', `${h1s.length} <h1> elements`, { evidence: h1s.map((h) => h.text || '(empty)').join(' | '), remediation: 'HTML allows several, but one clear <h1> keeps the outline unambiguous for users and assistive technology.' }));
  let prev = 0;
  const skips = [];
  hs.forEach((h, i) => { if (prev && h.level > prev + 1) skips.push(`h${prev} → h${h.level} ("${trimTo(h.text, 40)}")`); if (!h.text) findings.push(finding('medium', `Empty <h${h.level}> (heading ${i + 1})`, { evidence: '<h' + h.level + '></h' + h.level + '>', remediation: 'Remove it or give it text. Empty headings confuse screen reader navigation.' })); prev = h.level; });
  if (skips.length) findings.push(finding('medium', `${skips.length} skipped heading level(s)`, { evidence: skips.slice(0, 5).join('; '), remediation: 'Do not skip levels (for example h2 → h4). Use CSS for size, headings for structure.' }));
  if (hs.length && hs[0].level !== 1 && h1s.length) findings.push(finding('low', 'First heading is not the <h1>', { evidence: `First heading is h${hs[0].level}.`, remediation: 'Put the <h1> before other headings.' }));
  const dup = hs.filter((h, i) => h.text && hs.findIndex((x) => x.text.toLowerCase() === h.text.toLowerCase() && x.level === h.level) !== i);
  if (dup.length) findings.push(finding('low', `${dup.length} duplicate heading(s)`, { evidence: dup.slice(0, 3).map((d) => d.text).join(' | '), remediation: 'Make sibling headings distinct.' }));
  const long = hs.filter((h) => h.text.length > 70);
  if (long.length) findings.push(finding('info', `${long.length} heading(s) over 70 characters`, { evidence: long.slice(0, 2).map((d) => trimTo(d.text, 90)).join(' | '), remediation: 'Shorter headings scan better.' }));
  if (!hs.length) return makeReport({ status: 'fail', target: finalUrl, headline: 'The page has no headings.', findings: [finding('high', 'No headings', { evidence: 'No <h1>–<h6> in the HTML sent by the server.', remediation: 'Structure the content with headings. Note: headings added by JavaScript after load are not seen by this tool.' })] });
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `${hs.length} heading(s): ${[1, 2, 3, 4, 5, 6].map((l) => `${hs.filter((h) => h.level === l).length}×h${l}`).filter((s) => !s.startsWith('0')).join(', ')}.`,
    sections: [tableSection('Document outline', [{ key: 'n', label: '#', num: true }, { key: 'level', label: 'Level', nowrap: true }, { key: 'text', label: 'Heading text' }], hs.map((h, i) => ({ n: i + 1, level: `h${h.level}`, text: `${'— '.repeat(h.level - 1)}${h.text || '(empty)'}` })))],
    notes: ['Based on the HTML returned by the server; content rendered by JavaScript is not included.', ...pageNotes({ trace })],
  });
});

const GENERIC_FILENAME = /^(img|image|dsc|pic|photo|screenshot|untitled)[-_ ]?\d*\.(jpe?g|png|gif|webp|avif|svg)$/i;
const imageAltChecker = (values, ctx) => withPage(values, ctx, ({ page, finalUrl, trace }) => {
  const imgs = page.images.filter((i) => i.src || i.srcset);
  const findings = [];
  const missing = imgs.filter((i) => i.alt === null && i.role !== 'presentation' && i.role !== 'none');
  const empty = imgs.filter((i) => i.alt === '');
  const emptyInLink = empty.filter((i) => i.insideAnchor);
  const long = imgs.filter((i) => i.alt && i.alt.length > 125);
  const filename = imgs.filter((i) => i.alt && (GENERIC_FILENAME.test(i.alt.trim()) || /\.(jpe?g|png|gif|webp|svg)$/i.test(i.alt.trim())));
  const label = (i) => trimTo(i.src || i.srcset, 90);
  if (missing.length) findings.push(finding('high', `${pluralize(missing.length, 'image')} without an alt attribute`, { evidence: missing.slice(0, 5).map(label).join('; '), remediation: 'Add alt text describing the image, or alt="" if it is purely decorative (WCAG 1.1.1).' }));
  if (emptyInLink.length) findings.push(finding('medium', `${pluralize(emptyInLink.length, 'linked image')} with empty alt`, { evidence: emptyInLink.slice(0, 5).map(label).join('; '), remediation: 'An image that is the only content of a link needs alt text that describes the link destination, otherwise the link has no accessible name (WCAG 2.4.4).' }));
  if (long.length) findings.push(finding('low', `${pluralize(long.length, 'alt text')} over 125 characters`, { evidence: long.slice(0, 3).map((i) => trimTo(i.alt, 80)).join(' | '), remediation: 'Keep alt text concise; describe long content in surrounding text.' }));
  if (filename.length) findings.push(finding('low', `${pluralize(filename.length, 'alt text')} look like file names`, { evidence: filename.slice(0, 5).map((i) => i.alt).join(', '), remediation: 'Write a description instead of a file name.' }));
  const state = (i) => (i.alt === null ? cell('Missing', 'err') : i.alt === '' ? cell(i.insideAnchor ? 'Empty (in link)' : 'Empty (decorative)', i.insideAnchor ? 'warn' : 'unknown') : cell('Present', 'ok'));
  return makeReport({
    target: finalUrl, findings, status: imgs.length ? undefined : 'info',
    headline: imgs.length ? `${imgs.length} image(s): ${missing.length} missing alt, ${empty.length} empty alt, ${imgs.length - missing.length - empty.length} with alt text.` : 'No <img> elements found in the HTML.',
    sections: [tableSection('Images', [{ key: 'state', label: 'Alt status', nowrap: true }, { key: 'alt', label: 'Alt text' }, { key: 'src', label: 'Source', mono: true }], imgs.map((i) => ({ state: state(i), alt: i.alt || '-', src: i.src || i.srcset })))],
    notes: ['Whether alt text is accurate and useful needs human judgment; this tool only checks presence, emptiness, length and file-name patterns. Images inserted by JavaScript or CSS backgrounds are not seen.', ...pageNotes({ trace })],
  });
});

const GENERIC_ANCHOR = /^(click here|here|read more|more|learn more|link|this|this link|details|continue|go)$/i;
const internalLinkChecker = (values, ctx) => withPage(values, ctx, ({ page, finalUrl, trace }) => {
  const base = resolveUrl(page.base, finalUrl) || new URL(finalUrl);
  const host = new URL(finalUrl).hostname.replace(/^www\./, '');
  const links = [];
  for (const a of page.anchors) {
    const href = (a.href || '').trim();
    if (!href || href.startsWith('#') || /^(mailto|tel|javascript|sms|data):/i.test(href)) continue;
    const u = resolveUrl(href, base);
    if (!u) continue;
    const text = a.text || a.ariaLabel || a.title || '';
    links.push({ url: u.toString(), internal: u.hostname.replace(/^www\./, '') === host, text, rel: a.rel, nofollow: /nofollow|sponsored|ugc/i.test(a.rel), hasImage: a.hasImage, rawHref: href });
  }
  const internal = links.filter((l) => l.internal);
  const external = links.filter((l) => !l.internal);
  const findings = [];
  const noText = internal.filter((l) => !l.text && !l.hasImage);
  const generic = internal.filter((l) => GENERIC_ANCHOR.test(l.text.trim()));
  const nf = internal.filter((l) => l.nofollow);
  const insecure = internal.filter((l) => l.url.startsWith('http://') && finalUrl.startsWith('https://'));
  const unique = new Set(internal.map((l) => l.url.replace(/#.*/, '')));
  if (!internal.length) findings.push(finding('medium', 'No internal links', { evidence: 'The HTML has no links to the same site.', remediation: 'Link to related pages with descriptive anchor text so visitors and crawlers can discover them.' }));
  if (noText.length) findings.push(finding('medium', `${pluralize(noText.length, 'internal link')} without anchor text`, { evidence: noText.slice(0, 4).map((l) => l.url).join('; '), remediation: 'Give every link visible text or an aria-label.' }));
  if (generic.length) findings.push(finding('low', `${pluralize(generic.length, 'internal link')} with generic anchor text`, { evidence: [...new Set(generic.map((l) => `"${l.text}"`))].join(', '), remediation: 'Use descriptive anchor text (“pricing plans”, not “click here”).' }));
  if (nf.length) findings.push(finding('info', `${pluralize(nf.length, 'internal link')} marked nofollow, sponsored or ugc`, { evidence: nf.slice(0, 3).map((l) => l.url).join('; '), remediation: 'Internal links normally should not be nofollow.' }));
  if (insecure.length) findings.push(finding('medium', `${pluralize(insecure.length, 'internal link')} use http://`, { evidence: insecure.slice(0, 3).map((l) => l.url).join('; '), remediation: 'Link to the https:// URLs to avoid redirects and mixed signals.' }));
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `${internal.length} internal link(s) to ${unique.size} unique page(s) and ${external.length} external link(s).`,
    sections: [
      kvSection('Summary', [['Internal links', internal.length], ['Unique internal URLs', unique.size], ['External links', external.length], ['Nofollow/sponsored/ugc', links.filter((l) => l.nofollow).length], ['Total <a href> found', links.length]]),
      tableSection('Internal links', [{ key: 'text', label: 'Anchor text' }, { key: 'url', label: 'URL', mono: true }, { key: 'rel', label: 'rel', mono: true }], internal.map((l) => ({ text: l.text || (l.hasImage ? '(image)' : '(none)'), url: l.url, rel: l.rel || '-' }))),
    ],
    notes: ['Links are read from the HTML only; this tool does not request the linked URLs (use the Broken Link Checker for that). www and non-www are treated as the same site.', ...pageNotes({ trace })],
  });
});

async function brokenImageChecker(values, ctx) {
  const loaded = await loadPage(values.url, ctx, { ua: values.ua });
  if (!loaded.isHtml) return notHtmlReport(loaded, values.url);
  const { page, finalUrl, trace } = loaded;
  const base = resolveUrl(page.base, finalUrl) || new URL(finalUrl);
  const map = new Map();
  let inline = 0;
  let unresolvable = 0;
  for (const i of page.images) {
    const raw = i.src || srcsetUrls(i.srcset)[0];
    if (!raw) { unresolvable++; continue; }
    if (/^data:/i.test(raw)) { inline++; continue; }
    const u = resolveUrl(raw, base);
    if (!u) { unresolvable++; continue; }
    u.hash = '';
    if (!map.has(u.toString())) map.set(u.toString(), { url: u.toString(), alt: i.alt });
  }
  const items = [...map.values()];
  const offset = values.offset || 0;
  const slice = items.slice(offset, offset + 40);
  const { results, stoppedForBudget } = await probeMany(slice, ctx, { ua: values.ua, wantType: true });
  const findings = [];
  const refused = results.filter((r) => r.category === 'BLOCKED');
  const broken = results.filter((r) => !refused.includes(r) && (!r.status || r.status >= 400));
  if (refused.length) findings.push(finding('info', `${pluralize(refused.length, 'image URL')} not requested`, { evidence: refused.map((r) => `${r.url}: ${r.error}`).join('; '), remediation: 'This service does not contact private or reserved addresses, non-standard ports or itself. Visitors on the public internet cannot load these images either.' }));
  const notImage = results.filter((r) => r.status && r.status < 400 && r.status >= 200 && r.contentType && !/^image\//i.test(r.contentType) && !/svg|octet-stream/i.test(r.contentType));
  for (const r of broken) findings.push(finding(r.status && r.status >= 400 && r.status < 500 && ![401, 403, 429].includes(r.status) ? 'high' : 'medium', r.status ? `Image returns HTTP ${r.status}` : 'Image is unreachable', { evidence: r.status ? r.url : `${r.url}: ${r.error}`, remediation: 'Fix the image path, restore the file, or remove the <img>.' }));
  for (const r of notImage) findings.push(finding('medium', 'Image URL does not return an image', { evidence: `${r.url} is ${r.contentType}`, remediation: 'The URL probably returns an error page or HTML. Fix the path.' }));
  if (page.images.some((i) => !i.src && !i.srcset)) findings.push(finding('medium', `${pluralize(page.images.filter((i) => !i.src && !i.srcset).length, 'image')} without a src`, { evidence: '<img> with no src or srcset', remediation: 'Every <img> needs a source (lazy-loading scripts that use data-src are not evaluated).' }));
  const remaining = items.length - offset - results.length;
  const notes = [];
  if (remaining > 0) notes.push(`${remaining} more image(s) were not checked in this run. Set “Start at image” to ${offset + results.length} to continue.`);
  if (stoppedForBudget) notes.push('The check stopped early because of the per-request upstream limit.');
  if (inline) notes.push(`${inline} inline data: image(s) were skipped (nothing to fetch).`);
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity === 'high') ? 'fail' : findings.length || remaining > 0 ? 'warn' : 'pass',
    headline: `${results.length} of ${items.length} unique image URL(s) checked: ${broken.length} broken${notImage.length ? `, ${notImage.length} not images` : ''}.`,
    sections: [tableSection('Images', [{ key: 'status', label: 'Status', nowrap: true }, { key: 'type', label: 'Type', mono: true }, { key: 'url', label: 'URL', mono: true }], [...results].sort((a, b) => (b.status ?? 999) - (a.status ?? 999)).map((r) => ({ status: r.status ? cell(r.status, statusKind(r.status)) : refused.includes(r) ? cell('Not requested', 'unknown') : cell('No response', 'err'), type: r.contentType || '-', url: r.url })))],
    notes: [...notes, ...pageNotes({ trace }), unresolvable ? `${unresolvable} <img> without usable src were ignored.` : ''].filter(Boolean),
  });
}

/* ---------------------------------------------------------------- SERP preview, keyword density */
const serpSnippetPreview = (values, ctx) => withPage(values, ctx, ({ page, finalUrl, trace }) => {
  const title = page.title || '';
  const desc = metaContent(page, 'description') || '';
  const u = new URL(finalUrl);
  const crumbs = [u.hostname, ...u.pathname.split('/').filter(Boolean).map((p) => { try { return decodeURIComponent(p); } catch { return p; } })].join(' › ');
  const cut = (s, n) => (s.length > n ? `${s.slice(0, n - 1).trimEnd()}…` : s);
  const findings = [];
  if (!title) findings.push(finding('high', 'No title: search engines will generate one', { remediation: 'Add a <title>.' }));
  else if (title.length > 60) findings.push(finding('low', 'Title may be truncated', { evidence: `${title.length} characters; roughly the first 60 are shown.`, remediation: 'Shorten the title or put key words first.' }));
  if (!desc) findings.push(finding('medium', 'No meta description', { evidence: 'Search engines will pick text from the page instead.', remediation: 'Add a 70–160 character description.' }));
  else if (desc.length > 160) findings.push(finding('low', 'Description may be truncated', { evidence: `${desc.length} characters; roughly the first 160 are shown on desktop.`, remediation: 'Shorten the description.' }));
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `Title ${title.length} chars, description ${desc.length} chars: ${findings.length ? 'may be truncated or missing' : 'fits typical limits'}.`,
    sections: [
      { type: 'serp', title: 'Desktop preview (approximation)', url: crumbs, title_text: cut(title || u.hostname, 60), description: cut(desc || '(no description: the search engine chooses text from the page)', 160), note: 'Typical limits: about 60 characters of title and 160 of description.' },
      { type: 'serp', title: 'Mobile preview (approximation)', url: crumbs, title_text: cut(title || u.hostname, 60), description: cut(desc || '(no description: the search engine chooses text from the page)', 120), note: 'Mobile snippets are often shorter.' },
      kvSection('Source', [['Title', title || undefined, true], ['Description', desc || undefined, true], ['URL', finalUrl, true]]),
    ],
    notes: ['This is an approximation. Search engines truncate by pixel width, rewrite titles and descriptions, and may show different text for different queries. It shows what your markup supplies, not what Google will display.', ...pageNotes({ trace })],
  });
});

const keywordDensityChecker = (values, ctx) => withPage(values, ctx, ({ page, finalUrl, trace }) => {
  const text = page.text;
  const d = keywordDensity(text, { top: 15 });
  const findings = [];
  if (d.totalWords < 100) findings.push(finding('info', `Only ${d.totalWords} words of body text`, { evidence: 'Very little text was found in the HTML.', remediation: 'Text rendered by JavaScript is not seen by this tool.' }));
  const top = d.byLength[1][0];
  if (top && top.density > 5) findings.push(finding('low', `“${top.phrase}” makes up ${top.density}% of the words`, { evidence: `${top.count} occurrences in ${d.totalWords} words.`, remediation: 'There is no official density threshold, but very repetitive text reads poorly. Write for people and vary wording.' }));
  let focus = [];
  if (values.keyword) {
    const kw = values.keyword.toLowerCase().trim();
    const words = kw.split(/\s+/).length;
    const re = new RegExp(`(?<![\\p{L}\\p{N}])${kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+')}(?![\\p{L}\\p{N}])`, 'giu');
    const count = (text.match(re) || []).length;
    const inTitle = (page.title || '').toLowerCase().includes(kw);
    const inH1 = page.headings.some((h) => h.level === 1 && h.text.toLowerCase().includes(kw));
    const inDesc = (metaContent(page, 'description') || '').toLowerCase().includes(kw);
    focus = [kvSection(`Keyword “${values.keyword}”`, [['Occurrences in body text', count], ['Density', `${d.totalWords ? ((count * words) / d.totalWords * 100).toFixed(2) : 0}%`], ['In <title>', inTitle ? 'Yes' : 'No'], ['In first <h1>', inH1 ? 'Yes' : 'No'], ['In meta description', inDesc ? 'Yes' : 'No']])];
    if (!count) findings.push(finding('low', `“${values.keyword}” does not appear in the body text`, { remediation: 'If this is the page topic, mention it naturally in the content.' }));
  }
  const cols = [{ key: 'phrase', label: 'Phrase', mono: true }, { key: 'count', label: 'Count', num: true }, { key: 'density', label: 'Density', num: true }];
  const fmt = (arr) => arr.map((r) => ({ ...r, density: `${r.density}%` }));
  return makeReport({
    target: finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? 'warn' : 'info',
    headline: `${d.totalWords.toLocaleString('en-US')} words analyzed. Top term: ${top ? `“${top.phrase}” (${top.count}×, ${top.density}%)` : 'none repeated'}.`,
    sections: [...focus, tableSection('Single words', cols, fmt(d.byLength[1])), tableSection('Two-word phrases', cols, fmt(d.byLength[2])), tableSection('Three-word phrases', cols, fmt(d.byLength[3]))],
    notes: ['Stop words (the, and, of …) are excluded from phrase edges. Density = occurrences × words in phrase ÷ total words. Search engines publish no ideal density; use this to spot repetition, not to hit a target. English stop words only.', ...pageNotes({ trace })],
  });
});

export const seoChecks = {
  'meta-tag-checker': metaTagChecker,
  'canonical-url-checker': canonicalChecker,
  'robots-txt-checker': robotsTxtChecker,
  'xml-sitemap-validator': xmlSitemapValidator,
  'sitemap-url-extractor': sitemapUrlExtractor,
  'hreflang-checker': hreflangChecker,
  'schema-markup-validator': schemaMarkupValidator,
  'heading-structure-checker': headingStructureChecker,
  'image-alt-checker': imageAltChecker,
  'internal-link-checker': internalLinkChecker,
  'broken-image-checker': brokenImageChecker,
  'serp-snippet-preview': serpSnippetPreview,
  'keyword-density-checker': keywordDensityChecker,
};
