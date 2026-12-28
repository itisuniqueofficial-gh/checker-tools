// AI & crawler category. These tools read robots.txt, llms.txt, headers and markup. They state what a site tells crawlers; none of
// them can show whether a crawler obeys it, whether a page is indexed, or whether an AI product will cite it.
import { cell, finding, kvSection, makeReport, tableSection } from '../../core/report.js';
import { AI_BOTS, COMMON_TOKEN_MISTAKES, contentSignals, PURPOSE_LABEL } from '../../engines/ai-bots.js';
import { metaContent, resolveUrl } from '../../engines/html-parser.js';
import { imageSize } from '../../engines/image-size.js';
import { effectiveDirectives } from '../../engines/indexability.js';
import { groupFor, isAllowed, parseRobots, ROBOTS_MAX_BYTES } from '../../engines/robots.js';
import { extractJsonLd, validateJsonLd } from '../../engines/schema.js';
import { formatBytes } from '../../core/formatters.js';
import { USER_AGENTS } from '../../core/user-agents.js';
import { chainErrorFinding, chainSection, connectionFailureReport, http, isRedirectFailure, loadPage, notHtmlReport, pluralize, probeMany, trimTo } from '../helpers.js';

const worst = (fs) => (fs.some((f) => ['critical', 'high'].includes(f.severity)) ? 'fail' : fs.some((f) => ['medium', 'low'].includes(f.severity)) ? 'warn' : 'pass');

async function fetchRobots(url, ctx, ua) {
  const origin = new URL(url).origin;
  const robotsUrl = `${origin}/robots.txt`;
  const t = await http(robotsUrl, ctx, { ua, readBody: { maxBytes: ROBOTS_MAX_BYTES + 50000 } });
  const ok = t.status === 200 && Boolean(t.body) && !/^\s*<(!doctype|html)/i.test(t.body.text);
  // RFC 9309 section 2.3.1: 4xx means "no robots.txt, everything allowed"; 5xx or an unreachable server means crawlers assume
  // complete disallow. A 200 that is not a robots file (an HTML page) or a redirect chain that never ends contains no rules, so
  // crawlers parse nothing and everything is allowed; that case is reported as "invalid" with a finding.
  const state = ok ? 'present'
    : !t.status ? 'unreachable'
      : t.status >= 500 ? 'server-error'
        : t.status >= 400 ? 'absent' : 'invalid';
  return { robotsUrl, trace: t, state, parsed: ok ? parseRobots(t.body.text) : parseRobots(''), text: ok ? t.body.text : '' };
}

const pathOf = (u) => { const x = new URL(u); return `${x.pathname}${x.search}` || '/'; };

/* ------------------------------------------------------------------ AI crawler access */
async function aiCrawlerChecker(v, ctx) {
  const r = await fetchRobots(v.url, ctx, 'default');
  if (r.state === 'unreachable') return connectionFailureReport(r.trace, r.robotsUrl);
  const path = v.path ? (v.path.startsWith('/') ? v.path : `/${v.path}`) : pathOf(v.url);
  const rows = AI_BOTS.map((b) => {
    if (r.state !== 'present') {
      const via = { absent: `robots.txt returned HTTP ${r.trace.status}: no rules, everything allowed`, invalid: 'robots.txt is not a robots file: no rules, everything allowed', 'server-error': `robots.txt returned HTTP ${r.trace.status}: crawlers assume everything is disallowed` }[r.state];
      return { ...b, allowed: r.state !== 'server-error', rule: null, via };
    }
    const res = isAllowed(r.parsed, b.product.toLowerCase(), path);
    const named = r.parsed.groups.some((g) => g.agents.includes(b.product.toLowerCase()));
    return { ...b, allowed: res.allowed, rule: res.rule, via: named ? 'Named group' : res.agent === '*' ? 'Default (*) group' : 'No group: allowed by default' };
  });
  const blocked = rows.filter((x) => !x.allowed);
  const findings = [];
  if (r.state === 'invalid') findings.push(finding('medium', 'robots.txt did not return a usable file', { evidence: `${r.robotsUrl} → HTTP ${r.trace.status}${r.trace.contentType ? ` (${r.trace.contentType})` : ''}${r.trace.error ? `: ${r.trace.error.message}` : ''}. Crawlers find no rules in it, so they treat everything as allowed.`, remediation: 'Serve robots.txt as text/plain with status 200, or return 404 if you have no rules.' }));
  if (r.state === 'server-error') findings.push(finding('high', `robots.txt returned HTTP ${r.trace.status}`, { evidence: `${r.robotsUrl} → HTTP ${r.trace.status}. RFC 9309 tells crawlers to assume complete disallow while robots.txt answers with a server error (Google does so for up to 30 days, then may use a cached copy).`, remediation: 'Fix the server error so robots.txt answers 200 (or 404 if there are no rules).' }));
  const training = blocked.filter((b) => b.purpose === 'training');
  const search = blocked.filter((b) => b.purpose === 'search' || b.purpose === 'user');
  if (blocked.length === rows.length) findings.push(finding('info', 'Every listed AI crawler is blocked for this path', { evidence: `${blocked.length} of ${rows.length}`, remediation: 'If you want to appear in AI search answers, allow the search and user-fetch crawlers while blocking training ones.' }));
  else if (training.length && !search.length) findings.push(finding('info', 'Training crawlers are blocked, AI search crawlers are allowed', { evidence: training.map((b) => b.product).join(', '), remediation: 'This is a common policy: opt out of model training but remain available to AI search and assistants.' }));
  if (!blocked.length && r.state === 'present') findings.push(finding('info', 'No AI crawler is restricted', { evidence: 'All listed crawlers may fetch this path according to robots.txt.', remediation: 'Add Disallow rules for the crawlers you want to exclude, for example "User-agent: GPTBot" and "Disallow: /".' }));
  return makeReport({
    status: findings.some((f) => f.severity !== 'info') ? worst(findings) : 'info', target: r.robotsUrl, findings,
    headline: `${rows.length - blocked.length} of ${rows.length} known AI crawlers may fetch ${path} according to robots.txt${r.state === 'absent' ? ' (no robots.txt: everything is allowed)' : ''}.`,
    sections: [tableSection(`Access for ${path}`, [{ key: 'token', label: 'Crawler', mono: true }, { key: 'operator', label: 'Operator' }, { key: 'purpose', label: 'Purpose' }, { key: 'result', label: 'robots.txt says' }, { key: 'why', label: 'Decided by' }],
      rows.map((b) => ({ token: b.product, operator: b.operator, purpose: PURPOSE_LABEL[b.purpose], result: b.allowed ? cell('Allowed', 'ok') : cell('Blocked', 'err'), why: b.rule ? `${b.rule.type === 'allow' ? 'Allow' : 'Disallow'}: ${b.rule.pattern} (line ${b.rule.line}) · ${b.via}` : b.via })))],
    notes: ['robots.txt is a voluntary standard: well-behaved crawlers follow it, others may not, and it does not stop content that is already in a model or index. Whether any AI product uses, cites or ranks your content cannot be determined from robots.txt. Tokens follow each operator\'s published documentation and can change.'],
  });
}

async function robotsAiRulesChecker(v, ctx) {
  const r = await fetchRobots(v.url, ctx, 'default');
  if (r.state === 'unreachable') return connectionFailureReport(r.trace, r.robotsUrl);
  if (r.state === 'server-error') return makeReport({ status: 'fail', target: r.robotsUrl, headline: `robots.txt returned HTTP ${r.trace.status}, so crawlers assume everything is disallowed.`, findings: [finding('high', `robots.txt returned HTTP ${r.trace.status}`, { evidence: `${r.robotsUrl} → HTTP ${r.trace.status}. RFC 9309 tells crawlers to assume complete disallow while robots.txt answers with a server error.`, remediation: 'Fix the server error so robots.txt answers 200 (or 404 if there are no rules).' })], sections: [chainSection(r.trace.chain)] });
  if (r.state !== 'present') return makeReport({ status: r.state === 'absent' ? 'info' : 'warn', target: r.robotsUrl, headline: r.state === 'absent' ? 'No robots.txt: no AI-specific rules exist.' : 'robots.txt is not usable, so crawlers find no rules in it.', findings: [finding(r.state === 'absent' ? 'info' : 'medium', r.state === 'absent' ? 'No robots.txt' : 'robots.txt is not a robots file', { evidence: `${r.robotsUrl} → HTTP ${r.trace.status}${r.trace.contentType ? ` (${r.trace.contentType})` : ''}${r.trace.error ? `: ${r.trace.error.message}` : ''}`, remediation: 'Create /robots.txt (text/plain, HTTP 200) with a group per AI crawler you want to allow or disallow.' })], sections: [chainSection(r.trace.chain)] });
  const p = r.parsed;
  const findings = [];
  const tokens = new Set(AI_BOTS.map((b) => b.product.toLowerCase()));
  const agentsUsed = [...new Set(p.groups.flatMap((g) => g.agents))];
  const named = AI_BOTS.filter((b) => agentsUsed.includes(b.product.toLowerCase()));
  const unnamed = AI_BOTS.filter((b) => !agentsUsed.includes(b.product.toLowerCase()));
  for (const a of agentsUsed) if (COMMON_TOKEN_MISTAKES[a]) findings.push(finding('medium', `"${a}" is not a valid crawler token`, { evidence: `User-agent: ${a}`, remediation: `Use ${COMMON_TOKEN_MISTAKES[a]}. Crawlers ignore groups for tokens they do not recognize.` }));
  const star = p.groups.find((g) => g.agents.includes('*'));
  const starBlocksAll = star?.rules.some((x) => x.type === 'disallow' && x.pattern === '/');
  for (const b of named) {
    const g = p.groups.filter((x) => x.agents.includes(b.product.toLowerCase()));
    const blocksAll = g.some((x) => x.rules.some((y) => y.type === 'disallow' && y.pattern === '/'));
    const allowsAll = g.every((x) => x.rules.every((y) => !(y.type === 'disallow' && y.pattern)));
    if (starBlocksAll && allowsAll) findings.push(finding('info', `${b.product} is explicitly allowed while * is blocked`, { evidence: `User-agent: ${b.product} has no Disallow, but User-agent: * has Disallow: /`, remediation: 'This is a valid allow-list pattern; confirm it is intentional.' }));
    if (blocksAll && b.purpose === 'user') findings.push(finding('info', `${b.product} (user-requested fetches) is blocked`, { evidence: `${b.operator} fetches pages only when a person asks an assistant to.`, remediation: 'Blocking it prevents assistants from reading the page for users.' }));
  }
  if (!named.length) findings.push(finding('info', 'No AI crawler is named in robots.txt', { evidence: 'All AI crawlers fall under the default (*) group.', remediation: 'Add a group per crawler if you want a different policy for AI than for search engines.' }));
  const signals = contentSignals(p);
  if (signals.length) findings.push(finding('info', 'Content-Signal directives found', { evidence: signals.map((s) => `${s.agents.join(',')}: ${Object.entries(s.signals).map(([k, x]) => `${k}=${x}`).join(', ')}`).join(' | '), remediation: 'Content signals express preferences for search, AI input and AI training; they are a preference signal, not enforcement.' }));
  for (const i of p.issues.filter((x) => !/Content-Signal/i.test(x.text))) findings.push(finding('low', `Line ${i.line}: ${i.problem}`, { evidence: i.text, remediation: 'Fix or remove the line.' }));
  const rows = AI_BOTS.map((b) => {
    const g = groupFor(p, b.product.toLowerCase());
    const own = p.groups.some((x) => x.agents.includes(b.product.toLowerCase()));
    return { token: b.product, purpose: PURPOSE_LABEL[b.purpose], source: own ? cell('Own group', 'ok') : g.agent === '*' ? cell('Falls back to *', 'unknown') : cell('No group', 'unknown'), rules: g.rules.length ? g.rules.slice(0, 4).map((x) => `${x.type === 'allow' ? 'Allow' : 'Disallow'}: ${x.pattern || '(empty)'}`).join('; ') : '-' };
  });
  return makeReport({
    status: findings.some((f) => f.severity !== 'info') ? worst(findings) : 'info', target: r.robotsUrl, findings,
    headline: `${named.length} of ${AI_BOTS.length} known AI crawlers have their own rules; ${unnamed.length} fall back to the default group.`,
    sections: [tableSection('AI crawler rules', [{ key: 'token', label: 'Crawler', mono: true }, { key: 'purpose', label: 'Purpose' }, { key: 'source', label: 'Rule source' }, { key: 'rules', label: 'Effective rules', mono: true }], rows),
      kvSection('robots.txt', [['File', r.robotsUrl, true], ['Size', formatBytes(p.bytes)], ['User-agent groups', p.groups.length], ['Agents named', agentsUsed.filter((a) => a !== '*').join(', ') || 'None', true], ['Unrecognized-as-AI tokens', agentsUsed.filter((a) => a !== '*' && !tokens.has(a)).join(', ') || undefined, true]])],
    notes: ['This audits what robots.txt says about AI crawlers. It cannot show whether a crawler obeys it. Other protocols (meta robots, X-Robots-Tag, WAF rules) can block AI traffic regardless of robots.txt.'],
  });
}

/* ------------------------------------------------------------------ llms.txt */
async function llmsTxtChecker(v, ctx) {
  const origin = new URL(v.url).origin;
  const url = `${origin}/llms.txt`;
  const t = await http(url, ctx, { readBody: { maxBytes: 600000 } });
  if (!t.status) return connectionFailureReport(t, url);
  const full = ctx.budget.remaining > 6 ? await http(`${origin}/llms-full.txt`, ctx, { method: 'HEAD', followRedirects: false }) : null;
  const findings = [];
  const proposal = 'llms.txt is a community proposal (llmstxt.org), not a standard. No AI provider has committed to reading it, so a valid file does not guarantee any effect.';
  if (t.status !== 200 || !t.body || /^\s*<(!doctype|html)/i.test(t.body.text)) {
    return makeReport({ status: t.status === 404 ? 'info' : 'warn', target: url, headline: t.status === 404 ? 'No llms.txt file found.' : `llms.txt is not available (HTTP ${t.status}${t.body && /^\s*<(!doctype|html)/i.test(t.body.text) ? ', HTML page returned' : ''}).`, findings: [finding('info', 'No llms.txt', { evidence: `${url} → HTTP ${t.status}`, remediation: 'Optional. If you publish one, serve a Markdown file at /llms.txt with an H1 title, a blockquote summary and sections of links.' })], notes: [proposal] });
  }
  const text = t.body.text;
  const lines = text.split(/\r?\n/);
  const firstLine = lines.find((l) => l.trim());
  const h1 = /^#\s+(.+)$/.exec(firstLine || '');
  if (!h1) findings.push(finding('high', 'The file does not start with an H1 title', { evidence: trimTo(firstLine || '(empty)', 80), remediation: 'The only required element is an H1 with the project or site name on the first line: "# Name".' }));
  const h1Count = lines.filter((l) => /^#\s+\S/.test(l)).length;
  if (h1Count > 1) findings.push(finding('low', `${h1Count} H1 headings`, { evidence: 'The format expects exactly one.', remediation: 'Use ## for sections.' }));
  const quote = lines.find((l) => l.startsWith('>'));
  if (!quote) findings.push(finding('low', 'No blockquote summary', { evidence: 'No line starting with ">" after the title.', remediation: 'Add a short summary: "> One or two sentences about the site."' }));
  const sections = []; let cur = null;
  const linkRe = /^\s*[-*]\s+\[([^\]]+)\]\(([^)\s]+)\)(?:\s*:\s*(.*))?$/;
  const badLines = [];
  lines.forEach((l, i) => {
    const h2 = /^##\s+(.+)$/.exec(l);
    if (h2) { cur = { name: h2[1].trim(), links: [] }; sections.push(cur); return; }
    const m = linkRe.exec(l);
    if (m && cur) cur.links.push({ title: m[1], url: m[2], note: m[3] || '', line: i + 1 });
    else if (/^\s*[-*]\s+/.test(l) && cur && !m) badLines.push(i + 1);
  });
  if (!sections.length) findings.push(finding('medium', 'No H2 sections', { evidence: 'No "## Section" headings with link lists.', remediation: 'Group links under ## headings, for example "## Docs" followed by "- [Title](https://…): description".' }));
  if (badLines.length) findings.push(finding('low', `${pluralize(badLines.length, 'list item')} are not in the link format`, { evidence: `Lines ${badLines.slice(0, 8).join(', ')}`, remediation: 'Use "- [Title](https://example.com/page): optional notes".' }));
  const links = sections.flatMap((s) => s.links);
  const relative = links.filter((l) => !/^https?:\/\//i.test(l.url));
  if (relative.length) findings.push(finding('low', `${pluralize(relative.length, 'relative link')}`, { evidence: relative.slice(0, 3).map((l) => l.url).join(', '), remediation: 'Use absolute URLs so the file works when copied or fetched out of context.' }));
  const type = t.contentType || '';
  if (!/text\/(plain|markdown)/i.test(type)) findings.push(finding('low', `Content-Type is ${type || 'missing'}`, { evidence: type, remediation: 'Serve llms.txt as text/plain or text/markdown with charset=utf-8.' }));
  if (t.body.bytes > 100000) findings.push(finding('low', `File is large (${formatBytes(t.body.bytes)})`, { evidence: 'The file is meant to be a concise map for a model\'s context window.', remediation: 'Keep it short; put long content in llms-full.txt or the linked pages.' }));
  // verify a sample of the links really resolve
  const sample = links.filter((l) => /^https?:\/\//i.test(l.url)).slice(0, 8).map((l) => ({ url: l.url }));
  const { results } = sample.length ? await probeMany(sample, ctx) : { results: [] };
  for (const r of results.filter((x) => !x.status || x.status >= 400)) {
    const refused = r.category === 'BLOCKED';
    findings.push(finding(refused ? 'low' : 'medium', refused ? 'Listed link is not a public URL' : r.status ? `Listed link returns HTTP ${r.status}` : 'Listed link is unreachable', { evidence: r.status ? r.url : `${r.url}: ${r.error}`, remediation: refused ? 'Models and their tools fetch links from the public internet. Use public URLs.' : 'Fix or remove the link.' }));
  }
  return makeReport({
    status: findings.length ? worst(findings) : 'pass', target: url, findings,
    headline: h1 ? `llms.txt found: “${h1[1]}”, ${pluralize(sections.length, 'section')}, ${pluralize(links.length, 'link')}.` : 'llms.txt found but it does not follow the expected format.',
    sections: [kvSection('File', [['URL', url, true], ['Size', formatBytes(t.body.bytes)], ['Content-Type', type], ['Title (H1)', h1?.[1]], ['Summary', quote ? quote.replace(/^>\s*/, '') : undefined], ['llms-full.txt', full?.status === 200 ? 'Present' : full ? `Not found (HTTP ${full.status ?? 'no response'})` : undefined]]),
      tableSection('Links by section', [{ key: 'section', label: 'Section' }, { key: 'title', label: 'Title' }, { key: 'url', label: 'URL', mono: true }, { key: 'status', label: 'Status', nowrap: true }],
        sections.flatMap((s) => s.links.map((l) => ({ section: s.name, title: l.title, url: l.url, status: ((r) => (r ? r.status ?? r.category : 'Not checked'))(results.find((r) => r.url === l.url)) }))))],
    notes: [proposal, `${pluralize(results.length, 'absolute link')} of the first ${sample.length} were requested to confirm they resolve${results.length < sample.length ? ' (the rest did not fit in the per-request upstream budget)' : ''}.`],
  });
}

/* ------------------------------------------------------------------ Structured data inventory */
async function structuredDataChecker(v, ctx) {
  const loaded = await loadPage(v.url, ctx, { ua: v.ua });
  if (!loaded.isHtml) return notHtmlReport(loaded, v.url);
  const { page, finalUrl } = loaded;
  const blocks = extractJsonLd(page);
  const findings = [];
  const types = [];
  for (const b of blocks) {
    if (!b.ok) { findings.push(finding('high', `JSON-LD block ${b.index + 1} is invalid JSON`, { evidence: b.error, remediation: 'Fix the syntax; invalid blocks are ignored.' })); continue; }
    const val = validateJsonLd(b.data, `Block ${b.index + 1}`);
    types.push(...val.nodes.map((n) => n.type));
    for (const i of val.issues.filter((x) => x.severity === 'high')) findings.push(finding('medium', i.title, { evidence: i.evidence, remediation: i.remediation }));
  }
  const micro = page.microdata.filter(Boolean).map((t) => t.replace(/^https?:\/\/schema\.org\//, ''));
  const rdfa = page.rdfa;
  const og = page.meta.filter((m) => (m.property || '').toLowerCase().startsWith('og:')).length;
  const tw = page.meta.filter((m) => (m.name || '').toLowerCase().startsWith('twitter:')).length;
  const feeds = page.links.filter((l) => /alternate/i.test(l.rel || '') && /rss|atom|json/i.test(l.type || ''));
  const mdAlt = page.links.filter((l) => /alternate/i.test(l.rel || '') && /markdown/i.test(l.type || ''));
  const total = blocks.length + page.microdata.length + rdfa.length;
  if (!total) findings.push(finding('low', 'No schema.org structured data found', { evidence: 'No JSON-LD, microdata or RDFa in the HTML.', remediation: 'Add JSON-LD describing the page (Organization, WebSite, Article, Product …). It gives crawlers an unambiguous, machine-readable summary.' }));
  if (!page.lang) findings.push(finding('low', 'No lang attribute', { evidence: '<html> has no lang.', remediation: 'Declare the language so machines classify the content correctly.' }));
  if (!page.headings.length) findings.push(finding('low', 'No headings in the HTML', { evidence: 'The server-rendered HTML contains no h1–h6.', remediation: 'Crawlers that do not run JavaScript only see the HTML. Render headings on the server.' }));
  if (page.text.split(/\s+/).length < 50) findings.push(finding('medium', 'Very little text in the server-rendered HTML', { evidence: `${page.text.split(/\s+/).filter(Boolean).length} words visible without JavaScript.`, remediation: 'Many AI and search crawlers do not execute JavaScript. Server-render the main content.' }));
  return makeReport({
    status: findings.length ? worst(findings) : 'pass', target: finalUrl, findings,
    headline: `${blocks.length} JSON-LD block(s), ${page.microdata.length} microdata item(s), ${rdfa.length} RDFa item(s), ${og} Open Graph and ${tw} Twitter tag(s).`,
    sections: [tableSection('Machine-readable data on this page', [{ key: 'format', label: 'Format' }, { key: 'count', label: 'Found', num: true }, { key: 'detail', label: 'Types / detail', mono: true }], [
      { format: 'JSON-LD', count: blocks.length, detail: [...new Set(types)].join(', ') || '-' },
      { format: 'Microdata', count: page.microdata.length, detail: [...new Set(micro)].join(', ') || '-' },
      { format: 'RDFa', count: rdfa.length, detail: [...new Set(rdfa)].join(', ') || '-' },
      { format: 'Open Graph', count: og, detail: '-' }, { format: 'Twitter cards', count: tw, detail: '-' },
      { format: 'Feeds (RSS/Atom/JSON)', count: feeds.length, detail: feeds.map((f) => f.href).join(', ') || '-' },
      { format: 'Markdown alternate', count: mdAlt.length, detail: mdAlt.map((f) => f.href).join(', ') || '-' },
      { format: 'Server-rendered text', count: page.text.split(/\s+/).filter(Boolean).length, detail: 'words visible without JavaScript' }])],
    notes: ['Structured data helps machines interpret a page but is not a ranking or citation factor that anyone can promise. This inventory reads the HTML only; use the Schema Markup Validator for property-level checks.'],
  });
}

/* ------------------------------------------------------------------ Indexability and bot access */
async function indexabilityAnalysis(v, ctx, { botToken, metaName, uaKey, label }) {
  const loaded = await loadPage(v.url, ctx, { ua: uaKey });
  const { trace } = loaded;
  if (!trace.status) return { fail: connectionFailureReport(trace, v.url) };
  const robots = await fetchRobots(trace.finalUrl, ctx, uaKey);
  const path = pathOf(trace.finalUrl);
  const rb = robots.state === 'present' ? isAllowed(robots.parsed, botToken, path) : { allowed: robots.state !== 'unreachable' ? robots.state === 'absent' || robots.state === 'invalid' : false, rule: null, agent: null };
  const dir = effectiveDirectives(loaded.page, trace.headerMap['x-robots-tag'], metaName);
  const canonicalTag = loaded.page?.links.find((l) => (l.rel || '').toLowerCase().split(/\s+/).includes('canonical'));
  const canonical = canonicalTag ? resolveUrl(canonicalTag.href, trace.finalUrl) : null;
  return { loaded, robots, rb, dir, canonical, path, label, trace };
}

function indexabilityFindings(a) {
  const { trace, rb, dir, canonical, robots, loaded } = a;
  const f = [];
  const blockers = [];
  if (trace.status >= 400) { f.push(finding(trace.status >= 500 ? 'critical' : 'high', `HTTP ${trace.status}`, { evidence: trace.finalUrl, remediation: 'Pages must answer 200 to be indexed. Fix the error or serve the correct content.' })); blockers.push(`HTTP ${trace.status}`); }
  const chainProblem = chainErrorFinding(trace);
  if (chainProblem) f.push(chainProblem);
  if (isRedirectFailure(trace)) blockers.push(trace.error.category === 'REDIRECT_LOOP' ? 'redirect loop' : 'redirect chain never reaches a page');
  if (trace.redirectCount > 0) f.push(finding(trace.redirectCount > 2 ? 'medium' : 'info', `${pluralize(trace.redirectCount, 'redirect')} before the final URL`, { evidence: `${trace.chain[0].url} → ${trace.finalUrl}`, remediation: 'The final URL is what gets indexed. Link to it directly.' }));
  if (!rb.allowed) { f.push(finding('high', `robots.txt blocks ${a.label} from this URL`, { evidence: rb.rule ? `${rb.rule.type === 'allow' ? 'Allow' : 'Disallow'}: ${rb.rule.pattern} (line ${rb.rule.line})` : `robots.txt is ${robots.state}; crawlers assume the whole site is disallowed.`, remediation: 'Remove the Disallow rule if the page should be crawled. A blocked page cannot be crawled, so its noindex or canonical cannot be seen.' })); blockers.push('robots.txt'); }
  if (robots.state === 'unreachable' || (robots.trace.status >= 500)) f.push(finding('medium', 'robots.txt could not be fetched', { evidence: robots.trace.error?.message || `HTTP ${robots.trace.status}`, remediation: 'Crawlers pause crawling when robots.txt returns a server error.' }));
  if (dir.noindex) { f.push(finding('high', 'noindex directive', { evidence: dir.sources.map((s) => `${s.where}: ${s.value}`).join('; '), remediation: 'Remove noindex from the meta tag or X-Robots-Tag header if the page should be indexed.' })); blockers.push('noindex'); }
  if (dir.nofollow) f.push(finding('low', 'nofollow directive', { evidence: dir.sources.map((s) => s.value).join('; '), remediation: 'Links on the page will not be followed.' }));
  if (dir.nosnippet) f.push(finding('low', 'nosnippet directive', { evidence: 'No text snippet will be shown.', remediation: 'Remove if you want snippets in results.' }));
  if (canonical && canonical.toString().replace(/#.*/, '') !== trace.finalUrl.replace(/#.*/, '')) f.push(finding('medium', 'Canonical points to a different URL', { evidence: `${trace.finalUrl} → ${canonical}`, remediation: 'Search engines will usually index the canonical instead of this URL. Make it self-referencing if this page should be indexed.' }));
  if (loaded.page && !loaded.page.title) f.push(finding('low', 'No <title>', { evidence: 'Page has no title.', remediation: 'Add a descriptive title.' }));
  if (loaded.page && /^(404|page not found|not found)\b|\b(404|not found)\s*$/i.test(loaded.page.title || '') && trace.status === 200) { f.push(finding('medium', 'The title suggests a missing page (possible soft 404)', { evidence: `HTTP 200 with title "${loaded.page.title}". This is a heuristic from the title only; search engines decide soft 404s from the content.`, remediation: 'If the page really is missing, return a 404 or 410 status.' })); }
  if (trace.status === 200 && !loaded.isHtml) f.push(finding('info', `Not an HTML page (${trace.contentType})`, { evidence: trace.contentType || 'no content type', remediation: 'Non-HTML files can be indexed, but meta tags do not apply.' }));
  return { findings: f, blockers };
}

async function searchIndexabilityChecker(v, ctx) {
  const g = await indexabilityAnalysis(v, ctx, { botToken: 'googlebot', metaName: 'googlebot', uaKey: 'googlebot', label: 'Googlebot' });
  if (g.fail) return g.fail;
  const { findings, blockers } = indexabilityFindings(g);
  const bing = isAllowed(g.robots.parsed, 'bingbot', g.path);
  if (g.robots.state === 'present' && !bing.allowed) findings.push(finding('medium', 'robots.txt blocks Bingbot from this URL', { evidence: bing.rule ? `${bing.rule.type}: ${bing.rule.pattern}` : '', remediation: 'Adjust the rules if Bing should crawl this page.' }));
  const verdict = blockers.length ? 'blocked' : findings.some((f) => f.severity === 'medium') ? 'conditional' : 'eligible';
  return makeReport({
    status: blockers.length ? 'fail' : findings.some((f) => ['medium', 'low'].includes(f.severity)) ? 'warn' : 'pass', target: g.trace.finalUrl, findings,
    headline: verdict === 'blocked' ? `Not indexable: ${blockers.join(', ')}.` : verdict === 'conditional' ? 'Eligible for indexing, with problems to review.' : 'Nothing found that prevents indexing.',
    sections: [kvSection('Technical signals', [['Final URL', g.trace.finalUrl, true], ['HTTP status', g.trace.status], ['Redirects', g.trace.redirectCount], ['robots.txt', g.robots.state === 'present' ? (g.rb.allowed ? 'Allows Googlebot' : 'Blocks Googlebot') : `robots.txt ${g.robots.state}`], ['Robots directives', g.dir.directives.join(', ') || 'None'], ['Directive sources', g.dir.sources.map((s) => s.where).join(', ') || undefined], ['Canonical', g.canonical?.toString(), true], ['Content type', g.trace.contentType]]), chainSection(g.trace.chain)],
    notes: ['This checks technical eligibility only. Whether a URL is actually indexed, and where it ranks, can be confirmed only in Google Search Console or Bing Webmaster Tools. Passing these checks does not guarantee indexing.'],
  });
}

const BROWSER_UA = 'browser';
async function botAccess(v, ctx, { name, token, metaName, uaKey, extraUa }) {
  const bot = await indexabilityAnalysis(v, ctx, { botToken: token, metaName, uaKey, label: name });
  if (bot.fail) return bot.fail;
  const browser = ctx.budget.remaining > 8 ? await loadPage(bot.trace.finalUrl, ctx, { ua: BROWSER_UA }) : null;
  const { findings, blockers } = indexabilityFindings(bot);
  const b = browser?.trace;
  const diff = [];
  if (b?.status) {
    if (b.status !== bot.trace.status) diff.push(finding(bot.trace.status >= 400 && b.status < 400 ? 'high' : 'medium', `${name} user agent gets HTTP ${bot.trace.status}, a browser gets ${b.status}`, { evidence: `${bot.trace.finalUrl}`, remediation: `A firewall, bot manager or server rule treats the ${name} user agent differently. If you use a WAF that verifies crawler IPs, requests from this tool are rejected because they do not come from ${name}'s network, so this can be a false alarm: check your WAF logs.` }));
    const t1 = bot.loaded.page?.title; const t2 = browser.page?.title;
    if (t1 !== undefined && t2 !== undefined && t1 !== t2) diff.push(finding('medium', 'Different page title for the bot and a browser', { evidence: `${name}: "${trimTo(t1 || '', 60)}" · browser: "${trimTo(t2 || '', 60)}"`, remediation: 'Serving different content to crawlers can count as cloaking. Check dynamic rendering or A/B rules.' }));
    const l1 = bot.trace.body?.bytes; const l2 = browser.trace.body?.bytes;
    if (l1 && l2 && Math.abs(l1 - l2) / Math.max(l1, l2) > 0.5 && !browser.trace.body.truncated && !bot.trace.body.truncated) diff.push(finding('low', 'Response size differs by more than 50%', { evidence: `${name}: ${formatBytes(l1)} · browser: ${formatBytes(l2)}`, remediation: 'Large differences are normal for personalized pages but can indicate bot-specific rendering.' }));
  }
  const all = [...findings, ...diff];
  return makeReport({
    status: blockers.length || all.some((f) => f.severity === 'high') ? 'fail' : all.some((f) => ['medium', 'low'].includes(f.severity)) ? 'warn' : 'pass', target: bot.trace.finalUrl, findings: all,
    headline: blockers.length ? `${name} would not index this URL: ${blockers.join(', ')}.` : bot.trace.status === 200 ? `${name} user agent receives HTTP ${bot.trace.status}; robots.txt ${bot.robots.state === 'present' ? (bot.rb.allowed ? 'allows' : 'blocks') : bot.rb.allowed ? 'has no rules for' : 'is failing, so crawlers assume it blocks'} it.` : `${name} user agent receives HTTP ${bot.trace.status}.`,
    sections: [tableSection('Same URL, different user agents', [{ key: 'agent', label: 'User agent' }, { key: 'status', label: 'Status', nowrap: true }, { key: 'time', label: 'Time to headers', nowrap: true }, { key: 'size', label: 'Body read', nowrap: true }, { key: 'title', label: 'Title' }],
      [{ agent: USER_AGENTS[uaKey].label, status: bot.trace.status, time: `${bot.trace.responseTimeMs} ms`, size: bot.trace.body ? formatBytes(bot.trace.body.bytes) : '-', title: bot.loaded.page?.title || '-' },
        ...(b?.status ? [{ agent: 'Desktop browser', status: b.status, time: `${b.responseTimeMs} ms`, size: b.body ? formatBytes(b.body.bytes) : '-', title: browser.page?.title || '-' }] : [])]),
      kvSection('Crawl rules', [['robots.txt', bot.robots.state === 'present' ? `${bot.robots.parsed.groups.length} group(s)` : bot.robots.state], [`${name} may fetch ${bot.path}`, bot.robots.state === 'present' ? (bot.rb.allowed ? 'Yes' : 'No') : bot.rb.allowed ? 'Yes (no robots.txt rules)' : `No (robots.txt ${bot.robots.state}: crawlers assume disallow)`], ['Robots directives', bot.dir.directives.join(', ') || 'None'], ...(extraUa ? [extraUa] : [])]), chainSection(bot.trace.chain)],
    notes: [`Requests use ${name}'s documented user-agent string, but they come from Cloudflare, not ${name}'s network. Sites that verify real crawlers by IP address or reverse DNS will treat them as impostors, and sites that allow the user agent will serve them as ${name}. This shows what the site returns to that user agent, not what ${name} itself sees. Whether the page is indexed can be confirmed only in the search engine's webmaster tools.`],
  });
}

const googlebotAccessChecker = (v, ctx) => botAccess({ ...v, ua: undefined }, ctx, { name: 'Googlebot', token: 'googlebot', metaName: 'googlebot', uaKey: v.ua === 'mobile' ? 'googlebotMobile' : 'googlebot' });
async function bingbotAccessChecker(v, ctx) {
  const probe = await loadPage(v.url, ctx, { ua: 'bingbot', maxBytes: 200000 });
  const verification = probe.page ? metaContent(probe.page, 'msvalidate.01') : null;
  return botAccess(v, ctx, { name: 'Bingbot', token: 'bingbot', metaName: 'bingbot', uaKey: 'bingbot', extraUa: ['Bing Webmaster verification tag', verification ? 'Present (msvalidate.01)' : 'Not found on this page'] });
}

/* ------------------------------------------------------------------ Social meta preview */
async function metaTagsPreview(v, ctx) {
  const loaded = await loadPage(v.url, ctx, { ua: 'default' });
  if (!loaded.isHtml) return notHtmlReport(loaded, v.url);
  const { page, finalUrl } = loaded;
  const og = (k) => metaContent(page, `og:${k}`);
  const tw = (k) => metaContent(page, `twitter:${k}`);
  const title = og('title') || page.title || '';
  const desc = og('description') || metaContent(page, 'description') || '';
  const imageRaw = og('image') || tw('image');
  const image = imageRaw ? resolveUrl(imageRaw, finalUrl) : null;
  const card = tw('card');
  const findings = [];
  if (!og('title')) findings.push(finding('medium', 'No og:title', { evidence: page.title ? `Falls back to <title>: "${trimTo(page.title, 60)}".` : 'No title either.', remediation: 'Add <meta property="og:title" content="…">.' }));
  if (!og('description')) findings.push(finding('low', 'No og:description', { evidence: desc ? 'Falls back to the meta description.' : 'No description at all.', remediation: 'Add og:description (up to about 200 characters).' }));
  if (!og('url')) findings.push(finding('info', 'No og:url', { evidence: 'The shared URL is used.', remediation: 'Add og:url with the canonical URL so shares count together.' }));
  if (!og('type')) findings.push(finding('info', 'No og:type', { evidence: 'Defaults to "website".', remediation: 'Set og:type (website, article …).' }));
  if (!card) findings.push(finding('low', 'No twitter:card', { evidence: 'X/Twitter may fall back to Open Graph but a card type is recommended.', remediation: 'Add <meta name="twitter:card" content="summary_large_image">.' }));
  let imageInfo = null;
  if (!imageRaw) findings.push(finding('high', 'No share image', { evidence: 'No og:image or twitter:image.', remediation: 'Add an og:image of at least 1200×630 pixels (1.91:1).' }));
  else if (!image) findings.push(finding('high', 'og:image is not a valid URL', { evidence: imageRaw, remediation: 'Use an absolute https:// URL.' }));
  else {
    if (image.protocol === 'http:') findings.push(finding('medium', 'og:image uses http://', { evidence: image.toString(), remediation: 'Use https:// so every platform can load it.' }));
    // The image URL comes from the page, so a URL this service refuses to request is a per-item result, not a failed check.
    const r = await http(image.toString(), ctx, { readBody: { maxBytes: 65536 }, headers: { range: 'bytes=0-65535' }, followRedirects: true, soft: true });
    if (r.error?.category === 'BLOCKED') findings.push(finding('high', 'Share image URL is not public', { evidence: `${image}: ${r.error.message}`, remediation: 'Social platforms fetch the image from the public internet. Use a public https:// URL.' }));
    else if (!r.status || r.status >= 400) findings.push(finding('high', 'Share image is not reachable', { evidence: `${image} → ${r.status ? `HTTP ${r.status}` : `${r.error?.category}: ${r.error?.message}`}`, remediation: 'Fix the image URL; platforms show no image when it fails to load.' }));
    else {
      const dim = r.body?.bytesRaw ? imageSize(r.body.bytesRaw) : null;
      // A 206 answer to the range request announces only the part's length; the full size is after the slash in Content-Range.
      const total = r.status === 206 ? Number(/\/(\d+)\s*$/.exec(r.headerMap['content-range'] || '')?.[1]) || null : r.contentLength;
      imageInfo = { type: r.contentType, size: total, dim };
      if (r.contentType && !/^image\//i.test(r.contentType)) findings.push(finding('high', 'og:image is not an image', { evidence: r.contentType, remediation: 'Point to a JPEG, PNG or WebP file.' }));
      if (dim?.width && (dim.width < 600 || dim.height < 315)) findings.push(finding('medium', `Share image is small (${dim.width}×${dim.height})`, { evidence: `${dim.width}×${dim.height}`, remediation: 'Use at least 1200×630 pixels; small images are shown as tiny thumbnails or dropped.' }));
      else if (dim?.width && (dim.width < 1200 || dim.height < 630)) findings.push(finding('low', `Share image is ${dim.width}×${dim.height}`, { evidence: 'Below the 1200×630 recommendation.', remediation: 'Use 1200×630 for sharp large cards.' }));
      if (dim?.width && dim.height && Math.abs(dim.width / dim.height - 1.91) > 0.3 && card === 'summary_large_image') findings.push(finding('low', 'Image is not close to 1.91:1', { evidence: `${dim.width}×${dim.height}`, remediation: 'Large cards crop images to about 1.91:1.' }));
      if (total && total > 5 * 1024 * 1024) findings.push(finding('medium', `Share image is ${formatBytes(total)}`, { evidence: 'Several platforms reject images over 5 MB.', remediation: 'Compress the image.' }));
      if (!dim?.width) findings.push(finding('info', 'Image dimensions could not be read', { evidence: `${r.contentType || 'unknown type'}`, remediation: 'SVG and some JPEGs hide their size beyond the first 64 KB; platforms do not accept SVG share images.' }));
    }
  }
  const card1 = { type: 'social', title: 'Facebook / LinkedIn / Slack style card', title_text: trimTo(title, 70), description: trimTo(desc, 160), image: image?.toString(), site: og('site_name') || new URL(finalUrl).hostname };
  const card2 = { type: 'social', title: `X (Twitter) card: ${card || 'summary (default)'}`, title_text: trimTo(tw('title') || title, 70), description: trimTo(tw('description') || desc, 125), image: (tw('image') ? resolveUrl(tw('image'), finalUrl)?.toString() : image?.toString()), site: tw('site') || new URL(finalUrl).hostname };
  return makeReport({
    status: findings.length ? worst(findings) : 'pass', target: finalUrl, findings,
    headline: `${findings.filter((f) => f.severity !== 'info').length} issue(s). Share title “${trimTo(title, 50)}”, image ${image ? (imageInfo?.dim?.width ? `${imageInfo.dim.width}×${imageInfo.dim.height}` : 'found') : 'missing'}.`,
    sections: [card1, card2, kvSection('Tags read', [['og:title', og('title'), true], ['og:description', og('description'), true], ['og:image', og('image'), true], ['og:url', og('url'), true], ['og:type', og('type')], ['og:site_name', og('site_name')], ['twitter:card', card], ['twitter:site', tw('site')], ['Image type', imageInfo?.type], ['Image size', imageInfo?.size ? formatBytes(imageInfo.size) : undefined]])],
    notes: ['These previews are simplified drawings of what the tags say. Each platform caches, crops and styles cards differently, and may need its own debugger tool to refresh a cached card. Images are fetched only up to the first 64 KB to read their size.'],
  });
}

export const crawlerChecks = {
  'ai-crawler-checker': aiCrawlerChecker,
  'robots-txt-ai-rules-checker': robotsAiRulesChecker,
  'llms-txt-checker': llmsTxtChecker,
  'structured-data-checker': structuredDataChecker,
  'search-indexability-checker': searchIndexabilityChecker,
  'googlebot-access-checker': googlebotAccessChecker,
  'bingbot-access-checker': bingbotAccessChecker,
  'meta-tags-preview': metaTagsPreview,
};
