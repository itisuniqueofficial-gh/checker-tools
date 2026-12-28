// Website category handlers. Every handler returns a report (src/core/report.js) built only from real upstream responses.
import { cell, finding, kvSection, makeReport, tableSection } from '../../core/report.js';
import { formatBytes, formatDuration } from '../../core/formatters.js';
import { analyzeCache, analyzeCors, cacheStatusHeaders, classifyEncoding, COMPRESSIBLE_TYPE, detectCdn, parseAltSvc } from '../../engines/headers.js';
import { probeHandshake } from '../../services/tls-probe.js';
import { queryDns } from '../../services/dns-service.js';
import { resolveUrl } from '../../engines/html-parser.js';
import { chainErrorFinding, chainSection, connectionFailureReport, hostOf, http, isRedirectFailure, loadPage, notHtmlReport, pluralize, probeMany, REDIRECT_MEANING, redirectFailureReport } from '../helpers.js';
import { statusKind } from '../../core/formatters.js';


/* ---------------------------------------------------------------- Redirect checker */
async function redirectChecker(values, ctx) {
  const trace = await http(values.url, ctx, { followRedirects: true });
  const target = values.url;
  const findings = [];
  const hops = trace.chain.filter((c) => c.status && REDIRECT_MEANING[c.status] && c.location);
  if (trace.error && !trace.status && trace.chain.length <= 1) return connectionFailureReport(trace, target);
  if (trace.error?.category === 'REDIRECT_LOOP') findings.push(finding('critical', 'Redirect loop', { evidence: trace.error.message, remediation: 'Fix the rules so the chain ends at a page that returns 200. Common causes are conflicting HTTP→HTTPS and www rules between a CDN and the origin.' }));
  else if (trace.error?.category === 'REDIRECT_LIMIT') findings.push(finding('high', 'Too many redirects', { evidence: trace.error.message, remediation: 'Browsers give up after about 20 redirects and crawlers after fewer. Shorten the chain.' }));
  else if (trace.error) findings.push(finding('high', `Chain ended with an error (${trace.error.category})`, { evidence: trace.error.message, remediation: 'Check the last URL in the chain.' }));
  if (hops.length >= 3) findings.push(finding('medium', `${hops.length} redirects before the final page`, { evidence: hops.map((c) => `${c.status} ${c.url}`).join(' → '), remediation: 'Redirect straight to the final URL. Each hop adds a round trip and dilutes crawl budget.' }));
  else if (hops.length === 2) findings.push(finding('low', 'Two redirects before the final page', { evidence: hops.map((c) => `${c.status} ${c.url}`).join(' → '), remediation: 'Combine the rules (for example http→https and non-www→www in one step).' }));
  const temp = hops.filter((c) => [302, 303, 307].includes(c.status));
  if (temp.length) findings.push(finding('low', 'Temporary redirects in the chain', { evidence: temp.map((c) => `${c.status} ${c.url} → ${c.location}`).join('; '), remediation: 'If the move is permanent use 301 or 308 so search engines transfer signals to the new URL.' }));
  const first = trace.chain[0];
  const finalUrl = trace.finalUrl;
  if (finalUrl && first && new URL(first.url).protocol === 'https:' && new URL(finalUrl).protocol === 'http:') findings.push(finding('high', 'Redirect downgrades HTTPS to HTTP', { evidence: `${first.url} ends at ${finalUrl}.`, remediation: 'Redirect only to https:// URLs.' }));
  if (finalUrl && first && hostOf(first.url) !== hostOf(finalUrl)) findings.push(finding('info', 'The chain changes host', { evidence: `${hostOf(first.url)} → ${hostOf(finalUrl)}` }));
  if (trace.status && trace.status >= 400) findings.push(finding('high', `Final URL returned HTTP ${trace.status}`, { evidence: finalUrl, remediation: 'A redirect should end on a page that answers 200.' }));
  const headline = hops.length === 0 && trace.status
    ? `No redirects: ${target} answered HTTP ${trace.status} directly.`
    : `${pluralize(hops.length, 'redirect')} from ${target}${finalUrl ? ` to ${finalUrl} (HTTP ${trace.status})` : ''}.`;
  return makeReport({ headline, target, findings, status: findings.length ? undefined : 'pass', sections: [chainSection(trace.chain), kvSection('Summary', [['Redirects', hops.length], ['Final URL', finalUrl, true], ['Final status', trace.status], ['Total time', formatDuration(trace.totalTimeMs)]])] });
}

/* ---------------------------------------------------------------- Broken link checker */
const PER_RUN_LINKS = 40;
async function brokenLinkChecker(values, ctx) {
  const loaded = await loadPage(values.url, ctx, { ua: values.ua });
  if (!loaded.isHtml) return notHtmlReport(loaded, values.url);
  const base = resolveUrl(loaded.page.base, loaded.finalUrl) || new URL(loaded.finalUrl);
  const seen = new Map();
  const skippedKinds = { mailto: 0, tel: 0, javascript: 0, fragment: 0, other: 0 };
  for (const a of loaded.page.anchors) {
    const href = (a.href || '').trim();
    if (!href) continue;
    if (href.startsWith('#')) { skippedKinds.fragment++; continue; }
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(href)?.[1]?.toLowerCase();
    if (scheme && !['http', 'https'].includes(scheme)) { skippedKinds[['mailto', 'tel', 'javascript'].includes(scheme) ? scheme : 'other']++; continue; }
    const u = resolveUrl(href, base);
    if (!u) { skippedKinds.other++; continue; }
    u.hash = '';
    const key = u.toString();
    if (!seen.has(key)) seen.set(key, { url: key, internal: u.hostname === new URL(loaded.finalUrl).hostname, text: a.text || a.ariaLabel || '' });
  }
  let links = [...seen.values()];
  if (values.scope === 'internal') links = links.filter((l) => l.internal);
  if (values.scope === 'external') links = links.filter((l) => !l.internal);
  const offset = values.offset || 0;
  const slice = links.slice(offset, offset + PER_RUN_LINKS);
  const { results, skipped, stoppedForBudget } = await probeMany(slice, ctx, { ua: values.ua });
  const checked = results.length;
  // Links this service refuses to request (private addresses, unsupported ports, own host) or cannot parse are not broken:
  // they were never requested, so they are listed separately.
  const refused = results.filter((r) => r.category === 'BLOCKED');
  const broken = results.filter((r) => !refused.includes(r) && (!r.status || r.status >= 400));
  const blockedByBot = broken.filter((r) => [401, 403, 429, 999].includes(r.status));
  const trulyBroken = broken.filter((r) => !blockedByBot.includes(r));
  const nextOffset = offset + checked;
  const findings = trulyBroken.map((r) => finding(r.status && r.status < 500 ? 'high' : 'medium', r.status ? `HTTP ${r.status}: ${r.url}` : `Unreachable: ${r.url}`, { evidence: r.status ? `${r.internal ? 'Internal' : 'External'} link${r.text ? ` “${r.text.slice(0, 60)}”` : ''} returned ${r.status}.` : `${r.category}: ${r.error}`, remediation: r.status === 404 || r.status === 410 ? 'Update the link, restore the page, or add a redirect.' : 'Verify the target and fix or remove the link.' }));
  if (blockedByBot.length) findings.push(finding('info', `${pluralize(blockedByBot.length, 'link')} refused automated checks`, { evidence: blockedByBot.map((r) => `${r.status} ${r.url}`).join('; '), remediation: 'These servers block non-browser clients, so their status cannot be judged here. Open them manually.' }));
  if (refused.length) findings.push(finding('info', `${pluralize(refused.length, 'link')} not requested`, { evidence: refused.map((r) => `${r.url}: ${r.error}`).join('; '), remediation: 'This service does not contact private or reserved addresses, non-standard ports or itself. If these links are meant for the public, point them at a public URL.' }));
  const sorted = [...results].sort((a, b) => (b.status ?? 999) - (a.status ?? 999));
  const remaining = links.length - nextOffset;
  const notes = [];
  if (remaining > 0) notes.push(`${remaining} more link(s) were not checked in this run (limit ${PER_RUN_LINKS} per run${stoppedForBudget ? `; this run stopped after ${checked} because the per-request upstream budget ran out (each new host costs extra DNS lookups)` : ''}). Set “Start at link” to ${nextOffset} to continue.`);
  void skipped;
  if (loaded.trace.body?.truncated) notes.push('The page was larger than 500 KB; links after that point were not read.');
  return makeReport({
    target: loaded.finalUrl,
    headline: `${checked} of ${links.length} unique link(s) checked: ${trulyBroken.length} broken, ${blockedByBot.length} not judgeable.`,
    status: trulyBroken.some((r) => r.status) ? 'fail' : trulyBroken.length || remaining > 0 ? 'warn' : 'pass',
    findings,
    sections: [
      tableSection('Checked links', [{ key: 'status', label: 'Status', nowrap: true }, { key: 'scope', label: 'Scope', nowrap: true }, { key: 'url', label: 'URL', mono: true }, { key: 'note', label: 'Note' }],
        sorted.map((r) => ({ status: r.status ? cell(r.status, statusKind(r.status)) : refused.includes(r) ? cell('Not requested', 'unknown') : cell('No response', 'err'), scope: r.internal ? 'Internal' : 'External', url: r.url, note: r.location ? `Redirects to ${r.location}` : r.error || '' }))),
      kvSection('Skipped link types', Object.entries(skippedKinds).filter(([, n]) => n).map(([k, n]) => [k, n])),
    ],
    notes,
    unavailable: [],
  });
}

/* ---------------------------------------------------------------- HTTP/2 and HTTP/3 */
async function alpnProbe(host, ctx, protocols) {
  if (!ctx.connect) return { outcome: 'error', message: 'Raw TLS connections are not available in this runtime.' };
  // ALPN is encrypted in TLS 1.3, so the handshake offers TLS 1.2 only; a server that supports HTTP/2 selects h2 there as well.
  return probeHandshake({ host, port: 443, connect: ctx.connect, version: 'TLS 1.2', alpn: protocols, resolver: ctx.resolver, timeoutMs: 6000 });
}

async function http2Checker(values, ctx) {
  const trace = await http(values.url, ctx, { method: 'HEAD' });
  if (!trace.status) return connectionFailureReport(trace, values.url);
  const final = new URL(trace.finalUrl);
  const h = trace.headerMap;
  const cloudflare = Boolean(h['cf-ray']);
  const probe = final.protocol === 'https:' ? await alpnProbe(final.hostname, ctx, ['h2', 'http/1.1']) : { outcome: 'skipped' };
  const findings = [];
  const unavailable = [];
  let headline;
  let status = 'info';
  if (final.protocol !== 'https:') {
    findings.push(finding('high', 'Site is served over plain HTTP', { evidence: trace.finalUrl, remediation: 'Browsers use HTTP/2 only over HTTPS. Serve the site over HTTPS first.' }));
    headline = `${final.hostname} is served over HTTP, so browsers cannot use HTTP/2.`;
    status = 'fail';
  } else if (probe.outcome === 'hello' && probe.alpn === 'h2') {
    headline = `${final.hostname} negotiated HTTP/2 (ALPN h2).`;
    status = 'pass';
  } else if (probe.outcome === 'hello') {
    headline = `${final.hostname} accepted TLS 1.2 but chose ${probe.alpn || 'no ALPN protocol'} instead of HTTP/2.`;
    findings.push(finding('medium', 'HTTP/2 was offered but not selected', { evidence: `ALPN offered: h2, http/1.1. Server selected: ${probe.alpn || 'none'} (TLS 1.2 handshake).`, remediation: 'Enable HTTP/2 on the web server or CDN. It reduces latency for pages with many assets.' }));
    status = 'warn';
  } else {
    const why = probe.outcome === 'alert' ? `The server refused TLS 1.2 (${probe.alert}); ALPN is encrypted in TLS 1.3 so HTTP/2 cannot be observed this way.` : probe.outcome === 'skipped' ? 'No TLS probe was made.' : `The TLS probe failed: ${probe.message || probe.outcome}.`;
    unavailable.push({ what: 'HTTP/2 support', reason: cloudflare ? 'The site is behind Cloudflare, and Workers cannot open raw connections to Cloudflare addresses. Cloudflare serves HTTP/2 unless disabled in the zone settings; this tool could not observe it.' : why });
    headline = `HTTP/2 support of ${final.hostname} could not be determined.`;
  }
  return makeReport({ status, headline, target: values.url, findings, unavailable, sections: [kvSection('Protocol details', [['Host', final.hostname, true], ['TLS probe', probe.outcome === 'hello' ? `TLS 1.2 handshake accepted in ${formatDuration(probe.timeMs)}` : probe.outcome], ['ALPN selected', probe.outcome === 'hello' ? probe.alpn || 'none' : undefined], ['Server', h.server], ['Cloudflare edge', cloudflare ? 'Yes (cf-ray present)' : undefined]]), chainSection(trace.chain)], notes: ['The probe offers ALPN h2 and http/1.1 in a TLS 1.2 ClientHello and reads the server\'s choice. It sends no HTTP request over that connection.'] });
}

async function http3Checker(values, ctx) {
  const trace = await http(values.url, ctx, { method: 'GET' });
  if (!trace.status) return connectionFailureReport(trace, values.url);
  const host = hostOf(trace.finalUrl);
  const h = trace.headerMap;
  const alt = parseAltSvc(h['alt-svc']);
  const h3 = alt.filter((a) => /^h3(-\d+)?$/.test(a.protocol));
  const rr = await queryDns({ name: host, type: 'HTTPS', fetchFn: ctx.fetchFn, signal: ctx.signal });
  const rrAlpn = rr.answers.filter((a) => a.type === 'HTTPS').map((a) => a.value).filter((v) => /alpn=/.test(v) && /h3/.test(v));
  const advertised = h3.length > 0 || rrAlpn.length > 0;
  const findings = [];
  if (!advertised) findings.push(finding('low', 'HTTP/3 is not advertised', { evidence: `No Alt-Svc header with h3 and no HTTPS DNS record listing h3 for ${host}.`, remediation: 'Enable HTTP/3 (QUIC) on your CDN or server and send an Alt-Svc: h3=":443" header. Browsers discover HTTP/3 through Alt-Svc or the HTTPS DNS record.' }));
  if (h3.length && h3.every((a) => a.maxAge < 3600)) findings.push(finding('info', 'Short Alt-Svc lifetime', { evidence: `ma=${h3[0].maxAge}`, remediation: 'Use ma=86400 or higher so browsers remember HTTP/3 support.' }));
  return makeReport({
    status: advertised ? 'pass' : 'warn', target: values.url,
    headline: advertised ? `${host} advertises HTTP/3 (${[h3.length ? 'Alt-Svc header' : null, rrAlpn.length ? 'HTTPS DNS record' : null].filter(Boolean).join(' and ')}).` : `${host} does not advertise HTTP/3.`,
    findings,
    sections: [
      kvSection('HTTP/3 advertisement', [['Alt-Svc header', h['alt-svc'], true], ['HTTPS DNS record', rrAlpn.join('\n') || (rr.status === 'NOERROR' ? 'No HTTPS record with h3' : `Lookup ${rr.status}`), true], ['Server', h.server]]),
      ...(alt.length ? [tableSection('Alt-Svc entries', [{ key: 'protocol', label: 'Protocol', mono: true }, { key: 'authority', label: 'Authority', mono: true }, { key: 'maxAge', label: 'Max age (s)', num: true }], alt)] : []),
    ],
    unavailable: [{ what: 'QUIC reachability (UDP/443)', reason: 'Cloudflare Workers can only make HTTP/TCP requests, so an actual HTTP/3 connection cannot be attempted. This result shows what the site advertises, not that a QUIC handshake succeeds.' }],
  });
}

/* ---------------------------------------------------------------- Cache checker */
async function cacheChecker(values, ctx) {
  const first = await http(values.url, ctx, { ua: values.ua });
  if (!first.status) return connectionFailureReport(first, values.url);
  if (isRedirectFailure(first)) return redirectFailureReport(first, values.url);
  const second = await http(first.finalUrl, ctx, { ua: values.ua, followRedirects: false });
  const h = first.headerMap;
  const a = analyzeCache(h, { contentType: first.contentType || '' });
  const cdn = detectCdn(h);
  const s1 = cacheStatusHeaders(h);
  const s2 = second.status ? cacheStatusHeaders(second.headerMap) : [];
  const findings = [...a.findings];
  const statusOf = (arr) => arr.find((x) => ['cf-cache-status', 'x-cache', 'x-vercel-cache', 'x-nf-cache', 'cdn-cache'].includes(x.header))?.value;
  const rows = [
    ['Cache-Control', h['cache-control'] || 'Not sent', true], ['Expires', h.expires, true], ['ETag', h.etag, true], ['Last-Modified', h['last-modified'], true], ['Vary', h.vary, true],
    ['Freshness lifetime', a.lifetimeSeconds !== null ? `${a.lifetimeSeconds} s (${a.lifetimeBasis})` : 'None declared'], ['Caching', { yes: 'Cacheable (explicit lifetime)', no: 'Not stored (no-store)', 'browser-only': 'Browser only (private)', 'revalidate-each-time': 'Revalidate before each use', heuristic: 'Heuristic (no lifetime declared)' }[a.cacheable]],
    ['CDN signatures', cdn.join(', ') || 'None detected'],
  ];
  const dirs = Object.entries(a.directives).map(([k, v]) => ({ directive: k, value: v === true ? '(present)' : String(v) }));
  const cond = h.etag ? await http(first.finalUrl, ctx, { ua: values.ua, followRedirects: false, headers: { 'if-none-match': h.etag } }) : null;
  if (cond?.status) {
    if (cond.status === 304) rows.push(['Conditional request (If-None-Match)', '304 Not Modified: revalidation works']);
    else findings.push(finding('low', 'ETag revalidation did not return 304', { evidence: `If-None-Match: ${h.etag} returned ${cond.status}.`, remediation: 'Support conditional requests so repeat visitors can revalidate cheaply.' }));
  }
  return makeReport({
    target: first.finalUrl, findings,
    status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `${first.finalUrl} ${{
      yes: `is cacheable for ${a.lifetimeSeconds} s (${a.lifetimeBasis})`,
      no: 'must not be stored (Cache-Control: no-store)',
      'browser-only': `may be cached by the browser only (private)${a.lifetimeSeconds ? ` for ${a.lifetimeSeconds} s` : ''}`,
      'revalidate-each-time': 'may be stored but must be revalidated before each use',
      heuristic: 'declares no freshness lifetime, so caches may apply their own heuristic',
    }[a.cacheable]}.`,
    sections: [
      kvSection('Cache policy', rows),
      ...(dirs.length ? [tableSection('Cache-Control directives', [{ key: 'directive', label: 'Directive', mono: true }, { key: 'value', label: 'Value', mono: true }], dirs)] : []),
      tableSection('CDN and cache status headers', [{ key: 'request', label: 'Request' }, { key: 'header', label: 'Header', mono: true }, { key: 'value', label: 'Value', mono: true }],
        [...s1.map((x) => ({ request: 'First', ...x })), ...s2.map((x) => ({ request: 'Second', ...x }))]),
    ],
    notes: [statusOf(s1) || statusOf(s2) ? `Cache status seen: first request “${statusOf(s1) ?? 'n/a'}”, second request “${statusOf(s2) ?? 'n/a'}”. Which edge answers can differ between requests.` : 'No CDN cache-status header was exposed, so edge cache hits cannot be observed.'],
  });
}

/* ---------------------------------------------------------------- Gzip / Brotli */
async function compressionChecker(values, ctx) {
  const base = await http(values.url, ctx, { ua: values.ua, method: 'HEAD' });
  if (!base.status) return connectionFailureReport(base, values.url);
  if (isRedirectFailure(base)) return redirectFailureReport(base, values.url);
  const target = base.finalUrl;
  const variants = [['identity', 'identity'], ['gzip', 'gzip'], ['br', 'br']];
  const rows = [];
  for (const [label, enc] of variants) {
    const t = await http(target, ctx, { ua: values.ua, followRedirects: false, headers: { 'accept-encoding': enc }, readBody: { maxBytes: 2000000 } });
    if (!t.status) { rows.push({ label, error: t.error?.message }); continue; }
    rows.push({ label, status: t.status, encoding: classifyEncoding(t.headerMap['content-encoding']), wire: t.contentLength, decoded: t.body?.bytes, truncated: t.body?.truncated, type: t.contentType, vary: t.headerMap.vary });
  }
  const type = rows.find((r) => r.type)?.type || '';
  const compressible = COMPRESSIBLE_TYPE.test(type);
  const gz = rows.find((r) => r.label === 'gzip');
  const br = rows.find((r) => r.label === 'br');
  const id = rows.find((r) => r.label === 'identity');
  const findings = [];
  const gzOk = gz?.encoding === 'gzip';
  const brOk = br?.encoding === 'br';
  // The uncompressed size is the denominator of every ratio, so a body cut at the 2 MB read cap cannot be used for it; the
  // identity response's announced length is used instead when there is one.
  const fullSize = (r) => (r && r.decoded != null && !r.truncated ? r.decoded : null);
  const size = fullSize(id) ?? (id?.encoding === 'none' && id.wire ? id.wire : null) ?? fullSize(gz) ?? fullSize(br);
  if (compressible && !gzOk && !brOk) findings.push(finding(size && size > 1400 ? 'medium' : 'low', 'Compressible content is sent uncompressed', { evidence: `${type} (${size != null ? formatBytes(size) : 'size unknown'}) was returned with no content-encoding when gzip and br were requested.`, remediation: 'Enable gzip or Brotli on the server or CDN for text-based content (HTML, CSS, JavaScript, JSON, SVG).' }));
  if (compressible && gzOk && !brOk) findings.push(finding('info', 'Brotli is not offered', { evidence: 'gzip is supported; br was requested but not used.', remediation: 'Brotli typically compresses text 15–20% smaller than gzip. Enable it if your server or CDN supports it.' }));
  if (!compressible && (gzOk || brOk)) findings.push(finding('info', 'Already-compressed type is being compressed', { evidence: `${type} was sent with content-encoding.`, remediation: 'Images, video and archives are usually compressed already; compressing them again wastes CPU.' }));
  if ((gzOk || brOk) && !/accept-encoding/i.test(gz?.vary || br?.vary || '')) findings.push(finding('low', 'Compressed response without Vary: Accept-Encoding', { evidence: 'The response is compressed but Vary does not include Accept-Encoding.', remediation: 'Add Vary: Accept-Encoding so caches do not serve compressed bytes to clients that cannot decode them.' }));
  const saving = (r) => (r?.wire && size ? `${Math.round((1 - r.wire / size) * 100)}% smaller (${formatBytes(r.wire)} vs ${formatBytes(size)})` : r?.encoding !== 'none' ? 'Wire size not reported (chunked response)' : '-');
  return makeReport({
    target, findings,
    status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: !compressible ? `${type || 'The response'} is not a compressible text type; compression is ${gzOk || brOk ? 'enabled' : 'not used'}.` : `Gzip ${gzOk ? 'supported' : 'not supported'}, Brotli ${brOk ? 'supported' : 'not supported'} for ${target}.`,
    sections: [tableSection('Responses by requested encoding', [{ key: 'requested', label: 'Requested', mono: true }, { key: 'status', label: 'Status', nowrap: true }, { key: 'used', label: 'Encoding used', mono: true }, { key: 'size', label: 'Transferred size' }],
      rows.map((r) => ({ requested: r.label, status: r.status ?? '-', used: r.error ? r.error : r.encoding, size: r.label === 'identity' ? (size != null ? formatBytes(size) : r.decoded != null ? `More than ${formatBytes(r.decoded)} (read stopped at the 2 MB cap)` : '-') : saving(r) })))],
    notes: ['Sizes compare the transfer size the server announced (content-length) with the decoded body. Servers using chunked transfer do not announce it, so no ratio can be shown for them.'],
  });
}

/* ---------------------------------------------------------------- CORS */
async function corsChecker(values, ctx) {
  const testOrigin = values.origin || 'https://example.com';
  const random = `https://cors-probe-${Math.random().toString(36).slice(2, 10)}.invalid`;
  const probe = async (label, origin, extra = {}) => {
    const t = await http(values.url, ctx, { followRedirects: false, headers: { ...(origin ? { origin } : {}), ...extra.headers }, method: extra.method || 'GET' });
    return { label, origin, status: t.status, headers: t.headerMap || {}, error: t.error, chain: t.chain };
  };
  const probes = [];
  probes.push(await probe('simple', testOrigin));
  if (!probes[0].status) return connectionFailureReport({ error: probes[0].error, chain: probes[0].chain }, values.url);
  probes.push(await probe('other', random));
  probes.push(await probe('null', 'null'));
  probes.push(await probe('preflight', testOrigin, { method: 'OPTIONS', headers: { 'access-control-request-method': values.method || 'GET', 'access-control-request-headers': 'content-type' } }));
  const { findings, verdict } = analyzeCors(probes, { testOrigin, method: values.method || 'GET', requestHeaders: ['content-type'] });
  const cors = (p) => Object.entries(p.headers).filter(([k]) => k.startsWith('access-control-') || k === 'vary' || k === 'timing-allow-origin');
  const hasCors = probes.some((p) => p.headers['access-control-allow-origin']);
  const main = probes[0];
  const redirected = main.status >= 300 && main.status < 400;
  return makeReport({
    target: values.url, findings,
    status: findings.some((f) => f.severity === 'high' || f.severity === 'critical') ? 'fail' : findings.some((f) => f.severity === 'medium' || f.severity === 'low') ? 'warn' : hasCors ? 'pass' : 'info',
    headline: !hasCors ? `No CORS headers were returned for Origin ${testOrigin}: browsers on other sites cannot read this response.`
      : verdict.allowsTestOrigin ? `${testOrigin} is allowed${verdict.credentials ? ' with credentials' : ''}${verdict.wildcard ? ' (wildcard)' : ''}.` : `CORS is configured, but ${testOrigin} is not allowed.`,
    sections: [
      tableSection('Probes', [{ key: 'probe', label: 'Request' }, { key: 'status', label: 'Status', nowrap: true }, { key: 'acao', label: 'Access-Control-Allow-Origin', mono: true }, { key: 'extra', label: 'Other CORS headers', mono: true }],
        probes.map((p) => ({ probe: p.label === 'preflight' ? `OPTIONS preflight (${values.method || 'GET'}) from ${p.origin}` : `GET with Origin: ${p.origin}`, status: p.status ?? 'No response', acao: p.headers['access-control-allow-origin'] || '-', extra: cors(p).filter(([k]) => k !== 'access-control-allow-origin').map(([k, v]) => `${k}: ${v}`).join('\n') || '-' }))),
    ],
    notes: [redirected ? 'The URL redirects; CORS is evaluated on the response of the exact URL you entered. Test the final URL for the real result.' : 'CORS is enforced by browsers, not servers. This tool shows what the server sends so you can judge whether a browser will allow access.'],
  });
}

/* ---------------------------------------------------------------- TTFB */
async function ttfbChecker(values, ctx) {
  const started = Date.now();
  const first = await http(values.url, ctx, { ua: values.ua });
  if (!first.status) return connectionFailureReport(first, values.url);
  if (isRedirectFailure(first)) return redirectFailureReport(first, values.url);
  const target = first.finalUrl;
  const samples = [{ n: 1, ttfb: first.responseTimeMs, status: first.status, note: 'includes DNS lookup, TCP and TLS setup' }];
  const failed = [];
  for (let i = 2; i <= 5; i++) {
    const t = await http(target, ctx, { ua: values.ua, followRedirects: false });
    if (t.status) samples.push({ n: i, ttfb: t.responseTimeMs, status: t.status, note: '' });
    else failed.push({ n: i, ttfb: '-', status: t.error?.category || 'Failed', note: t.error?.message || 'No response' });
  }
  const times = samples.map((s) => s.ttfb).sort((a, b) => a - b);
  // Median of an even count is the mean of the two middle samples.
  const mid = Math.floor(times.length / 2);
  const median = times.length % 2 ? times[mid] : Math.round((times[mid - 1] + times[mid]) / 2);
  const findings = [];
  const evidence = `Samples (ms): ${samples.map((s) => s.ttfb).join(', ')}`;
  // web.dev rates TTFB of 0.8 s or less as good and more than 1.8 s as poor (75th percentile of field data).
  if (median > 1800) findings.push(finding('high', `Median TTFB is ${median} ms`, { evidence, remediation: 'web.dev rates more than 1.8 s as poor. Add server-side caching or a CDN, reduce backend work and database queries, and check redirects before the page.' }));
  else if (median > 800) findings.push(finding('medium', `Median TTFB is ${median} ms`, { evidence, remediation: 'web.dev rates 0.8 s or less as good (75th percentile of field data). Consider caching HTML at the edge and reducing backend work.' }));
  if (failed.length) findings.push(finding('medium', `${pluralize(failed.length, 'repeat request')} failed`, { evidence: failed.map((f) => `#${f.n} ${f.status}: ${f.note}`).join('; '), remediation: 'The server did not answer every request. Intermittent failures usually mean overload, rate limiting or an unstable upstream.' }));
  if (first.redirectCount > 0) findings.push(finding('low', `${pluralize(first.redirectCount, 'redirect')} before the page`, { evidence: `${values.url} → ${target}`, remediation: 'Each redirect adds a full round trip before the page can start loading.' }));
  return makeReport({
    target, findings, status: findings.length ? undefined : 'pass',
    headline: `Median time to first byte is ${median} ms (fastest ${times[0]} ms, slowest ${times.at(-1)} ms) over ${pluralize(samples.length, 'successful request')}${failed.length ? ` (${failed.length} failed)` : ''}.`,
    sections: [tableSection('Samples', [{ key: 'n', label: '#', num: true }, { key: 'ttfb', label: 'TTFB (ms)', num: true }, { key: 'status', label: 'Status', nowrap: true }, { key: 'note', label: 'Note' }], [...samples, ...failed].sort((x, y) => x.n - y.n)),
      kvSection('Summary', [['Median', `${median} ms`], ['Minimum', `${times[0]} ms`], ['Maximum', `${times.at(-1)} ms`], ['Total test time', formatDuration(Date.now() - started)]])],
    notes: ['TTFB is measured from a Cloudflare data centre to the server until the response headers arrive, so it reflects server and network time from that location, not from your visitors\' locations. Lab data, not field data.'],
  });
}

/* ---------------------------------------------------------------- Uptime and response */
async function uptimeChecker(values, ctx) {
  const url = new URL(values.url);
  const variants = [url.toString()];
  if (url.protocol === 'https:') { const plain = new URL(url); plain.protocol = 'http:'; variants.push(plain.toString()); }
  const checks = [];
  for (const v of variants) checks.push({ url: v, trace: await http(v, ctx) });
  const primary = checks[0].trace;
  // A loop or an invalid Location means visitors never reach a page, so the site is not usable even though the server answers.
  // A chain longer than this service follows (10) still answers, so it is reported as up with a finding.
  const brokenChain = isRedirectFailure(primary) && primary.error.category !== 'REDIRECT_LIMIT';
  const up = Boolean(primary.status) && primary.status < 500 && !brokenChain;
  const okClass = primary.status >= 200 && primary.status < 400 && !primary.error;
  const findings = [];
  const chainProblem = chainErrorFinding(primary);
  if (chainProblem) findings.push(chainProblem);
  if (!primary.status) findings.push(finding('critical', 'Website is down or unreachable', { evidence: `${primary.error?.category}: ${primary.error?.message}`, remediation: 'Check hosting, DNS, certificates and firewall rules. Confirm from another network before assuming a global outage.' }));
  else if (primary.status >= 500) findings.push(finding('critical', `Server error HTTP ${primary.status}`, { evidence: primary.finalUrl, remediation: 'Check the application and server logs for the failing request.' }));
  else if (primary.status >= 400) findings.push(finding('high', `Page responded with HTTP ${primary.status}`, { evidence: primary.finalUrl, remediation: 'The server is up but this URL is failing. Check the route or access rules.' }));
  const plain = checks[1]?.trace;
  if (plain?.status && plain.finalUrl && new URL(plain.finalUrl).protocol === 'http:') findings.push(finding('medium', 'HTTP does not redirect to HTTPS', { evidence: `${variants[1]} ended at ${plain.finalUrl}`, remediation: 'Redirect all HTTP requests to HTTPS with a 301.' }));
  if (primary.responseTimeMs > 3000) findings.push(finding('medium', `Slow response (${primary.responseTimeMs} ms)`, { evidence: 'The server answered, but slowly.', remediation: 'Investigate server load, backend queries and caching.' }));
  return makeReport({
    target: values.url, findings, status: !up ? 'fail' : findings.length ? undefined : 'pass',
    headline: up ? `${url.hostname} is UP: HTTP ${primary.status} in ${primary.responseTimeMs} ms from Cloudflare.` : `${url.hostname} is DOWN: ${brokenChain ? primary.error.message : primary.status ? `HTTP ${primary.status}` : primary.error?.message}.`,
    sections: [tableSection('Probes', [{ key: 'url', label: 'URL', mono: true }, { key: 'status', label: 'Result' }, { key: 'time', label: 'Response time', nowrap: true }, { key: 'final', label: 'Final URL', mono: true }],
      checks.map((c) => ({ url: c.url, status: c.trace.status ? cell(`HTTP ${c.trace.status}`, statusKind(c.trace.status)) : cell(c.trace.error?.category || 'Failed', 'err'), time: c.trace.responseTimeMs != null ? `${c.trace.responseTimeMs} ms` : '-', final: c.trace.finalUrl || '-' }))), chainSection(primary.chain)],
    notes: [okClass ? 'This is a single point-in-time check from one Cloudflare location. It does not measure uptime percentage; use a monitoring service for continuous history and alerts.' : 'This is a single point-in-time check from one Cloudflare location; confirm outages from another network.'],
  });
}

async function responseChecker(values, ctx) {
  const t = await http(values.url, ctx, { ua: values.ua, readBody: { maxBytes: 1500000 } });
  if (!t.status) return connectionFailureReport(t, values.url);
  if (isRedirectFailure(t)) return redirectFailureReport(t, values.url);
  const h = t.headerMap;
  const body = t.body;
  const cache = analyzeCache(h, { contentType: t.contentType || '' });
  const findings = [];
  const bodyError = chainErrorFinding(t);
  if (bodyError) findings.push(bodyError);
  if (t.status >= 400) findings.push(finding(t.status >= 500 ? 'critical' : 'high', `HTTP ${t.status}`, { evidence: t.finalUrl, remediation: t.status >= 500 ? 'Check server logs.' : 'Verify the URL and access rules.' }));
  if (t.redirectCount >= 3) findings.push(finding('medium', `${t.redirectCount} redirects`, { evidence: t.chain.map((c) => c.status).join(' → '), remediation: 'Shorten the redirect chain.' }));
  if (t.responseTimeMs > 1500) findings.push(finding('medium', `Slow response (${t.responseTimeMs} ms)`, { evidence: 'Time until response headers.', remediation: 'Check backend performance and caching.' }));
  if (!h['content-type']) findings.push(finding('low', 'No Content-Type header', { evidence: 'The response did not declare a media type.', remediation: 'Send an explicit Content-Type with charset for text.' }));
  if (/text\/html/i.test(t.contentType || '') && !/charset=/i.test(t.contentType || '')) findings.push(finding('info', 'No charset in Content-Type', { evidence: t.contentType, remediation: 'Declare charset=utf-8 in the header or a <meta charset> within the first 1024 bytes.' }));
  return makeReport({
    target: t.finalUrl, findings, status: findings.some((f) => f.severity !== 'info') ? undefined : 'pass',
    headline: `HTTP ${t.status} ${t.statusText}`.trim() + ` from ${hostOf(t.finalUrl)} in ${t.responseTimeMs} ms, ${body ? formatBytes(body.bytes) : 'no body'}${body?.truncated ? ' (read stopped at the 1.5 MB cap)' : ''}.`,
    sections: [
      kvSection('Response', [['Status', `${t.status} ${t.statusText}`.trim()], ['Final URL', t.finalUrl, true], ['Redirects', t.redirectCount], ['Time to headers', `${t.responseTimeMs} ms`], ['Time to full body', t.chain.at(-1)?.bodyTimeMs ? `${t.chain.at(-1).bodyTimeMs} ms` : undefined], ['Total time (with redirects)', formatDuration(t.totalTimeMs)],
        ['Content type', t.contentType], ['Body read', body ? `${formatBytes(body.bytes)}${body.truncated ? ' (truncated)' : ''}` : undefined], ['Content-Encoding', h['content-encoding']], ['Server', h.server], ['CDN', detectCdn(h).join(', ') || undefined], ['Cache lifetime', cache.lifetimeSeconds !== null ? `${cache.lifetimeSeconds} s` : 'Not declared'], ['Date', h.date], ['Last-Modified', h['last-modified']]]),
      chainSection(t.chain),
      tableSection('Response headers', [{ key: 'name', label: 'Header', mono: true }, { key: 'value', label: 'Value', mono: true }], t.headers.map(([name, value]) => ({ name, value }))),
    ],
  });
}

export const websiteChecks = {
  'redirect-checker': redirectChecker,
  'broken-link-checker': brokenLinkChecker,
  'http2-checker': http2Checker,
  'http3-checker': http3Checker,
  'cache-checker': cacheChecker,
  'gzip-brotli-checker': compressionChecker,
  'cors-checker': corsChecker,
  'ttfb-checker': ttfbChecker,
  'website-uptime-checker': uptimeChecker,
  'website-response-checker': responseChecker,
};
