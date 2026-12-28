// Security category handlers. All are passive: they read what any visitor or resolver can already read.
import { AppError } from '../../core/error-handler.js';
import { cell, finding, kvSection, makeReport, tableSection, listSection } from '../../core/report.js';
import { analyzeCsp } from '../../engines/csp.js';
import { analyzeCookie, parseSetCookie } from '../../engines/cookies.js';
import { parseHsts } from '../../engines/headers.js';
import { COMMON_DKIM_SELECTORS } from '../../engines/email-auth.js';
import { queryDns } from '../../services/dns-service.js';
import { classifyProbe, probeHandshake } from '../../services/tls-probe.js';
import { preloadable, preloadStatus } from '../../providers/hstspreload.js';
import { algName, digestName, dnssecState, inspectDnssec } from '../dnssec.js';
import { analyzeDkimSelector, analyzeDmarc, analyzeMtaSts, analyzeSpf, answered, discoverDkim, failText, normalizeSelector, txt } from '../email.js';
import { EXPOSED_PATHS, matchSignature } from '../exposed.js';
import { chainSection, connectionFailureReport, hostOf, http, loadPage, notHtmlReport, pluralize, trimTo } from '../helpers.js';
import { SUITES } from '../../services/tls-service.js';

const worst = (fs) => (fs.some((f) => ['critical', 'high'].includes(f.severity)) ? 'fail' : fs.some((f) => ['medium', 'low'].includes(f.severity)) ? 'warn' : 'pass');
const nonInfo = (fs) => fs.filter((f) => f.severity !== 'info').length;

/* ------------------------------------------------------------------ CSP */
const splitPolicies = (v) => (v ? v.split(',').map((x) => x.trim()).filter(Boolean) : []);
async function cspChecker(values, ctx) {
  const loaded = await loadPage(values.url, ctx, { ua: values.ua, maxBytes: 300000 });
  const { trace } = loaded;
  if (!trace.status) return connectionFailureReport(trace, values.url);
  const h = trace.headerMap;
  const enforced = h['content-security-policy'];
  const reportOnly = h['content-security-policy-report-only'];
  const metaPolicies = loaded.page ? loaded.page.meta.filter((m) => (m['http-equiv'] || '').toLowerCase() === 'content-security-policy').map((m) => m.content || '') : [];
  const findings = [];
  const sections = [];
  const policies = [];
  // Several CSP headers reach us comma-joined; browsers apply every one of them, so each is analysed as its own policy.
  const enforcedList = splitPolicies(enforced);
  enforcedList.forEach((text, i) => policies.push({ text, reportOnly: false, source: enforcedList.length > 1 ? `Content-Security-Policy header (${i + 1} of ${enforcedList.length})` : 'Content-Security-Policy header' }));
  for (const m of metaPolicies) policies.push({ text: m, reportOnly: false, source: '<meta http-equiv> tag' });
  const roList = splitPolicies(reportOnly);
  roList.forEach((text, i) => policies.push({ text, reportOnly: true, source: roList.length > 1 ? `Content-Security-Policy-Report-Only header (${i + 1} of ${roList.length})` : 'Content-Security-Policy-Report-Only header' }));
  if (!policies.length) {
    return makeReport({ status: 'fail', target: trace.finalUrl, headline: 'No Content-Security-Policy found.', findings: [finding('medium', 'No Content-Security-Policy', { evidence: 'Neither a CSP header, a report-only header nor a CSP meta tag was sent.', remediation: "Start with a policy such as: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self', test it in Content-Security-Policy-Report-Only, then enforce it." })], sections: [chainSection(trace.chain)] });
  }
  for (const p of policies) {
    const a = analyzeCsp(p.text, p);
    findings.push(...a.findings);
    sections.push({ type: 'code', title: p.source, text: trimTo(p.text, 4000) });
    sections.push(tableSection(`Directives (${p.source})`, [{ key: 'name', label: 'Directive', mono: true }, { key: 'values', label: 'Sources', mono: true }], [...a.directives].map(([name, vals]) => ({ name, values: vals.join(' ') || '(none)' }))));
  }
  if (metaPolicies.length) findings.push(finding('low', 'CSP delivered through a meta tag', { evidence: 'Meta policies cannot use frame-ancestors, report-uri or sandbox and apply only after the tag is parsed.', remediation: 'Send the policy as an HTTP header.' }));
  if (enforcedList.length > 1) findings.push(finding('info', `${enforcedList.length} Content-Security-Policy headers`, { evidence: 'Browsers enforce every policy; a load must be allowed by all of them.', remediation: 'Each policy is analysed separately below. A weakness in one policy is limited by the others, so check the combination by hand.' }));
  const unavailable = [];
  const nonces = policies.filter((p) => !p.reportOnly).flatMap((p) => analyzeCsp(p.text, p).nonces);
  if (nonces.length) {
    if (ctx.budget.remaining >= 5) {
      const again = await loadPage(trace.finalUrl, ctx, { ua: values.ua, maxBytes: 100000 });
      const n2 = splitPolicies(again.trace.headerMap['content-security-policy']).flatMap((t) => analyzeCsp(t).nonces);
      const reused = n2.find((n) => nonces.includes(n));
      if (reused) findings.push(finding('high', 'Nonce is reused between requests', { evidence: `The same nonce appeared in two separate requests: ${reused}`, remediation: 'Generate a fresh, unpredictable nonce (at least 128 bits) for every response.' }));
    } else unavailable.push({ what: 'Nonce reuse check', reason: 'Skipped: upstream request limit reached before the page could be requested a second time.' });
  }
  return makeReport({
    target: trace.finalUrl, findings, unavailable, status: findings.length ? worst(findings) : 'pass',
    headline: `${policies.length} policy source(s) found, ${nonInfo(findings)} issue(s).`,
    sections,
    notes: ['The policy is evaluated for common weaknesses; it is not proof that the site is free of XSS. Some bypasses depend on application code that cannot be seen from outside.'],
  });
}

/* ------------------------------------------------------------------ Security headers */
const HEADER_CHECKS = [
  { h: 'strict-transport-security', title: 'Strict-Transport-Security', severity: 'high', https: true, fix: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains' },
  { h: 'content-security-policy', title: 'Content-Security-Policy', severity: 'medium', fix: "Add a Content-Security-Policy (start with default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self')." },
  { h: 'x-content-type-options', title: 'X-Content-Type-Options', severity: 'medium', fix: 'Add X-Content-Type-Options: nosniff', ok: (v) => /nosniff/i.test(v) },
  { h: 'referrer-policy', title: 'Referrer-Policy', severity: 'low', fix: 'Add Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).', ok: (v) => !/unsafe-url|no-referrer-when-downgrade/i.test(v) },
  { h: 'permissions-policy', title: 'Permissions-Policy', severity: 'low', fix: 'Add Permissions-Policy to disable features you do not use, e.g. camera=(), microphone=(), geolocation=().' },
  { h: 'cross-origin-opener-policy', title: 'Cross-Origin-Opener-Policy', severity: 'info', fix: 'Add Cross-Origin-Opener-Policy: same-origin to isolate the window from cross-origin popups.' },
  { h: 'cross-origin-resource-policy', title: 'Cross-Origin-Resource-Policy', severity: 'info', fix: 'Add Cross-Origin-Resource-Policy: same-origin (or same-site) unless the resource must be embedded elsewhere.' },
  { h: 'cross-origin-embedder-policy', title: 'Cross-Origin-Embedder-Policy', severity: 'info', fix: 'Needed only for cross-origin isolation (SharedArrayBuffer): Cross-Origin-Embedder-Policy: require-corp.' },
];
async function securityHeadersChecker(values, ctx) {
  const trace = await http(values.url, ctx, { ua: values.ua });
  if (!trace.status) return connectionFailureReport(trace, values.url);
  const h = trace.headerMap;
  const https = trace.finalUrl.startsWith('https:');
  const findings = [];
  const rows = [];
  for (const c of HEADER_CHECKS) {
    const v = h[c.h];
    const present = v !== undefined;
    const good = present && (!c.ok || c.ok(v));
    if (c.h === 'strict-transport-security' && !https) { rows.push({ name: c.title, state: cell('N/A (HTTP)', 'unknown'), value: v || '-' }); continue; }
    rows.push({ name: c.title, state: present ? (good ? cell('Present', 'ok') : cell('Weak', 'warn')) : cell('Missing', c.severity === 'info' ? 'unknown' : 'err'), value: v || '-' });
    if (!present) findings.push(finding(c.severity, `Missing ${c.title}`, { evidence: `${c.title} was not sent.`, remediation: c.fix }));
    else if (!good) findings.push(finding('low', `Weak ${c.title}`, { evidence: `${c.title}: ${v}`, remediation: c.fix }));
  }
  for (const text of splitPolicies(h['content-security-policy'])) {
    const a = analyzeCsp(text);
    const serious = a.findings.filter((f) => ['critical', 'high'].includes(f.severity));
    for (const f of serious) findings.push({ ...f, title: `CSP: ${f.title}` });
  }
  const xfo = h['x-frame-options'];
  const fa = /frame-ancestors/i.test(h['content-security-policy'] || '');
  if (!xfo && !fa) findings.push(finding('medium', 'No clickjacking protection', { evidence: 'Neither X-Frame-Options nor CSP frame-ancestors was sent.', remediation: "Add Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers)." }));
  else if (xfo && !/^(deny|sameorigin)$/i.test(xfo.trim())) findings.push(finding('low', 'X-Frame-Options has an unsupported value', { evidence: `X-Frame-Options: ${xfo}`, remediation: 'Use DENY or SAMEORIGIN. ALLOW-FROM is obsolete.' }));
  rows.push({ name: 'X-Frame-Options / frame-ancestors', state: xfo || fa ? cell('Present', 'ok') : cell('Missing', 'err'), value: [xfo, fa ? 'CSP frame-ancestors' : ''].filter(Boolean).join(' + ') || '-' });
  if (h['x-xss-protection'] && !/^0/.test(h['x-xss-protection'].trim())) findings.push(finding('low', 'X-XSS-Protection is enabled', { evidence: `X-XSS-Protection: ${h['x-xss-protection']}`, remediation: 'The legacy XSS auditor was removed and could introduce vulnerabilities; send X-XSS-Protection: 0 or omit it and use CSP.' }));
  if (h['x-powered-by']) findings.push(finding('low', 'Technology disclosed in X-Powered-By', { evidence: `X-Powered-By: ${h['x-powered-by']}`, remediation: 'Remove the header; it helps attackers pick exploits.' }));
  if (h.server && /\d+\.\d+/.test(h.server)) findings.push(finding('low', 'Server version disclosed', { evidence: `Server: ${h.server}`, remediation: 'Hide version numbers (for example ServerTokens Prod in Apache, server_tokens off in nginx).' }));
  for (const dead of ['expect-ct', 'public-key-pins', 'public-key-pins-report-only']) if (h[dead]) findings.push(finding('info', `Obsolete header ${dead}`, { evidence: `${dead}: ${h[dead]}`, remediation: 'Remove it; browsers no longer support it.' }));
  if (!https) findings.push(finding('high', 'Site is served over HTTP', { evidence: trace.finalUrl, remediation: 'Serve the site over HTTPS and redirect HTTP to it.' }));
  const missing = rows.filter((r) => r.state.text === 'Missing').length;
  return makeReport({
    target: trace.finalUrl, findings, status: worst(findings),
    headline: `${rows.filter((r) => r.state.text === 'Present').length} of ${rows.length} recommended security headers present; ${nonInfo(findings)} issue(s).`,
    sections: [tableSection('Security headers', [{ key: 'name', label: 'Header', nowrap: true }, { key: 'state', label: 'State' }, { key: 'value', label: 'Value', mono: true }], rows), chainSection(trace.chain)],
    notes: [`${missing} header(s) missing. Headers on this URL only; other paths can differ. This is a header review, not a vulnerability scan, and no score or grade is given.`],
  });
}

/* ------------------------------------------------------------------ HSTS */
async function hstsChecker(values, ctx) {
  const trace = await http(values.url, ctx, { ua: values.ua });
  if (!trace.status) return connectionFailureReport(trace, values.url);
  const https = trace.finalUrl.startsWith('https:');
  const host = hostOf(trace.finalUrl);
  const findings = [];
  const raw = trace.headerMap['strict-transport-security'];
  const hsts = parseHsts(raw);
  if (!https) findings.push(finding('high', 'Site does not end on HTTPS', { evidence: trace.finalUrl, remediation: 'HSTS is only honored on HTTPS. Serve the site over HTTPS and redirect HTTP.' }));
  else if (!hsts) findings.push(finding('high', 'No Strict-Transport-Security header', { evidence: 'The HTTPS response has no HSTS header.', remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains. Start with a short max-age while testing.' }));
  else {
    if (hsts.maxAge === null || Number.isNaN(hsts.maxAge)) findings.push(finding('high', hsts.problems.some((x) => /missing/i.test(x)) ? 'max-age missing, header is ignored by browsers' : 'Invalid max-age, header is ignored by browsers', { evidence: `${raw}${hsts.problems.length ? ` (${hsts.problems.join(' ')})` : ''}`, remediation: 'RFC 6797 requires max-age=<seconds>. Add it, for example Strict-Transport-Security: max-age=31536000; includeSubDomains.' }));
    else if (hsts.maxAge === 0) findings.push(finding('high', 'max-age=0 disables HSTS', { evidence: raw, remediation: 'Use at least 31536000 (one year) in production.' }));
    else if (hsts.maxAge < 15552000) findings.push(finding('medium', `max-age is ${hsts.maxAge} seconds (${Math.round(hsts.maxAge / 86400)} days)`, { evidence: raw, remediation: 'Use at least 31536000 (one year); six months is the minimum for strong protection.' }));
    else if (hsts.maxAge < 31536000) findings.push(finding('low', `max-age is ${Math.round(hsts.maxAge / 86400)} days`, { evidence: raw, remediation: 'Preloading requires at least 31536000 (365 days).' }));
    if (!hsts.includeSubDomains) findings.push(finding('low', 'includeSubDomains is not set', { evidence: raw, remediation: 'Add includeSubDomains so subdomains cannot be downgraded (make sure all subdomains support HTTPS first).' }));
    if (!hsts.preload) findings.push(finding('info', 'preload is not set', { evidence: raw, remediation: 'Add preload only after reading hstspreload.org requirements; removal from the list is slow.' }));
    if (hsts.multiple) findings.push(finding('medium', 'Several Strict-Transport-Security headers', { evidence: raw, remediation: 'Browsers use only the first header (RFC 6797 section 8.1). Send exactly one.' }));
    for (const p of hsts.problems.filter((x) => /more than once/.test(x))) findings.push(finding('low', 'Repeated HSTS directive', { evidence: p, remediation: 'Send each directive once.' }));
    for (const u of hsts.unknown) findings.push(finding('info', `Unknown HSTS directive "${u}"`, { evidence: raw, remediation: 'Browsers ignore it.' }));
  }
  const httpUrl = `http://${host}/`;
  let redirect = null;
  if (https) {
    const t = await http(httpUrl, ctx, { ua: values.ua, followRedirects: false });
    redirect = t;
    if (t.status && !(t.status >= 300 && t.status < 400 && /^https:/i.test(t.chain[0].location || ''))) findings.push(finding('medium', 'HTTP does not redirect straight to HTTPS', { evidence: `${httpUrl} answered ${t.status}${t.chain[0].location ? ` → ${t.chain[0].location}` : ''}`, remediation: 'Answer plain HTTP with a 301 redirect to the https:// URL.' }));
  }
  const providers = [];
  const unavailable = [];
  let preloadRows = [];
  if (https) {
    // The preload list holds registrable domains; the status of the exact host is shown, and for www the apex is shown separately
    // because it is a different HSTS host (a preloaded apex covers www through includeSubDomains).
    const apex = host.replace(/^www\./, '');
    const st = await preloadStatus(host, ctx);
    const apexSt = apex !== host && ctx.budget.remaining >= 3 ? await preloadStatus(apex, ctx) : null;
    providers.push(st.provider);
    if (st.ok) {
      const word = (x) => (x === 'preloaded' ? 'Preloaded' : x === 'pending' ? 'Pending inclusion' : 'Not on the list');
      preloadRows = [[`Chromium preload list status (${host})`, word(st.status)]];
      if (apexSt?.ok) preloadRows.push([`Chromium preload list status (${apex})`, word(apexSt.status)]);
      const covered = st.status === 'unknown' && apexSt?.ok && apexSt.status === 'preloaded';
      if (st.status === 'unknown' && !covered && hsts?.preload) findings.push(finding('low', 'preload directive set but domain is not on the list', { evidence: `hstspreload.org reports "${st.status}" for ${host}.`, remediation: 'Submit the domain at hstspreload.org, or remove the preload directive.' }));
      if (st.status === 'unknown' && !covered && ctx.budget.remaining >= 4) {
        const pl = await preloadable(host, ctx);
        if (pl.ok && pl.errors.length) preloadRows.push(['Preload eligibility', `Not eligible: ${pl.errors.map((e) => e.summary).join('; ')}`]);
        else if (pl.ok) preloadRows.push(['Preload eligibility', 'Eligible (no blocking errors reported)']);
      }
    } else unavailable.push({ what: 'HSTS preload list status', reason: st.error });
  }
  return makeReport({
    target: trace.finalUrl, findings, status: findings.length ? worst(findings) : 'pass', providers, unavailable,
    headline: hsts ? (hsts.maxAge === null ? 'HSTS header is invalid: max-age is missing or malformed, so browsers ignore it.' : `HSTS is set: max-age ${hsts.maxAge} s (${Math.round(hsts.maxAge / 86400)} days)${hsts.includeSubDomains ? ', includeSubDomains' : ''}${hsts.preload ? ', preload' : ''}.`) : 'HSTS is not enabled.',
    sections: [kvSection('HSTS', [['Header', raw, true], ['max-age', hsts && hsts.maxAge !== null ? `${hsts.maxAge} s` : undefined], ['includeSubDomains', hsts ? (hsts.includeSubDomains ? 'Yes' : 'No') : undefined], ['preload directive', hsts ? (hsts.preload ? 'Yes' : 'No') : undefined], ['HTTP → HTTPS redirect', redirect?.status ? `${redirect.status} → ${redirect.chain[0].location || 'none'}` : undefined, true], ...preloadRows]), chainSection(trace.chain)],
    notes: ['HSTS only protects after a browser has seen the header once, unless the domain is on the preload list. Zone or CDN settings can add the header in front of the origin.'],
  });
}

/* ------------------------------------------------------------------ Cookies */
async function cookieSecurityChecker(values, ctx) {
  const trace = await http(values.url, ctx, { ua: values.ua });
  if (!trace.status) return connectionFailureReport(trace, values.url);
  const https = trace.finalUrl.startsWith('https:');
  const cookies = trace.setCookies.map(parseSetCookie);
  const findings = [];
  for (const c of cookies) findings.push(...analyzeCookie(c, { https }));
  if (!https) findings.push(finding('high', 'Cookies are set over HTTP', { evidence: trace.finalUrl, remediation: 'Serve the site over HTTPS.' }));
  if (!cookies.length) return makeReport({ status: 'info', target: trace.finalUrl, headline: 'The response sets no cookies.', findings: [finding('info', 'No Set-Cookie headers', { evidence: `${trace.finalUrl} did not set cookies.`, remediation: 'Cookies set after login or by JavaScript are not visible to this tool.' })], sections: [chainSection(trace.chain)] });
  const yn = (v, goodWhenTrue = true) => cell(v ? 'Yes' : 'No', v === goodWhenTrue ? 'ok' : 'warn');
  return makeReport({
    target: trace.finalUrl, findings, status: findings.length ? worst(findings) : 'pass',
    headline: `${pluralize(cookies.length, 'cookie')} set by the response; ${nonInfo(findings)} issue(s).`,
    sections: [tableSection('Cookies (values are never shown)', [{ key: 'name', label: 'Name', mono: true }, { key: 'secure', label: 'Secure' }, { key: 'httpOnly', label: 'HttpOnly' }, { key: 'sameSite', label: 'SameSite' }, { key: 'scope', label: 'Domain / Path', mono: true }, { key: 'life', label: 'Lifetime' }],
      cookies.map((c) => ({ name: c.name, secure: yn(c.secure), httpOnly: yn(c.httpOnly), sameSite: c.sameSite ? cell(c.sameSite, ['lax', 'strict'].includes(c.sameSite) ? 'ok' : 'warn') : cell('Not set', 'warn'), scope: `${c.domain || '(host only)'} ${c.path || '/'}`, life: c.maxAgeInvalid ? 'Invalid Max-Age' : c.maxAge !== null ? `${c.maxAge} s` : c.expires ? 'Expires set' : 'Session' }))), chainSection(trace.chain)],
    notes: ['Only cookies set by this one response are analyzed. Cookies set after login, by JavaScript or on other pages are not visible. Cookie values are never returned. HttpOnly is flagged only for names that look like session or token cookies.'],
  });
}

/* ------------------------------------------------------------------ Mixed content */
const ACTIVE_REL = /stylesheet|modulepreload|manifest|import/i;
// rel=preload is as active as the thing it preloads: scripts, styles, fonts, fetches and workers are active, images and media are passive.
const PASSIVE_PRELOAD_AS = new Set(['image', 'video', 'audio', 'track']);
const isActiveLink = (r, links) => {
  if (/\bpreload\b/i.test(r.rel || '')) {
    const as = (links.find((l) => l.href === r.url)?.as || '').toLowerCase();
    return !PASSIVE_PRELOAD_AS.has(as);
  }
  return ACTIVE_REL.test(r.rel || '');
};
async function mixedContentChecker(values, ctx) {
  const loaded = await loadPage(values.url, ctx, { ua: values.ua });
  if (!loaded.isHtml) return notHtmlReport(loaded, values.url);
  const { page, finalUrl, trace } = loaded;
  if (!finalUrl.startsWith('https:')) return makeReport({ status: 'fail', target: finalUrl, headline: 'The page itself is served over HTTP, so mixed content does not apply.', findings: [finding('high', 'Page is not served over HTTPS', { evidence: finalUrl, remediation: 'Serve the page over HTTPS first, then re-run this check.' })] });
  const active = [];
  const passive = [];
  for (const r of page.resources) {
    if (r.tag === 'form') continue; // a form target is reported once, below, as its own finding
    if (!/^\s*http:\/\//i.test(r.url)) continue; // https, relative and protocol-relative URLs inherit or keep https
    const kind = (['script', 'iframe', 'object', 'embed'].includes(r.tag) || (r.tag === 'link' && isActiveLink(r, page.links || []))) ? 'active' : 'passive';
    (kind === 'active' ? active : passive).push(r);
  }
  const csp = trace.headerMap['content-security-policy'] || '';
  const metaCsp = page.meta.some((m) => (m['http-equiv'] || '').toLowerCase() === 'content-security-policy' && /upgrade-insecure-requests/i.test(m.content || ''));
  const upgrades = /upgrade-insecure-requests/i.test(csp) || metaCsp;
  const findings = [];
  const fmt = (list) => list.slice(0, 5).map((r) => `<${r.tag} ${r.attr}="${trimTo(r.url, 80)}">`).join('; ');
  if (active.length) findings.push(finding(upgrades ? 'medium' : 'high', `${pluralize(active.length, 'insecure active resource')}${upgrades ? ' (upgraded by CSP)' : ' (blocked by browsers)'}`, { evidence: fmt(active), remediation: 'Change these to https:// URLs. Scripts, stylesheets and iframes over HTTP are blocked, which breaks the page, and are the dangerous kind because an attacker can alter them.' }));
  if (passive.length) findings.push(finding(upgrades ? 'low' : 'medium', `${pluralize(passive.length, 'insecure passive resource')}`, { evidence: fmt(passive), remediation: 'Change these to https:// URLs. Browsers may auto-upgrade images but may block or warn for other media.' }));
  const insecureForms = page.forms.filter((f) => /^http:\/\//i.test(f.action || ''));
  if (insecureForms.length) findings.push(finding('high', 'Form submits to an http:// URL', { evidence: insecureForms.map((f) => f.action).join(', '), remediation: 'Form data would be sent unencrypted. Use https://.' }));
  if (!upgrades && (active.length || passive.length)) findings.push(finding('info', 'No upgrade-insecure-requests', { evidence: 'The CSP does not ask browsers to upgrade http:// subresources.', remediation: 'Fix the URLs, and add upgrade-insecure-requests as a safety net.' }));
  return makeReport({
    target: finalUrl, findings, status: findings.length ? worst(findings) : 'pass',
    headline: active.length + passive.length ? `${active.length} active and ${passive.length} passive insecure resource(s) found in the HTML.` : 'No http:// subresources found in the HTML.',
    sections: [tableSection('Insecure resources', [{ key: 'kind', label: 'Type', nowrap: true }, { key: 'tag', label: 'Element', mono: true }, { key: 'url', label: 'URL', mono: true }], [...active.map((r) => ({ kind: cell('Active', 'err'), tag: `<${r.tag} ${r.attr}>`, url: r.url })), ...passive.map((r) => ({ kind: cell('Passive', 'warn'), tag: `<${r.tag} ${r.attr}>`, url: r.url }))])],
    notes: ['Only resources written in the HTML are found. URLs inside CSS files, scripts and content loaded at runtime are not scanned. Protocol-relative (//host) URLs are treated as https on an HTTPS page.', ...(trace.body?.truncated ? ['Only the first 500 KB of the page was read.'] : [])],
  });
}

/* ------------------------------------------------------------------ DNSSEC */
const failureText = (failures) => failures.map((x) => `${x.query}: ${x.status}${x.error ? ` (${x.error})` : ''}`).join('; ');
function dnssecFindings(info) {
  const f = [];
  const unavailable = [];
  const st = dnssecState(info);
  if (st.state === 'indeterminate') {
    f.push(finding('medium', 'DNSSEC status could not be determined', { evidence: `${failureText(info.failures)}.${st.servfailWithDs ? ' The parent publishes a DS record and the DNSKEY lookup returned SERVFAIL. Validating resolvers answer SERVFAIL for zones with bogus signatures or keys, but they also do so during outages, so this is a validation-failure hint, not a confirmed break.' : ''}`, remediation: st.servfailWithDs ? 'Query the zone\'s authoritative nameservers directly (for example with dig +cd DNSKEY) to see whether the keys and signatures are valid, and compare the DS at the registrar with the zone keys.' : 'Retry in a minute. If it persists, check that the domain\'s nameservers answer.' }));
    for (const x of info.failures) unavailable.push({ what: `${x.query} lookup`, reason: `${x.status}${x.error ? `: ${x.error}` : ''}` });
  }
  if (st.state === 'unsigned') f.push(finding('medium', 'DNSSEC is not enabled', { evidence: 'No DNSKEY and no DS records were found.', remediation: 'Enable DNSSEC at your DNS provider, then publish the DS record at your registrar. DNSSEC protects against forged DNS answers.' }));
  if (st.state === 'no-ds') f.push(finding('high', 'Zone is signed but has no DS record at the parent', { evidence: `${info.keys.length} DNSKEY record(s) found but no DS record.`, remediation: 'Add the DS record from your DNS provider at the registrar; until then validators treat the zone as unsigned.' }));
  if (st.state === 'no-dnskey') f.push(finding('critical', 'DS record without DNSKEY', { evidence: `${info.dsList.length} DS record(s) at the parent but the zone publishes no DNSKEY.`, remediation: 'Validating resolvers return SERVFAIL and the domain becomes unreachable for them. Remove the DS record at the registrar or re-enable signing.' }));
  if (st.state === 'mismatch') f.push(finding('critical', 'No DS record matches a DNSKEY', { evidence: info.dsList.map((d) => `DS key tag ${d.keyTag}: ${d.keyFound ? 'digest does not match' : 'no DNSKEY with that tag/algorithm'}`).join('; '), remediation: 'The chain of trust is broken (often after changing DNS provider). Replace the DS at the registrar with one from the current provider.' }));
  if (st.state === 'unverifiable') f.push(finding('medium', 'DS digest type cannot be verified here', { evidence: info.dsList.map((d) => `DS key tag ${d.keyTag}: ${digestName(d.digestType)}${d.keyFound ? '' : ' (no DNSKEY with that tag/algorithm)'}`).join('; '), remediation: 'This tool can recompute SHA-1, SHA-256 and SHA-384 digests only. Publish a DS with digest type 2 (SHA-256) alongside it so the chain can be verified, or check it with a validating resolver.' }));
  if (['secure', 'chain-ok-unvalidated'].includes(st.state) && !st.validated) {
    const answered = info.resolvers.filter((r) => ANSWERED_STATUS.has(r.status));
    if (answered.length) f.push(finding('medium', 'Resolvers did not report the answer as authenticated', { evidence: info.resolvers.map((r) => `${r.resolver}: ${r.status}, AD=${r.authenticated}`).join('; '), remediation: 'The DS matches a DNSKEY but no resolver set the AD flag on the A answer. Check signatures (RRSIG), expiry and NSEC/NSEC3 records.' }));
    else for (const r of info.resolvers) unavailable.push({ what: `Resolver validation (${r.resolver})`, reason: `${r.status}${r.error ? `: ${r.error}` : ''}` });
  }
  for (const k of info.keys) {
    const a = info.ALGORITHMS[k.algorithm];
    if (a?.status === 'deprecated') f.push(finding('medium', `Deprecated signing algorithm ${a.name}`, { evidence: `DNSKEY key tag ${k.tag} uses algorithm ${k.algorithm}.`, remediation: 'Roll over to ECDSAP256SHA256 (13) or ED25519 (15).' }));
    if (!a) f.push(finding('low', `Unknown algorithm ${k.algorithm}`, { evidence: `DNSKEY key tag ${k.tag}`, remediation: 'Check the key.' }));
    if (k.revoked) f.push(finding('medium', `Revoked key (tag ${k.tag})`, { evidence: 'The REVOKE flag is set.', remediation: 'Remove revoked keys after the rollover completes.' }));
  }
  for (const d of info.dsList) if (info.DIGESTS[d.digestType]?.status === 'deprecated' && !info.dsList.some((o) => o.digestType === 2 || o.digestType === 4)) f.push(finding('medium', `DS uses the ${digestName(d.digestType)} digest only`, { evidence: `DS key tag ${d.keyTag}`, remediation: 'Publish a DS with digest type 2 (SHA-256).' }));
  return { findings: f, state: st, unavailable };
}
const ANSWERED_STATUS = new Set(['NOERROR', 'NXDOMAIN']);
const STATE_TEXT = { indeterminate: 'DNSSEC could not be determined: a DNS lookup failed.', unverifiable: 'DS record present, but its digest type cannot be verified here.', secure: 'DNSSEC is enabled and validates.', 'chain-ok-unvalidated': 'DS matches DNSKEY, but resolvers did not confirm validation.', unsigned: 'DNSSEC is not enabled.', 'no-ds': 'Signed zone without a DS record: chain of trust not established.', 'no-dnskey': 'DS record present but no DNSKEY: DNSSEC is broken.', mismatch: 'DS does not match any DNSKEY: DNSSEC is broken.' };

const stateStatus = (findings) => (findings.length ? worst(findings) : 'pass');
const stateHeadline = (state, info) => (state.state === 'indeterminate' ? `DNSSEC could not be determined: ${failureText(info.failures)}.${state.servfailWithDs ? ' DS exists at the parent; the SERVFAIL may be a validation failure.' : ''}` : STATE_TEXT[state.state]);
// The AD flag comes from an A query for the name itself, so it shows whether each resolver validated that answer, nothing more.
const resolverTable = (info, state, unknownTone) => tableSection('Resolver validation (AD flag on the A answer)', [{ key: 'resolver', label: 'Resolver' }, { key: 'status', label: 'Answer' }, { key: 'ad', label: 'Authenticated (AD)' }],
  info.resolvers.map((r) => ({ resolver: r.resolver, status: r.status, ad: !ANSWERED_STATUS.has(r.status) ? cell('Unavailable', 'unknown') : r.authenticated ? cell('Yes', 'ok') : cell('No', unknownTone && state.state === 'unsigned' ? 'unknown' : 'warn') })));
const DNSSEC_PROVIDERS = [{ name: 'Cloudflare 1.1.1.1 and Google Public DNS (DNS-over-HTTPS)', status: 'ok' }];

async function dnssecChecker(values, ctx) {
  const info = await inspectDnssec(values.domain, ctx);
  const { findings, state, unavailable } = dnssecFindings(info);
  const algs = [...new Set(info.keys.map((k) => algName(k.algorithm)))];
  return makeReport({
    target: values.domain, findings, unavailable, status: stateStatus(findings),
    headline: stateHeadline(state, info),
    sections: [kvSection('DNSSEC posture', [['DNSKEY records', info.statuses.dnskey === 'NOERROR' || info.statuses.dnskey === 'NXDOMAIN' ? info.keys.length : undefined], ['DS records at parent', info.statuses.ds === 'NOERROR' || info.statuses.ds === 'NXDOMAIN' ? info.dsList.length : undefined], ['Signing algorithms', algs.join(', ') || undefined], ['Key signing keys (KSK)', info.keys.filter((k) => k.isKsk).length || undefined], ['Zone signing keys (ZSK)', info.keys.filter((k) => !k.isKsk).length || undefined]]),
      resolverTable(info, state, true)],
    providers: DNSSEC_PROVIDERS,
    notes: ['DS digests and key tags are verified by this tool; RRSIG signature validity and expiry are checked by the validating resolvers. The AD flag shown is the one on an A-record answer for the name itself, not on the DNSKEY or DS answers. Use the DNSSEC Validator for the full chain-of-trust table.'],
  });
}

async function dnssecValidator(values, ctx) {
  const info = await inspectDnssec(values.domain, ctx);
  const { findings, state, unavailable } = dnssecFindings(info);
  return makeReport({
    target: values.domain, findings, unavailable, status: stateStatus(findings),
    headline: `${stateHeadline(state, info)} ${info.dsList.filter((d) => d.digestMatches).length} of ${info.dsList.length} DS record(s) verified against DNSKEY.`,
    sections: [
      tableSection('DS records → DNSKEY verification', [{ key: 'tag', label: 'Key tag', num: true }, { key: 'alg', label: 'Algorithm' }, { key: 'dig', label: 'Digest type' }, { key: 'key', label: 'DNSKEY found' }, { key: 'match', label: 'Digest verified' }, { key: 'published', label: 'Published digest', mono: true }],
        info.dsList.map((d) => ({ tag: d.keyTag, alg: algName(d.algorithm), dig: digestName(d.digestType), key: d.keyFound ? cell('Yes', 'ok') : cell('No', 'err'), match: d.digestMatches === true ? cell('Matches', 'ok') : d.digestMatches === false ? cell('Mismatch', 'err') : cell(d.keyFound ? 'Cannot compute' : 'No matching key', d.keyFound ? 'unknown' : 'err'), published: d.digest }))),
      tableSection('DNSKEY records', [{ key: 'tag', label: 'Key tag', num: true }, { key: 'role', label: 'Role' }, { key: 'alg', label: 'Algorithm' }, { key: 'flags', label: 'Flags', num: true }, { key: 'ttl', label: 'TTL (s)', num: true }],
        info.keys.map((k) => ({ tag: k.tag, role: k.isKsk ? 'KSK (257)' : 'ZSK (256)', alg: algName(k.algorithm), flags: k.flags, ttl: k.ttl }))),
      resolverTable(info, state, false),
    ],
    providers: DNSSEC_PROVIDERS,
    notes: ['The key tag and DS digest (hash of the owner name and DNSKEY data) are recomputed here and compared with the DS published at the parent. Zone signatures (RRSIG) are validated by the resolvers, not by this tool. The AD flag shown is the one on an A-record answer for the name itself.'],
  });
}

/* ------------------------------------------------------------------ CAA */
async function caaChecker(values, ctx) {
  const labels = values.domain.split('.');
  let found = null;
  const tried = [];
  for (let i = 0; i <= labels.length - 2; i++) {
    const name = labels.slice(i).join('.');
    tried.push(name);
    const r = await queryDns({ name, type: 'CAA', fetchFn: ctx.fetchFn, signal: ctx.signal });
    if (!['NOERROR', 'NXDOMAIN'].includes(r.status)) return makeReport({ status: 'fail', target: values.domain, headline: `CAA lookup for ${name} failed: ${r.status}.`, findings: [finding('high', `DNS lookup failed (${r.status})`, { evidence: r.error || r.status, remediation: 'Retry; if it persists check the domain\'s nameservers.' })] });
    const rawCaa = r.answers.filter((a) => a.type === 'CAA');
    const recs = rawCaa.map((a) => { const m = /^(\d+)\s+(\S+)\s+"?(.*?)"?$/.exec(a.value); return m ? { name, flags: Number(m[1]), tag: m[2].toLowerCase(), value: m[3], ttl: a.ttl } : null; }).filter(Boolean);
    // Records that exist but cannot be parsed (for example RFC 3597 \\# form) still mean a CAA set exists at this name.
    if (rawCaa.length) { found = { name, recs, unparsed: rawCaa.length - recs.length, rawUnparsed: rawCaa.filter((a) => !/^(\d+)\s+(\S+)\s+"?(.*?)"?$/.test(a.value)).map((a) => a.value), authenticated: r.authenticated }; break; }
  }
  const findings = [];
  if (!found) {
    findings.push(finding('low', 'No CAA records', { evidence: `Checked ${tried.join(', ')}.`, remediation: 'Publish CAA records that name the certificate authorities allowed to issue for your domain, for example: 0 issue "letsencrypt.org".' }));
    return makeReport({ target: values.domain, findings, status: 'warn', headline: 'No CAA records: any certificate authority may issue certificates for this domain.', sections: [kvSection('Lookup', [['Names checked', tried.join(' → '), true]])] });
  }
  const issue = found.recs.filter((r) => r.tag === 'issue');
  const wild = found.recs.filter((r) => r.tag === 'issuewild');
  const iodef = found.recs.filter((r) => r.tag === 'iodef');
  if (found.unparsed) findings.push(finding('medium', `${pluralize(found.unparsed, 'CAA record')} could not be parsed`, { evidence: found.rawUnparsed.join('; ').slice(0, 300), remediation: 'The resolver returned these records in a form this tool cannot read, so they are not evaluated. Check them with dig or your DNS provider.' }));
  if (!issue.length && !wild.length) findings.push(finding('medium', 'CAA present but no issue property', { evidence: found.recs.map((r) => `${r.tag} ${r.value}`).join('; '), remediation: 'Add issue properties naming allowed CAs. Without them the tags have no effect on issuance.' }));
  if (!issue.length && wild.length) findings.push(finding('info', 'Only issuewild is set: ordinary certificates are not restricted', { evidence: wild.map((r) => `issuewild ${r.value}`).join('; '), remediation: 'Without an issue property any CA may issue non-wildcard certificates (RFC 8459/8659). Add issue properties to restrict them too.' }));
  if (wild.some((r) => r.value.trim() === ';' || r.value.trim() === '')) findings.push(finding('info', 'Wildcard issuance forbidden by issuewild ";"', { evidence: 'An issuewild property with an empty value forbids every CA from issuing wildcard certificates.', remediation: 'Intended for domains that never need wildcards; remove it before requesting one.' }));
  if (issue.some((r) => r.value.trim() === ';' || r.value.trim() === '')) findings.push(finding('info', 'Issuance forbidden by issue ";"', { evidence: 'A CAA record with an empty value forbids all CAs.', remediation: 'Intended for domains that never need certificates; remove it before requesting one.' }));
  if (!iodef.length) findings.push(finding('info', 'No iodef contact', { evidence: 'No iodef property.', remediation: 'Add 0 iodef "mailto:security@example.com" so CAs can report refused requests.' }));
  const known = new Set(['issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc', 'contactemail', 'contactphone']);
  for (const r of found.recs) if (!known.has(r.tag) && (r.flags & 128)) findings.push(finding('medium', `Critical unknown tag "${r.tag}"`, { evidence: `flags=${r.flags}`, remediation: 'CAs that do not understand a critical tag must refuse issuance.' }));
  if (found.name !== values.domain) findings.push(finding('info', `CAA inherited from ${found.name}`, { evidence: 'CAA records are inherited from the closest parent that has them (RFC 8659).', remediation: 'Add CAA at the subdomain only if it needs a different policy.' }));
  return makeReport({
    target: values.domain, findings, status: findings.some((f) => f.severity !== 'info') ? worst(findings) : 'pass',
    headline: `${pluralize(found.recs.length + (found.unparsed || 0), 'CAA record')} at ${found.name}: ${issue.length ? `issuance limited to ${issue.map((r) => r.value.split(';')[0].trim() || 'none').join(', ')}` : wild.length ? 'no issue property (ordinary certificates are not restricted)' : 'no issue property'}${wild.length ? `; wildcards: ${wild.map((r) => r.value.split(';')[0].trim() || 'forbidden').join(', ')}` : ''}.`,
    sections: [tableSection('CAA records', [{ key: 'name', label: 'Name', mono: true }, { key: 'flags', label: 'Flags', num: true }, { key: 'tag', label: 'Tag', mono: true }, { key: 'value', label: 'Value', mono: true }, { key: 'ttl', label: 'TTL (s)', num: true }], found.recs)],
    notes: ['CAA is checked by certificate authorities at issuance time. It does not affect certificates that already exist.'],
  });
}

/* ------------------------------------------------------------------ SPF / DMARC / DKIM / email */
async function spfChecker(values, ctx) {
  const a = await analyzeSpf(values.domain, ctx);
  if (a.error) return makeReport({ status: 'warn', target: values.domain, headline: `SPF could not be checked: ${a.error}`, unavailable: [{ what: 'SPF record', reason: a.error }], findings: [finding('medium', 'SPF lookup failed', { evidence: a.error, remediation: 'Retry later or check the domain\'s nameservers. No conclusion about the SPF record can be drawn from a failed lookup.' })] });
  const bound = a.lookupsLowerBound ? 'at least ' : '';
  return makeReport({
    target: values.domain, findings: a.findings, status: a.findings.length ? worst(a.findings) : 'pass',
    unavailable: (a.unchecked || []).map((u) => ({ what: `SPF include ${u.target}`, reason: u.reason })),
    headline: a.record ? `SPF record found: ${bound}${a.lookups} of 10 DNS lookups, ends with ${a.qualifier ? `${a.qualifier}all` : 'no all'}.` : 'No SPF record found.',
    sections: a.record ? [kvSection('SPF record', [['Record', a.record, true], ['DNS lookups', `${bound}${a.lookups} of 10`], ['Void lookups (include and redirect targets only)', a.voidLookups]]), tableSection('Mechanisms (includes expanded)', [{ key: 'depth', label: 'Level', num: true }, { key: 'domain', label: 'From', mono: true }, { key: 'qualifier', label: 'Qualifier' }, { key: 'mechanism', label: 'Mechanism', mono: true }, { key: 'lookup', label: 'Counts as lookup' }], a.rows)] : [],
    notes: ['An include that is reached from two branches is counted once per branch, as a receiver evaluating the record would. The a, mx and exists mechanisms are counted as one lookup each but not resolved, so void lookups are counted only for include and redirect targets. Macros are not expanded. Evaluation of a real message depends on the sending IP, which is not known here.'],
  });
}

async function dmarcChecker(values, ctx) {
  const a = await analyzeDmarc(values.domain, ctx);
  if (a.error) return makeReport({ status: 'warn', target: values.domain, headline: `DMARC could not be checked: ${a.error}`, unavailable: [{ what: 'DMARC record', reason: a.error }], findings: [finding('medium', 'DMARC lookup failed', { evidence: a.error, remediation: 'Retry later or check the domain\'s nameservers. A failed lookup does not show that no DMARC record exists.' })] });
  return makeReport({
    target: values.domain, findings: a.findings, status: a.findings.length ? worst(a.findings) : 'pass',
    headline: a.record ? `DMARC policy ${a.policyTag}=${a.policy || '?'}${a.inheritedFrom ? ` (inherited from ${a.inheritedFrom})` : ''}${a.tags.rua ? ', aggregate reports enabled' : ', no report address'}.` : 'No DMARC record found.',
    sections: a.record ? [kvSection('DMARC record', [['Record', a.record, true], ['Policy (p)', a.tags.p], ['Subdomain policy (sp)', a.tags.sp], ['Percentage (pct)', a.tags.pct], ['DKIM alignment (adkim)', a.tags.adkim], ['SPF alignment (aspf)', a.tags.aspf], ['Aggregate reports (rua)', a.tags.rua, true], ['Forensic reports (ruf)', a.tags.ruf, true], ['Found at', `_dmarc.${a.inheritedFrom ?? values.domain}`, true]])] : [],
    notes: ['Without a public-suffix list, the organizational domain is found by removing labels while more than two remain; for names under suffixes like co.uk the fallback lookup may not match what receivers do.', ...(a.inheritedFrom ? [`The record is inherited from ${a.inheritedFrom}: for ${values.domain} the subdomain policy sp applies when present, otherwise p.`] : [])],
  });
}

async function dkimChecker(values, ctx) {
  const typed = values.selector ? normalizeSelector(values.selector) : undefined;
  if (values.selector && !typed) throw new AppError('INVALID_INPUT', 'The selector is not valid: it must not contain empty labels.', 400, { field: 'selector' });
  const selectors = typed ? [typed] : COMMON_DKIM_SELECTORS;
  const { results, stopped } = typed ? { results: [await analyzeDkimSelector(values.domain, typed, ctx)], stopped: false } : await discoverDkim(values.domain, selectors, ctx);
  const found = results.filter((r) => r.found);
  const failed = results.filter((r) => r.unavailable);
  const findings = found.flatMap((r) => r.findings);
  const unavailable = failed.map((r) => ({ what: `DKIM selector ${r.selector}`, reason: `${r.status}${r.error ? `: ${r.error}` : ''}` }));
  if (stopped) unavailable.push({ what: 'Remaining common selectors', reason: `The upstream request limit was reached after ${results.length} of ${selectors.length} selectors.` });
  if (!found.length && typed && failed.length) findings.push(finding('medium', `DKIM lookup for ${results[0].name} failed`, { evidence: `Lookup returned ${results[0].status}.`, remediation: 'Retry. A failed lookup does not show that the selector is missing.' }));
  else if (!found.length) findings.push(finding(typed ? 'high' : 'info', typed ? `No DKIM record at ${results[0].name}` : 'No DKIM key found for common selectors', { evidence: typed ? `Lookup returned ${results[0].status}.` : `${results.length - failed.length} common selectors were checked${failed.length ? `; ${failed.length} lookup(s) failed` : ''}.`, remediation: typed ? 'Check the selector name from the DKIM-Signature header (s=) of a real message, and that the TXT record is published.' : 'Your selector may have a custom name. Enter it exactly as in the s= tag of a DKIM-Signature header.' }));
  const incomplete = !found.length && unavailable.length > 0;
  return makeReport({
    target: values.domain, findings, unavailable, status: incomplete && !findings.some((f) => ['critical', 'high', 'medium'].includes(f.severity)) ? 'warn' : findings.length ? worst(findings) : 'pass',
    headline: found.length ? `${pluralize(found.length, 'DKIM key')} found (${found.map((r) => r.selector).join(', ')}).` : incomplete ? 'No DKIM key found, but some lookups could not be completed.' : 'No DKIM key found.',
    sections: [
      ...(found.length ? [tableSection('DKIM keys', [{ key: 'selector', label: 'Selector', mono: true }, { key: 'type', label: 'Key type' }, { key: 'bits', label: 'Key size', num: true }, { key: 'flags', label: 'Flags (t)', mono: true }, { key: 'alias', label: 'Via CNAME', mono: true }], found.map((r) => ({ selector: r.selector, type: r.keyType, bits: r.bits ?? '-', flags: r.tags.t || '-', alias: r.cname || '-' })))] : []),
      ...(!typed ? [listSection('Selectors tried', results.map((r) => `${r.selector}${r.found ? ' (found)' : r.unavailable ? ` (lookup failed: ${r.status})` : ''}`))] : []),
    ],
    notes: [typed ? 'Only the selector you entered was checked.' : `${results.length} of ${selectors.length} common selector names were tried${stopped ? ' (stopped early at the request limit)' : ''}. Not finding a key does not mean none exists: selectors can have any name.`, 'This checks the published key, not whether your mail is actually signed.'],
  });
}

async function emailSecurityChecker(values, ctx) {
  const domain = values.domain;
  const mxRes = await queryDns({ name: domain, type: 'MX', fetchFn: ctx.fetchFn, signal: ctx.signal });
  const mxOk = answered(mxRes.status);
  const mx = mxRes.answers.filter((a) => a.type === 'MX');
  // A null MX (RFC 7505) parses as target "." (or an empty value): the domain states that it accepts no mail.
  const nullMx = mx.length === 1 && (mx[0].value === '' || mx[0].value === '.');
  const spf = await analyzeSpf(domain, ctx);
  const dmarc = await analyzeDmarc(domain, ctx);
  const dkim = await discoverDkim(domain, COMMON_DKIM_SELECTORS.slice(0, 12), ctx);
  const dkimFound = dkim.results.filter((r) => r.found);
  const dkimFailed = dkim.results.filter((r) => r.unavailable);
  const mailDomainNow = mxOk && mx.length > 0 && !nullMx;
  const mta = ctx.budget.remaining > 8 ? await analyzeMtaSts(domain, ctx) : null;
  const tlsrpt = ctx.budget.remaining > 2 ? await txt(`_smtp._tls.${domain}`, ctx) : null;
  const bimi = ctx.budget.remaining > 2 ? await txt(`default._bimi.${domain}`, ctx) : null;
  const findings = [];
  const unavailable = [];
  if (!mxOk) unavailable.push({ what: 'MX records', reason: failText(mxRes) });
  if (spf.error) unavailable.push({ what: 'SPF record', reason: spf.error });
  if (dmarc.error) unavailable.push({ what: 'DMARC record', reason: dmarc.error });
  for (const u of spf.unchecked || []) unavailable.push({ what: `SPF include ${u.target}`, reason: u.reason });
  if (dkimFailed.length) unavailable.push({ what: 'DKIM selector lookups', reason: `${dkimFailed.length} of ${dkim.results.length} lookups failed (${[...new Set(dkimFailed.map((r) => r.status))].join(', ')}).` });
  if (dkim.stopped) unavailable.push({ what: 'DKIM selectors', reason: `Only ${dkim.results.length} selectors were tried: upstream request limit reached.` });
  if (!mta && mailDomainNow) unavailable.push({ what: 'MTA-STS', reason: 'Skipped: upstream request limit reached.' });
  else if (mta?.error) unavailable.push({ what: 'MTA-STS', reason: mta.error });
  if (!mxOk) findings.push(finding('medium', 'MX records could not be checked', { evidence: failText(mxRes), remediation: 'Retry. Without the MX answer it is unknown whether the domain receives mail.' }));
  else if (!mx.length) findings.push(finding('info', 'No MX records', { evidence: `${domain} has no MX records.`, remediation: 'Fine if the domain does not receive mail. If it does not send mail either, publish SPF "v=spf1 -all" and DMARC p=reject.' }));
  if (spf.error) findings.push(finding('medium', 'SPF could not be checked', { evidence: spf.error, remediation: 'Retry; a failed lookup does not show that SPF is missing.' }));
  else findings.push(...spf.findings.map((f) => ({ ...f, title: `SPF: ${f.title}` })));
  if (dmarc.error) findings.push(finding('medium', 'DMARC could not be checked', { evidence: dmarc.error, remediation: 'Retry; a failed lookup does not show that DMARC is missing.' }));
  else findings.push(...dmarc.findings.map((f) => ({ ...f, title: `DMARC: ${f.title}` })));
  for (const r of dkimFound) findings.push(...r.findings);
  const mailDomain = mailDomainNow;
  if (!dkimFound.length && mailDomain && !dkimFailed.length && !dkim.stopped) findings.push(finding('info', 'DKIM not detected for common selectors', { evidence: 'Twelve common selector names were tried.', remediation: 'Use the DKIM Checker with your real selector to verify.' }));
  if (mailDomain && mta && !mta.present && !mta.error) findings.push(finding('low', 'No MTA-STS', { evidence: `No _mta-sts.${domain} TXT record.`, remediation: 'MTA-STS makes sending servers require TLS when delivering to you.' }));
  if (mta?.present && mta.policy && mta.policy.mode === 'testing') findings.push(finding('low', 'MTA-STS is in testing mode', { evidence: 'mode: testing', remediation: 'Switch to mode: enforce when reports look clean.' }));
  if (mta?.present && mta.problem) findings.push(finding('medium', 'MTA-STS policy file is not reachable', { evidence: mta.problem, remediation: 'Publish https://mta-sts.<domain>/.well-known/mta-sts.txt.' }));
  const mark = (ok, warn) => (ok ? cell('Found', 'ok') : cell(warn ? 'Missing' : 'Not found', warn ? 'err' : 'unknown'));
  const unknown = cell('Could not check', 'unknown');
  const dkimState = dkimFound.length ? mark(true) : dkimFailed.length || dkim.stopped ? unknown : mark(false);
  const spfWord = spf.error ? 'could not be checked' : spf.record ? 'found' : 'missing';
  const dmarcWord = dmarc.error ? 'could not be checked' : dmarc.record ? `${dmarc.policyTag}=${dmarc.policy}` : 'missing';
  const mtaWord = mta?.error ? 'could not be checked' : mta?.present ? 'found' : mta ? 'missing' : 'not checked';
  return makeReport({
    target: domain, findings, unavailable, status: findings.length ? worst(findings) : 'pass',
    headline: `SPF ${spfWord}, DMARC ${dmarcWord}, DKIM ${dkimFound.length ? `found (${dkimFound.map((r) => r.selector).join(', ')})` : dkimFailed.length || dkim.stopped ? 'not fully checked' : 'not detected'}, MTA-STS ${mtaWord}${nullMx ? '. The domain publishes a null MX and accepts no mail' : ''}.`,
    sections: [tableSection('Email authentication summary', [{ key: 'control', label: 'Control' }, { key: 'state', label: 'State' }, { key: 'detail', label: 'Detail', mono: true }], [
      { control: 'MX (mail servers)', state: !mxOk ? unknown : nullMx ? cell('Null MX (no mail accepted)', 'ok') : mark(mx.length, false), detail: mx.map((m) => `${m.priority} ${m.value}`).join(', ') || '-' },
      { control: 'SPF', state: spf.error ? unknown : mark(spf.record, true), detail: spf.record ? `${spf.lookupsLowerBound ? 'at least ' : ''}${spf.lookups}/10 lookups, ${spf.qualifier ? `${spf.qualifier}all` : 'no all'}` : spf.error || '-' },
      { control: 'DMARC', state: dmarc.error ? unknown : mark(dmarc.record, true), detail: dmarc.record ? `${dmarc.policyTag}=${dmarc.policy}${dmarc.tags.rua ? ' with rua' : ''}` : dmarc.error || '-' },
      { control: 'DKIM (common selectors)', state: dkimState, detail: dkimFound.map((r) => `${r.selector} (${r.bits ?? '?'} bit)`).join(', ') || '-' },
      { control: 'MTA-STS', state: mta?.error ? unknown : mark(mta?.present, false), detail: mta?.policy ? `mode ${mta.policy.mode}, max_age ${mta.policy.maxAge}` : mta?.present ? 'policy unreadable' : mta?.error || '-' },
      { control: 'TLS-RPT', state: tlsrpt && !answered(tlsrpt.status) ? unknown : mark(tlsrpt?.records.some((r) => /^v=TLSRPTv1/i.test(r)), false), detail: tlsrpt?.records.find((r) => /^v=TLSRPTv1/i.test(r)) || '-' },
      { control: 'BIMI', state: bimi && !answered(bimi.status) ? unknown : mark(bimi?.records.some((r) => /^v=BIMI1/i.test(r)), false), detail: bimi?.records.find((r) => /^v=BIMI1/i.test(r)) || '-' },
    ])],
    notes: ['DKIM is detected only for common selector names. MTA-STS policy is fetched from mta-sts.<domain>. BIMI and TLS-RPT are optional. A control that shows "Could not check" had a failed DNS lookup and says nothing about whether it exists. Findings come from the same checks as the SPF, DMARC and DKIM tools; use them for full detail.'],
  });
}

/* ------------------------------------------------------------------ Exposed files */
async function exposedFilesChecker(values, ctx) {
  if (values.confirm !== true) throw new AppError('INVALID_INPUT', 'You must confirm that you own this site or are authorized to test it.', 400, { field: 'confirm' });
  const origin = new URL(values.url).origin;
  const baseline = await http(`${origin}/checker-tools-${Math.random().toString(36).slice(2, 10)}-probe`, ctx, { followRedirects: false, readBody: { maxBytes: 512 }, headers: { range: 'bytes=0-511' } });
  if (!baseline.status) return connectionFailureReport(baseline, origin);
  const soft404 = baseline.status === 200;
  const results = [];
  let stopped = false;
  const queue = [...EXPOSED_PATHS];
  const worker = async () => {
    for (;;) {
      if (ctx.budget.remaining < 3) { stopped = queue.length > 0; return; }
      const entry = queue.shift();
      if (!entry) return;
      const t = await http(`${origin}${entry.path}`, ctx, { followRedirects: false, readBody: { maxBytes: 512 }, headers: { range: 'bytes=0-511' } });
      const matched = Boolean(t.body && t.status && [200, 206].includes(t.status) && matchSignature(entry, t.body.bytesRaw, t.contentType));
      // The response body is discarded here; only these booleans and metadata leave this function.
      results.push({ entry, status: t.status, matched, type: t.contentType, length: t.contentLength, error: t.error?.message });
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  const findings = [];
  for (const r of results.filter((x) => x.matched)) findings.push(finding(r.entry.severity, `${r.entry.title} appears to be publicly readable`, { evidence: `${origin}${r.entry.path} returned HTTP ${r.status} (${r.type || 'unknown type'}) with content matching the expected file format. The content was not stored or shown.`, remediation: r.entry.fix }));
  const ambiguous = results.filter((x) => !x.matched && [200, 206].includes(x.status) && !soft404);
  if (ambiguous.length) findings.push(finding('low', `${pluralize(ambiguous.length, 'path')} return 200 without a recognizable signature`, { evidence: ambiguous.map((r) => r.entry.path).join(', '), remediation: 'These URLs respond but the content does not look like the sensitive file. Verify manually that nothing sensitive is served.' }));
  const sorted = [...results].sort((a, b) => Number(b.matched) - Number(a.matched) || (b.status ?? 0) - (a.status ?? 0));
  const notes = ['Only a fixed list of well-known paths is requested, with a Range header limiting the read to 512 bytes. File contents are never returned, logged or stored; the tool only reports whether a known file signature was present.', 'Use this only on sites you own or are authorized to test.'];
  if (soft404) notes.push('This site answers unknown URLs with HTTP 200 (soft 404 or single-page app), so a 200 alone is not treated as exposure: only responses whose content matches the expected file format are reported.');
  if (stopped) notes.push('The check stopped early because of the per-request upstream limit; some paths were not tested.');
  return makeReport({
    target: origin, findings, status: findings.length ? worst(findings) : 'pass',
    headline: findings.some((f) => f.severity !== 'low') ? `${results.filter((r) => r.matched).length} sensitive file(s) appear publicly readable.` : `${results.length} well-known sensitive paths checked: none recognizably exposed.`,
    sections: [tableSection('Paths checked', [{ key: 'path', label: 'Path', mono: true }, { key: 'status', label: 'Status', nowrap: true }, { key: 'result', label: 'Result' }], sorted.map((r) => ({ path: r.entry.path, status: r.status ?? 'No response', result: r.matched ? cell('Signature matched: exposed', 'err') : [200, 206].includes(r.status) ? cell(soft404 ? 'Soft 404 (ignored)' : 'Responds, unrecognized', 'warn') : cell('Not exposed', 'ok') })))],
    notes,
  });
}

/* ------------------------------------------------------------------ TLS versions */
const TLS13 = { 0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256' };
async function tlsVersionChecker(values, ctx) {
  const host = values.host;
  const port = Number(values.port || 443);
  if (!ctx.connect) return makeReport({ status: 'info', target: host, headline: 'Raw TLS connections are not available in this runtime.', unavailable: [{ what: 'TLS protocol versions', reason: 'This tool needs raw socket access.' }] });
  const versions = ['TLS 1.3', 'TLS 1.2', 'TLS 1.1', 'TLS 1.0'];
  // `version` goes last: a ServerHello carries its own `version` (the negotiated one) and must never replace the row label.
  const probes = await Promise.all(versions.map(async (version) => ({ ...(await probeHandshake({ host, port, connect: ctx.connect, version, resolver: ctx.resolver, timeoutMs: 6000 })), version })));
  if (probes.every((p) => ['timeout', 'error'].includes(p.outcome))) {
    const err = probes.find((p) => p.outcome === 'error');
    return makeReport({ status: 'fail', target: `${host}:${port}`, headline: `Could not complete any TLS handshake with ${host}:${port}.`, findings: [finding('high', 'No TLS handshake possible', { evidence: err?.message || 'Every probe timed out.', remediation: 'Check that the host is reachable on this port and speaks TLS. Hosts behind Cloudflare\'s proxy cannot be reached by raw connection from this service.' })], unavailable: [{ what: 'TLS protocol versions', reason: 'No connection could be established from Cloudflare Workers (sites behind Cloudflare\'s own proxy are not reachable this way).' }] });
  }
  const verdicts = Object.fromEntries(probes.map((p) => [p.version, classifyProbe(p, p.version)]));
  const st = (v) => verdicts[v].state;
  const findings = [];
  const label = { yes: 'Supported', no: 'Not supported', unknown: 'Inconclusive' };
  if (st('TLS 1.0') === 'yes') findings.push(finding('high', 'TLS 1.0 is enabled', { evidence: `${host}:${port} completed a TLS 1.0 handshake.`, remediation: 'Disable TLS 1.0 (deprecated by RFC 8996, banned by PCI DSS). Allow only TLS 1.2 and 1.3.' }));
  if (st('TLS 1.1') === 'yes') findings.push(finding('high', 'TLS 1.1 is enabled', { evidence: `${host}:${port} completed a TLS 1.1 handshake.`, remediation: 'Disable TLS 1.1 (deprecated by RFC 8996). Allow only TLS 1.2 and 1.3.' }));
  const modern = ['TLS 1.3', 'TLS 1.2'];
  if (modern.every((v) => st(v) === 'no')) findings.push(finding('critical', 'No modern TLS version accepted', { evidence: `Both TLS 1.2 and TLS 1.3 were rejected by the server (${modern.map((v) => `${v}: ${verdicts[v].detail}`).join('; ')}).`, remediation: 'Enable TLS 1.2 and TLS 1.3.' }));
  else if (modern.every((v) => st(v) !== 'yes')) findings.push(finding('medium', 'Support for TLS 1.2 and 1.3 could not be confirmed', { evidence: modern.map((v) => `${v}: ${label[st(v)]}. ${verdicts[v].detail}`).join(' '), remediation: 'The server neither completed nor explicitly rejected these versions. Check the port, the server name (SNI) and any firewall, then retry.' }));
  else if (st('TLS 1.3') === 'no') findings.push(finding('low', 'TLS 1.3 is not supported', { evidence: `${host}:${port} rejected TLS 1.3 (${verdicts['TLS 1.3'].detail}).`, remediation: 'Enable TLS 1.3 for faster handshakes and stronger defaults.' }));
  else if (st('TLS 1.2') === 'no') findings.push(finding('low', 'TLS 1.2 is not supported', { evidence: 'Only TLS 1.3 is accepted.', remediation: 'This is secure but excludes older clients; confirm that is intended.' }));
  for (const v of versions) if (st(v) === 'unknown' && !(modern.every((m) => st(m) !== 'yes') && modern.includes(v))) findings.push(finding('info', `${v} support could not be determined`, { evidence: verdicts[v].detail, remediation: 'The server answered in a way that does not show whether this version is accepted.' }));
  const unavailable = versions.filter((v) => st(v) === 'unknown').map((v) => ({ what: `${v} support`, reason: verdicts[v].detail }));
  const cipherOf = (p) => (p.outcome === 'hello' && verdicts[p.version].state === 'yes' ? TLS13[p.cipher] || SUITES[p.cipher] || `0x${Number(p.cipher).toString(16)}` : '-');
  const group = (state) => versions.filter((v) => st(v) === state);
  return makeReport({
    target: `${host}:${port}`, findings, unavailable, status: findings.length ? worst(findings) : 'pass',
    headline: `Supported: ${group('yes').join(', ') || 'none'}${group('no').length ? `. Not supported: ${group('no').join(', ')}` : ''}${group('unknown').length ? `. Inconclusive: ${group('unknown').join(', ')}` : ''}.`,
    sections: [tableSection('Protocol versions', [{ key: 'version', label: 'Protocol', nowrap: true }, { key: 'state', label: 'Result' }, { key: 'detail', label: 'Detail' }, { key: 'cipher', label: 'Cipher chosen by server', mono: true }],
      probes.map((p) => {
        const old = p.version === 'TLS 1.0' || p.version === 'TLS 1.1';
        const state = st(p.version);
        return { version: p.version, state: state === 'yes' ? cell(old ? 'Supported (insecure)' : 'Supported', old ? 'err' : 'ok') : state === 'no' ? cell('Not supported', old ? 'ok' : 'warn') : cell('Inconclusive', 'unknown'), detail: verdicts[p.version].detail, cipher: cipherOf(p) };
      }))],
    notes: ['Each version is tested with a real handshake that offers only that version; no application data is sent. “Not supported” means the server answered with a protocol_version or handshake_failure alert or with a lower version. Any other alert, a dropped connection or a timeout is “Inconclusive”: it does not show whether the version is accepted. Cipher suites beyond the one the server picked are not enumerated.'],
  });
}

export const securityChecks = {
  'csp-checker': cspChecker,
  'http-security-headers-checker': securityHeadersChecker,
  'hsts-checker': hstsChecker,
  'cookie-security-checker': cookieSecurityChecker,
  'mixed-content-checker': mixedContentChecker,
  'dnssec-checker': dnssecChecker,
  'caa-checker': caaChecker,
  'spf-checker': spfChecker,
  'dmarc-checker': dmarcChecker,
  'dkim-checker': dkimChecker,
  'email-security-checker': emailSecurityChecker,
  'exposed-files-checker': exposedFilesChecker,
  'tls-version-checker': tlsVersionChecker,
};
export { dnssecValidator };
