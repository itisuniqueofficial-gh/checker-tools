// Helpers shared by every server-side checker handler.
import { requestChain } from '../services/http-service.js';
import { userAgentValue } from '../core/user-agents.js';
import { cell, finding, makeReport, tableSection } from '../core/report.js';
import { parseHtml } from '../engines/html-parser.js';
import { formatDuration, statusKind } from '../core/formatters.js';

/** One HTTP request through the SSRF guard using the request context (budgeted fetch, resolver, self-host protection). */
export function http(url, ctx, options = {}) {
  const { ua, ...rest } = options;
  return requestChain(url, { ...ctx.net, userAgent: userAgentValue(ua ?? ctx.values.ua), ...rest });
}

export const REDIRECT_MEANING = {
  301: 'Permanent', 302: 'Temporary (found)', 303: 'See other', 307: 'Temporary (method kept)', 308: 'Permanent (method kept)',
};

export function chainSection(chain, title = 'Request chain') {
  return tableSection(title, [
    { key: 'step', label: '#', num: true, nowrap: true }, { key: 'status', label: 'Status', nowrap: true }, { key: 'url', label: 'URL', mono: true },
    { key: 'type', label: 'Type' }, { key: 'time', label: 'Time', nowrap: true, num: true },
  ], chain.map((c, i) => ({
    step: i + 1,
    status: c.status ? cell(c.status, statusKind(c.status)) : cell('No response', 'err'),
    url: c.url,
    type: c.status ? (REDIRECT_MEANING[c.status] && c.location ? `${REDIRECT_MEANING[c.status]} redirect to ${c.location}` : c.error || 'Final response') : c.error,
    time: c.timeMs != null ? formatDuration(c.timeMs) : '-',
  })));
}

/** Report for a request that never produced an HTTP response, with the real failure category and a hint. */
export function connectionFailureReport(trace, target) {
  const e = trace.error || { category: 'ERROR', message: 'No response was received.' };
  const advice = {
    DNS: 'Check that the domain exists and that its DNS records are published (see the DNS Checker).',
    TIMEOUT: 'The server did not answer within 8 seconds. Check that it is reachable from the public internet and not blocking Cloudflare\'s network.',
    TLS: 'Check the certificate chain and TLS configuration (see the SSL Certificate Checker).',
    CONNECTION: 'The connection was refused or reset. Check that the server is running and the firewall allows the port.',
    BLOCKED: 'The URL points at an address this service refuses to contact.',
  }[e.category] || 'Check that the URL is correct and the server is reachable.';
  return makeReport({
    status: 'fail', target,
    headline: `No HTTP response from ${target}: ${e.message}`,
    findings: [finding('critical', `Request failed (${e.category})`, { evidence: e.message, remediation: advice })],
    sections: trace.chain.length ? [chainSection(trace.chain)] : [],
  });
}

const REDIRECT_ERRORS = {
  REDIRECT_LOOP: ['critical', 'Redirect loop', 'Fix the rules so the chain ends at a page that answers 200. Conflicting HTTP→HTTPS or www rules between a CDN and the origin are the usual cause.'],
  REDIRECT_LIMIT: ['high', 'Too many redirects', 'Shorten the chain so it reaches the final page in a few hops; crawlers give up after fewer redirects than browsers.'],
  INVALID_REDIRECT: ['high', 'Invalid redirect', 'Send an absolute, well-formed URL in the Location header.'],
};

/**
 * A finding for a trace that got a response but did not complete normally: the redirect chain looped, was too long or had an
 * invalid Location, or the body could not be read. Returns null for a clean trace. Tools that analyse "the final response"
 * must not report a pass on a redirect that never reached a page.
 */
export function chainErrorFinding(trace) {
  const e = trace.error;
  if (!e || !trace.status) return null;
  const known = REDIRECT_ERRORS[e.category];
  if (known) return finding(known[0], known[1], { evidence: `${e.message} Last response: HTTP ${trace.status} at ${trace.chain.at(-1)?.url}.`, remediation: known[2] });
  return finding('medium', `The response body could not be read (${e.category})`, { evidence: e.message, remediation: 'The server sent headers but the body stalled or the connection broke. Check the server and try again.' });
}

/** True when the chain stopped on a redirect instead of a final page (loop, limit, invalid Location). */
export const isRedirectFailure = (trace) => Boolean(trace.error && trace.status && REDIRECT_ERRORS[trace.error.category]);

/** Report for a URL whose redirect chain never reached a final page, so there is nothing else to analyse. */
export function redirectFailureReport(trace, target) {
  const f = chainErrorFinding(trace);
  return makeReport({
    status: 'fail', target,
    headline: `${target} did not reach a final page: ${trace.error.message}`,
    findings: [f],
    sections: [chainSection(trace.chain)],
    notes: ['Open the Redirect Checker for the full chain.'],
  });
}

export const hostOf = (url) => new URL(url).hostname;
export const originOf = (url) => new URL(url).origin;
export const pluralize = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const trimTo = (s, n = 200) => (s && s.length > n ? `${s.slice(0, n)}…` : s);


/** Fetch a page (following redirects) and parse it when the response is HTML. `page` is null for non-HTML or failed requests. */
export async function loadPage(url, ctx, { ua, maxBytes = 500000, soft = false } = {}) {
  const trace = await http(url, ctx, { ua, readBody: { maxBytes }, soft });
  const type = (trace.contentType || '').toLowerCase();
  const isHtml = Boolean(trace.body) && (/html|xml/.test(type) || /^\s*<(!doctype|html)/i.test(trace.body.text.slice(0, 200)));
  return { trace, html: trace.body?.text ?? '', isHtml, page: isHtml ? parseHtml(trace.body.text) : null, finalUrl: trace.finalUrl };
}

/** Standard reports for "the target did not return an HTML page". */
export function notHtmlReport(loaded, target) {
  const { trace } = loaded;
  if (!trace.status) return connectionFailureReport(trace, target);
  return makeReport({
    status: 'warn', target,
    headline: trace.status >= 400 ? `${target} answered HTTP ${trace.status}, so there is no page to analyze.` : `${target} did not return an HTML document (${trace.contentType || 'no content type'}).`,
    findings: [finding(trace.status >= 400 ? 'high' : 'medium', trace.status >= 400 ? `Page returned HTTP ${trace.status}` : 'Response is not HTML', { evidence: `Final URL ${trace.finalUrl} returned ${trace.status} ${trace.contentType || ''}`.trim(), remediation: 'Provide a URL that returns an HTML document with a 200 status.' })],
    sections: [chainSection(trace.chain)],
  });
}

/** Cost of one probe without redirects: an A and an AAAA lookup (cached per isolate after the first use of a host) and the request. */
const PROBE_COST = 3;

/**
 * Probe many URLs with a small concurrency. Each probe reserves its worst-case cost from the request budget before it starts,
 * so concurrent workers can never overspend; when the budget cannot cover another probe, the remaining items are returned in
 * `skipped` (not checked, never "unreachable"). URLs come from page content, so a blocked or invalid URL is a per-item result.
 * HEAD is retried as GET when a server refuses HEAD.
 * @returns {{results: object[], skipped: object[], stoppedForBudget: boolean}}
 */
export async function probeMany(items, ctx, { ua, concurrency = 3, wantType = false } = {}) {
  const results = [];
  const queue = [...items];
  const skipped = [];
  let stoppedForBudget = false;
  const attempt = async (url, method) => {
    if (!ctx.budget.reserve(PROBE_COST)) return null;
    try {
      return await http(url, ctx, { ua, method, followRedirects: false, soft: true });
    } finally {
      ctx.budget.release(PROBE_COST);
    }
  };
  const worker = async () => {
    for (;;) {
      const item = queue.shift();
      if (!item) return;
      let t;
      try {
        t = await attempt(item.url, 'HEAD');
        if (t?.status && [400, 403, 405, 501].includes(t.status)) t = (await attempt(item.url, 'GET')) ?? t;
      } catch (err) {
        if (err?.code !== 'SUBREQUEST_BUDGET') throw err;
        t = null;
      }
      if (!t) {
        stoppedForBudget = true;
        skipped.push(item, ...queue.splice(0));
        return;
      }
      results.push({ ...item, status: t.status, error: t.error?.message, category: t.error?.category, location: t.chain.at(-1)?.location, timeMs: t.responseTimeMs, ...(wantType ? { contentType: t.contentType } : {}) });
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  // Keep the caller's order so "Start at link" continues from the first unchecked item.
  const order = new Map(items.map((it, i) => [it, i]));
  skipped.sort((a, b) => order.get(a) - order.get(b));
  return { results, skipped, stoppedForBudget };
}
