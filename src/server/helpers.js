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

export const hostOf = (url) => new URL(url).hostname;
export const originOf = (url) => new URL(url).origin;
export const pluralize = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const trimTo = (s, n = 200) => (s && s.length > n ? `${s.slice(0, n)}…` : s);


/** Fetch a page (following redirects) and parse it when the response is HTML. `page` is null for non-HTML or failed requests. */
export async function loadPage(url, ctx, { ua, maxBytes = 500000 } = {}) {
  const trace = await http(url, ctx, { ua, readBody: { maxBytes } });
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

/**
 * Probe many URLs with a small concurrency, spending the request budget carefully: each probe can cost up to three subrequests
 * (two DNS lookups and the request), so probing stops cleanly when fewer than four remain. HEAD is retried as GET when a server
 * refuses HEAD. Items beyond what the budget allows are returned in `skipped`.
 * @returns {{results: object[], skipped: object[], stoppedForBudget: boolean}}
 */
export async function probeMany(items, ctx, { ua, concurrency = 3, wantType = false } = {}) {
  const results = [];
  const queue = [...items];
  let stoppedForBudget = false;
  const worker = async () => {
    for (;;) {
      if (ctx.budget.remaining < 4) { stoppedForBudget = queue.length > 0; return; }
      const item = queue.shift();
      if (!item) return;
      let t = await http(item.url, ctx, { ua, method: 'HEAD', followRedirects: false });
      if (t.status && [400, 403, 405, 501].includes(t.status) && ctx.budget.remaining >= 4) t = await http(item.url, ctx, { ua, method: 'GET', followRedirects: false });
      results.push({ ...item, status: t.status, error: t.error?.message, category: t.error?.category, location: t.chain.at(-1)?.location, timeMs: t.responseTimeMs, ...(wantType ? { contentType: t.contentType } : {}) });
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  return { results, skipped: queue, stoppedForBudget };
}
