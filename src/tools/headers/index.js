import { mountTool } from '../shared/tool-page.js';
import { h } from '../../core/dom.js';
import { badge, block, kvList, resultsTable } from '../../components/results-table.js';
import { formatDuration, httpStatusText, statusKind } from '../../core/formatters.js';
import { validateHttpUrl } from '../../core/validators.js';
import { SECURITY_HEADERS, CACHE_HEADERS, CORS_HEADERS_PREFIX } from '../../core/constants.js';
import { chainTable, errorNote } from '../status/shared.js';

const rows = (pairs) => pairs.map(([name, value]) => ({ name, value }));
const cols = [{ key: 'name', label: 'Header', mono: true }, { key: 'value', label: 'Value', mono: true }];

mountTool({
  validate: (v) => { const r = validateHttpUrl(v.url); return r.ok ? null : r.error; },
  request: (v) => ({ path: '/api/headers', params: { url: v.url, method: v.method } }),
  loadingText: 'Requesting the URL from Cloudflare…',
  toText: (d) => [`${d.method} ${d.requestedUrl} -> ${d.status ?? 'no response'} ${d.finalUrl ?? ''}`, ...d.headers.map(([k, v]) => `${k}: ${v}`)].join('\n'),
  render: (d) => {
    const hs = d.headers;
    const lower = new Map();
    for (const [k, v] of hs) lower.set(k, [...(lower.get(k) || []), v]);
    const security = SECURITY_HEADERS.map((n) => [n, lower.has(n) ? lower.get(n).join('\n') : null]);
    const present = security.filter(([, v]) => v).length;
    const cache = CACHE_HEADERS.filter((n) => lower.has(n)).map((n) => [n, lower.get(n).join('\n')]);
    const cors = hs.filter(([k]) => k.startsWith(CORS_HEADERS_PREFIX));
    return h('div', {},
      errorNote(d),
      block('Response', kvList([
        ['Status', d.status ? h('span', {}, badge(`${d.status} ${httpStatusText(d.status, d.statusText)}`, statusKind(d.status))) : undefined],
        ['Response time', d.responseTimeMs != null ? formatDuration(d.responseTimeMs) : undefined],
        ['Final URL', d.finalUrl, 'mono'], ['Content type', d.contentType], ['Content length', d.contentLength != null ? `${d.contentLength} bytes` : undefined],
        ['Server', lower.get('server')?.join(', ') || (d.status ? 'Not exposed' : undefined)],
        ['Powered by', lower.get('x-powered-by')?.join(', ')],
      ])),
      d.chain.length > 1 ? block(`Redirects (${d.redirectCount})`, chainTable(d.chain)) : null,
      d.headers.length ? h('div', {},
        block(`Security headers (${present} of ${SECURITY_HEADERS.length} present)`, resultsTable(
          [{ key: 'name', label: 'Header', mono: true }, { key: 'state', label: 'State', render: (r) => badge(r.value ? 'Present' : 'Not present', r.value ? 'ok' : '') }, { key: 'value', label: 'Value', mono: true, render: (r) => r.value || '-' }],
          security.map(([name, value]) => ({ name, value })))),
        block('Cache headers', cache.length ? resultsTable(cols, rows(cache)) : h('p', {}, 'No cache-related headers were sent.')),
        block('CORS headers', cors.length ? resultsTable(cols, rows(cors)) : h('p', {}, 'No Access-Control-* headers were sent for this request. CORS headers are often sent only when a request includes an Origin header.')),
        block(`All headers (${hs.length})`, resultsTable(cols, rows(hs)))) : null,
      h('p', { class: 'result-meta' }, d.note));
  },
});
