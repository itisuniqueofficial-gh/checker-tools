import { mountTool } from '../shared/tool-page.js';
import { h } from '../../core/dom.js';
import { badge, block, kvList } from '../../components/results-table.js';
import { formatDuration, httpStatusText, statusKind } from '../../core/formatters.js';
import { validateHttpUrl } from '../../core/validators.js';
import { chainTable, errorNote } from './shared.js';

const verdict = (d) => {
  if (d.error && !d.status) return badge('Unreachable', 'err');
  if (d.status >= 200 && d.status < 300) return badge('Available', 'ok');
  if (d.status >= 300 && d.status < 400) return badge('Redirect (not followed to a final page)', 'warn');
  return badge('HTTP error response', 'err');
};

mountTool({
  validate: (v) => { const r = validateHttpUrl(v.url); return r.ok ? null : r.error; },
  request: (v) => ({ path: '/api/status', params: { url: v.url } }),
  loadingText: 'Requesting the URL from Cloudflare…',
  toText: (d) => [`URL: ${d.requestedUrl}`, `Status: ${d.status ?? 'no response'} ${d.status ? httpStatusText(d.status, d.statusText) : ''}`, `Final URL: ${d.finalUrl ?? '-'}`,
    `Redirects: ${d.redirectCount}`, `Time: ${d.responseTimeMs ?? '-'} ms`, `Content type: ${d.contentType ?? '-'}`, d.error ? `Error: ${d.error.category} ${d.error.message}` : '',
    ...d.chain.map((c, i) => `${i + 1}. ${c.status ?? 'ERR'} ${c.url}${c.location ? ` -> ${c.location}` : ''}`)].filter(Boolean).join('\n'),
  render: (d) => h('div', {},
    errorNote(d),
    block('Summary', kvList([
      ['Result', verdict(d)],
      ['HTTP status', d.status ? h('span', {}, badge(String(d.status), statusKind(d.status)), ` ${httpStatusText(d.status, d.statusText)}`) : undefined],
      ['Response time', d.responseTimeMs != null ? formatDuration(d.responseTimeMs) : undefined],
      ['Total time (all hops)', formatDuration(d.totalTimeMs)],
      ['Final URL', d.finalUrl, 'mono'], ['Redirect count', String(d.redirectCount)], ['Content type', d.contentType],
    ])),
    block(d.chain.length > 1 ? 'Redirect chain' : 'Request', chainTable(d.chain)),
    h('p', { class: 'result-meta' }, d.note)),
});
