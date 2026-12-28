import { mountTool } from '../shared/tool-page.js';
import { h } from '../../core/dom.js';
import { block, resultsTable } from '../../components/results-table.js';
import { DNS_TYPE_LIST } from '../../core/constants.js';
import { describeResult, priorityText, resultsText, statusBadge, ttlText, valueNode, validateName } from './shared.js';

mountTool({
  validate: (v) => (!v.types.length ? 'Select at least one record type.' : validateName(v, { allowIp: v.types.length === 1 && v.types[0] === 'PTR' })),
  request: (v) => ({ path: '/api/dns', params: { name: v.name, type: v.types.length === DNS_TYPE_LIST.length ? 'ALL' : v.types.join(','), provider: v.provider } }),
  toText: (d) => resultsText(d.results),
  render: (d) => h('div', {},
    h('p', { class: 'result-meta' }, `Queried ${d.query.name} through ${d.results[0].resolver} (${d.results[0].source}).`),
    d.results.map((r) => block(`${r.type} records`, r.answers.length
      ? resultsTable([
        { key: 'name', label: 'Name', mono: true },
        { key: 'type', label: 'Type' },
        { key: 'value', label: 'Value', mono: true, render: valueNode },
        { key: 'ttl', label: 'TTL', num: true, render: ttlText },
        { key: 'priority', label: 'Priority', num: true, render: priorityText },
      ], r.answers)
      : h('p', {}, `No ${r.type} records in the answer. ${describeResult(r)}`),
    h('span', {}, statusBadge(r.status), r.authenticated ? ' ' : '', r.authenticated ? h('span', { class: 'badge badge-success', title: 'The resolver validated DNSSEC for this answer' }, 'DNSSEC validated') : null, ` ${r.timeMs} ms`)))),
});
