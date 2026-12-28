import { mountTool } from '../shared/tool-page.js';
import { h } from '../../core/dom.js';
import { block, resultsTable } from '../../components/results-table.js';
import { priorityText, recordRows, resultsText, statusBadge, ttlText, valueNode, validateName, describeResult } from '../dns/shared.js';

mountTool({
  validate: (v) => validateName(v),
  request: (v) => ({ path: '/api/dns', params: { name: v.name, type: v.type, provider: v.provider } }),
  toText: (d) => resultsText(d.results),
  render: (d) => {
    const rows = recordRows(d.results);
    const empty = d.results.filter((r) => !r.answers.length && (r.status === 'NOERROR' || r.status === 'NXDOMAIN'));
    const failed = d.results.filter((r) => !['NOERROR', 'NXDOMAIN'].includes(r.status));
    return h('div', {},
      h('p', { class: 'result-meta' }, `Resolver: ${d.results[0].resolver}. ${rows.length} record(s) across ${d.results.length} type(s) queried.`),
      block('Records', rows.length
        ? resultsTable([
          { key: 'type', label: 'Type' },
          { key: 'name', label: 'Hostname', mono: true },
          { key: 'value', label: 'Value', mono: true, render: valueNode },
          { key: 'ttl', label: 'TTL', num: true, render: ttlText },
          { key: 'priority', label: 'Priority', num: true, render: priorityText },
          { key: 'status', label: 'Status', render: (r) => statusBadge(d.results.find((x) => x.type === r.queryType).status) },
        ], rows)
        : h('p', {}, 'No records were returned for the selected type(s).')),
      empty.length ? block('Queried with no records', h('p', {}, empty.map((r) => `${r.type} (${r.status})`).join(', '))) : null,
      failed.length ? block('Failed queries', resultsTable([
        { key: 'type', label: 'Type' },
        { key: 'status', label: 'Status', render: (r) => h('span', {}, statusBadge(r.status)) },
        { key: 'error', label: 'Detail', render: describeResult },
      ], failed)) : null);
  },
});
