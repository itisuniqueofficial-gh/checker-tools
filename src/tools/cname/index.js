import { mountTool } from '../shared/tool-page.js';
import { alert } from '../../components/alert.js';
import { h } from '../../core/dom.js';
import { block, kvList, resultsTable } from '../../components/results-table.js';
import { statusBadge, validateName } from '../dns/shared.js';
import { formatTtl } from '../../core/formatters.js';

mountTool({
  validate: (v) => validateName(v),
  request: (v) => ({ path: '/api/cname', params: { name: v.name, provider: v.provider } }),
  toText: (d) => [
    `CNAME chain for ${d.name} via ${d.resolver}`,
    ...d.chain.map((c, i) => `${i + 1}. ${c.name} -> ${c.target} (TTL ${c.ttl})`),
    `Final name: ${d.final}`,
    ...d.addresses.map((a) => `${a.type} ${a.ip} (TTL ${a.ttl})`),
    d.error ? `Error: ${d.error}` : '',
  ].filter(Boolean).join('\n'),
  render: (d) => h('div', {},
    d.loop ? alert('warning', 'A CNAME loop was detected; the chain never resolves.') : null,
    d.truncated ? alert('warning', 'The chain was cut off at 10 hops.') : null,
    d.error ? alert('warning', d.error) : null,
    block('CNAME chain', d.chain.length
      ? resultsTable([
        { key: 'name', label: 'Name', mono: true },
        { key: 'target', label: 'Target', mono: true },
        { key: 'ttl', label: 'TTL', num: true, render: (c) => formatTtl(c.ttl) },
        { key: 'status', label: 'Status', render: (c) => statusBadge(c.status) },
      ], d.chain)
      : h('p', {}, `${d.name} has no CNAME record. It resolves directly (or does not exist).`)),
    block('Resolution of final name', h('div', {}, kvList([['Final name', d.final, 'mono'], ['Resolver', d.resolver], ['Status', statusBadge(d.finalStatus)]]),
      d.addresses.length ? resultsTable([
        { key: 'type', label: 'Type' }, { key: 'ip', label: 'Address', mono: true }, { key: 'ttl', label: 'TTL', num: true, render: (a) => formatTtl(a.ttl) },
      ], d.addresses) : h('p', {}, 'No A or AAAA records were returned.')))),
});
