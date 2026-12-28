import { mountTool } from '../shared/tool-page.js';
import { alert } from '../../components/alert.js';
import { h } from '../../core/dom.js';
import { badge, block, resultsTable } from '../../components/results-table.js';
import { statusBadge, validateName } from '../dns/shared.js';
import { formatTtl } from '../../core/formatters.js';

const valuesOf = (r, type) => r.answers.filter((a) => a.type === type).map((a) => (a.priority != null ? `${a.priority} ${a.value}` : a.value));

mountTool({
  validate: (v) => validateName(v),
  request: (v) => ({ path: '/api/propagation', params: { name: v.name, type: v.type } }),
  loadingText: 'Querying five resolvers…',
  toText: (d) => [`${d.type} ${d.name}`, ...d.rows.map((r) => `${r.resolver}\t${r.status}\t${r.comparison}\t${valuesOf(r, d.type).join(', ')}`)].join('\n'),
  render: (d) => {
    const s = d.summary;
    const verdict = !s.answered ? badge('No resolver answered', 'err') : s.answered === 1 ? badge('Only one resolver answered: nothing to compare', 'warn') : s.consistent ? badge('All answering resolvers agree', 'ok') : badge(`${s.distinctAnswerSets} different answer sets`, 'warn');
    return h('div', {},
      alert('warning', d.disclaimer),
      block(`${d.type} answers for ${d.name}`, resultsTable([
        { key: 'resolver', label: 'Resolver' },
        { key: 'status', label: 'Status', render: (r) => statusBadge(r.status) },
        { key: 'values', label: 'Returned values', mono: true, render: (r) => (valuesOf(r, d.type).join('\n') || (r.error ? r.error : 'No records')) },
        { key: 'ttl', label: 'TTL', num: true, render: (r) => { const a = r.answers.find((x) => x.type === d.type); return a ? formatTtl(a.ttl) : '-'; } },
        { key: 'comparison', label: 'Comparison', render: (r) => badge(r.comparison === 'match' ? 'Matches majority' : r.comparison === 'differs' ? 'Differs' : 'Unavailable', r.comparison === 'match' ? 'ok' : r.comparison === 'differs' ? 'warn' : 'err') },
        { key: 'timeMs', label: 'Time', num: true, render: (r) => `${r.timeMs} ms` },
      ], d.rows), verdict),
      h('p', { class: 'result-meta' }, `${s.answered} of ${s.queried} resolvers answered. Resolver locations are not verified and are not shown.`));
  },
});
