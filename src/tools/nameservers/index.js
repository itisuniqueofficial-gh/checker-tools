import { mountTool } from '../shared/tool-page.js';
import { alert } from '../../components/alert.js';
import { h } from '../../core/dom.js';
import { badge, block, kvList, resultsTable } from '../../components/results-table.js';
import { describeResult, statusBadge, validateName } from '../dns/shared.js';
import { formatTtl } from '../../core/formatters.js';

const ips = (list) => (list.length ? list.map((x) => x.ip).join('\n') : '-');

mountTool({
  validate: (v) => validateName(v),
  request: (v) => ({ path: '/api/nameservers', params: { name: v.name, provider: v.provider } }),
  toText: (d) => [
    `Nameservers for ${d.name} via ${d.resolver} [${d.status}]`,
    ...d.servers.map((s) => `${s.host}\t${s.ipv4.map((x) => x.ip).join(',')}\t${s.ipv6.map((x) => x.ip).join(',')}`),
    d.delegation.available ? `Registry delegation: ${d.delegation.nameservers.join(', ')} (${d.delegation.consistent ? 'matches DNS' : 'differs from DNS'})` : `Registry delegation unavailable: ${d.delegation.reason}`,
  ].join('\n'),
  render: (d) => {
    const del = d.delegation;
    return h('div', {},
      d.note ? alert('warning', d.note) : null,
      d.status !== 'NOERROR' ? alert('warning', `${d.status}: ${describeResult(d)}`) : null,
      block('Authoritative nameservers (from DNS)', d.servers.length
        ? resultsTable([
          { key: 'host', label: 'Nameserver', mono: true },
          { key: 'ipv4', label: 'IPv4', mono: true, render: (s) => ips(s.ipv4) },
          { key: 'ipv6', label: 'IPv6', mono: true, render: (s) => ips(s.ipv6) },
          { key: 'ttl', label: 'NS TTL', num: true, render: (s) => formatTtl(s.ttl) },
          { key: 'status', label: 'Address lookup', render: (s) => statusBadge(s.status) },
        ], d.servers)
        : h('p', {}, 'No NS records were returned for this name.'),
      h('span', {}, statusBadge(d.status), ` via ${d.resolver}`)),
      d.soa ? block('SOA', kvList([
        ['Primary nameserver', d.soa.mname, 'mono'], ['Responsible mailbox', d.soa.rname, 'mono'], ['Serial', String(d.soa.serial)],
        ['Refresh / Retry', `${d.soa.refresh}s / ${d.soa.retry}s`], ['Expire', `${d.soa.expire}s`], ['Negative TTL', `${d.soa.minimum}s`],
        ['Source', d.soa.fromAuthoritySection ? 'Authority section of the reply' : 'Answer section'],
      ])) : null,
      block('Registry delegation (RDAP)', del.available
        ? h('div', {}, kvList([
          ['Nameservers at registry', del.nameservers.join('\n')],
          ['Comparison', del.consistent ? badge('Matches DNS', 'ok') : badge('Differs from DNS', 'warn')],
          ['Only in registry', del.onlyInRegistry?.join(', ')],
          ['Only in DNS', del.onlyInDns?.join(', ')],
          ['DNSSEC delegation signed', del.dnssec?.delegationSigned == null ? undefined : String(del.dnssec.delegationSigned)],
          ['Source', del.source],
        ]), h('p', { class: 'result-meta' }, 'Differences can appear briefly after a change because resolvers cache NS records.'))
        : h('p', {}, `Unavailable: ${del.reason}`)));
  },
});
