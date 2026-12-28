import { mountTool } from '../shared/tool-page.js';
import { alert } from '../../components/alert.js';
import { h } from '../../core/dom.js';
import { badge, block, kvList } from '../../components/results-table.js';
import { ipVersion } from '../../core/validators.js';

mountTool({
  validate: (v) => (v.ip && !ipVersion(v.ip.replace(/^\[|\]$/g, '')) ? 'Enter a valid IPv4 or IPv6 address.' : null),
  request: (v) => ({ path: '/api/ip', params: { ip: v.ip } }),
  toText: (d) => [`IP: ${d.ip} (IPv${d.version}, ${d.public ? 'public' : 'non-public'}: ${d.classification})`,
    d.reverseDns ? `Reverse DNS: ${d.reverseDns.hostnames.join(', ') || 'none'}` : '',
    d.asn?.available ? `ASN: AS${d.asn.asn} ${d.asn.name || ''} (${d.asn.prefix})` : '',
    d.network?.available ? `Network: ${d.network.name} ${d.network.range || ''} (${d.network.organization || ''})` : '',
    d.registrationCountry ? `Registration country: ${d.registrationCountry}` : ''].filter(Boolean).join('\n'),
  render: (d) => {
    const a = d.asn;
    const n = d.network;
    return h('div', {},
      d.self ? h('p', { class: 'result-meta' }, 'Showing your own connection\'s address.') : null,
      d.note ? alert('warning', d.note) : null,
      block('Address', kvList([
        ['IP address', d.ip, 'mono'], ['Version', `IPv${d.version}`],
        ['Classification', h('span', {}, badge(d.public ? 'Public' : 'Not public', d.public ? 'ok' : 'warn'), ` ${d.classification}`)],
        ['Reverse DNS', d.reverseDns ? (d.reverseDns.hostnames.join('\n') || (d.reverseDns.error || 'No PTR record')) : undefined],
      ])),
      a ? block('ASN', a.available ? kvList([
        ['ASN', `AS${a.asn}${a.allAsns.length > 1 ? ` (also ${a.allAsns.slice(1).map((x) => `AS${x}`).join(', ')})` : ''}`],
        ['Name', a.name], ['Announced prefix', a.prefix, 'mono'], ['Registry', a.registry], ['Allocated', a.allocated], ['Source', a.source],
      ]) : h('p', {}, `Unavailable: ${a.reason}`)) : null,
      n ? block('Network (RDAP)', n.available ? kvList([
        ['Network name', n.name], ['Handle', n.handle, 'mono'], ['Type', n.type], ['Range', n.range, 'mono'], ['CIDR', n.cidr?.join(', '), 'mono'], ['Organization', n.organization], ['Country', n.country], ['Source', n.source],
      ]) : h('p', {}, `Unavailable: ${n.reason}`)) : null,
      d.registrationCountry ? block('Country', h('div', {}, kvList([['Registration country', d.registrationCountry]]), h('p', { class: 'result-meta' }, d.registrationCountryNote))) : null,
      d.requesterMetadata ? block('Your connection (Cloudflare metadata)', kvList([
        ['Country', d.requesterMetadata.country], ['Region', d.requesterMetadata.region], ['City', d.requesterMetadata.city], ['Timezone', d.requesterMetadata.timezone],
        ['ASN', d.requesterMetadata.asn ? `AS${d.requesterMetadata.asn}` : undefined], ['Organization', d.requesterMetadata.asOrganization], ['Source', d.requesterMetadata.source],
      ])) : null);
  },
});
