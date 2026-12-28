import { mountTool } from '../shared/tool-page.js';
import { alert } from '../../components/alert.js';
import { h } from '../../core/dom.js';
import { badge, block, kvList, resultsTable } from '../../components/results-table.js';
import { formatDate, daysUntil } from '../../core/formatters.js';
import { normalizeDomain } from '../../core/validators.js';

const list = (a) => (a && a.length ? a.join('\n') : undefined);

function contactPairs(c, label) {
  if (!c) return [];
  return [[`${label} name`, c.name], [`${label} organization`, c.organization], [`${label} email`, c.email], [`${label} phone`, c.phone], [`${label} address`, c.address]];
}

function registrarView(m) {
  const pairs = [['Name', m.registrar?.name], ['IANA ID', m.registrar?.ianaId], ['URL', m.registrar?.url], ['Abuse email', m.abuse?.email], ['Abuse phone', m.abuse?.phone]];
  return pairs.some(([, v]) => v) ? kvList(pairs) : h('p', {}, 'No registrar information was published.');
}

mountTool({
  validate: (v) => { const r = normalizeDomain(v.name); return r.ok ? null : r.error; },
  request: (v) => ({ path: '/api/rdap', params: { name: v.name } }),
  loadingText: 'Contacting the registry RDAP server…',
  toText: (d) => {
    if (!d.found) return `${d.domain}: ${d.message}`;
    const m = d.merged;
    return [`Domain: ${m.domain}`, `Handle: ${m.handle || '-'}`, `Registrar: ${m.registrar?.name || '-'}`, `Registered: ${m.registration || '-'}`, `Expires: ${m.expiration || '-'}`,
      `Last changed: ${m.lastChanged || '-'}`, `Status: ${m.status.join(', ') || '-'}`, `Nameservers: ${m.nameservers.map((n) => n.name).join(', ') || '-'}`,
      `DNSSEC signed: ${m.dnssec.delegationSigned ?? 'unknown'}`, `Source: ${d.sources.registry.url}`].join('\n');
  },
  render: (d) => {
    if (!d.found) return h('div', {}, block('No registry record', h('p', {}, d.message), badge('Not found', 'warn')), h('p', { class: 'result-meta' }, `Queried: ${d.sources.registry.url}`));
    const m = d.merged;
    const days = m.expiration ? daysUntil(m.expiration) : null;
    return h('div', {},
      d.registrarError ? alert('warning', `Registrar RDAP data could not be retrieved: ${d.registrarError}. Showing registry data only.`) : null,
      block('Domain', kvList([
        ['Domain', m.domain], ['Unicode name', m.unicodeName !== m.domain ? m.unicodeName : undefined], ['Handle', m.handle, 'mono'],
        ['Status', m.status.length ? h('span', {}, m.status.map((s) => [badge(s), ' '])) : undefined],
        ['DNSSEC', m.dnssec.delegationSigned == null ? 'Not reported' : m.dnssec.delegationSigned ? `Signed (${m.dnssec.dsRecords} DS record${m.dnssec.dsRecords === 1 ? '' : 's'})` : 'Unsigned'],
      ])),
      block('Dates', kvList([
        ['Registered', m.registration && formatDate(m.registration)],
        ['Expires', m.expiration && h('span', {}, formatDate(m.expiration), ' ', days != null ? badge(days < 0 ? `expired ${-days} days ago` : `${days} days left`, days < 0 ? 'err' : days < 30 ? 'warn' : 'ok') : null)],
        ['Last changed', m.lastChanged && formatDate(m.lastChanged)],
        ['RDAP database updated', m.lastRdapUpdate && formatDate(m.lastRdapUpdate)],
      ])),
      block('Registrar', registrarView(m)),
      block('Registrant', h('div', {},
        m.registrantRedacted ? alert('warning', 'Registrant data is redacted or withheld for privacy by the registry or registrar. Values below are exactly as published.') : null,
        m.registrant && Object.values(m.registrant).some(Boolean) ? kvList(contactPairs(m.registrant, 'Registrant').map(([k, v]) => [k.replace('Registrant ', ''), v])) : h('p', {}, 'No public registrant details.'))),
      block('Nameservers', m.nameservers.length
        ? resultsTable([{ key: 'name', label: 'Nameserver', mono: true }, { key: 'ips', label: 'Glue addresses', mono: true, render: (n) => list([...n.ipv4, ...n.ipv6]) || '-' }], m.nameservers)
        : h('p', {}, 'No nameservers were published.')),
      block('Events', m.events.length ? resultsTable([{ key: 'action', label: 'Event' }, { key: 'date', label: 'Date', nowrap: true, render: (e) => formatDate(e.date) }], m.events) : h('p', {}, 'No events were published.')),
      m.notices.length ? block('Notices', h('div', {}, m.notices.map((n) => h('p', {}, h('strong', {}, n.title || 'Notice'), n.description ? `: ${n.description}` : '')))) : null,
      block('Sources', kvList([
        ['Name queried', d.queried && d.queried !== d.domain ? `${d.queried} (the registry has no record for ${d.domain}; the registrable parent was queried instead)` : undefined],
        ['IANA bootstrap', `${d.sources.bootstrap.url} (cache: ${d.sources.bootstrap.cache}${d.sources.bootstrap.publication ? `, published ${d.sources.bootstrap.publication}` : ''})`],
        [`Registry (.${d.sources.registry.tld})`, d.sources.registry.url],
        ['Registrar', d.sources.registrar?.url],
      ])));
  },
});
