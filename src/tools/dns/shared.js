// Rendering helpers shared by every DNS-based tool.
import { h } from '../../core/dom.js';
import { badge } from '../../components/results-table.js';
import { formatTtl } from '../../core/formatters.js';
import { ipVersion, normalizeHostname } from '../../core/validators.js';

export const statusKind = (s) => (s === 'NOERROR' ? 'ok' : s === 'NXDOMAIN' ? 'warn' : 'err');

export const statusHelp = {
  NOERROR: 'Query succeeded.',
  NXDOMAIN: 'The name does not exist.',
  SERVFAIL: 'The resolver could not get a valid answer (server failure or DNSSEC validation failure).',
  REFUSED: 'The resolver refused the query.',
  TIMEOUT: 'The resolver did not answer in time.',
  ERROR: 'The resolver could not be reached or returned an unusable reply.',
};

export const statusBadge = (s) => badge(s, statusKind(s));

export function validateName(values, { allowIp = false } = {}) {
  const raw = values.name || '';
  if (allowIp && ipVersion(raw)) return null;
  const v = normalizeHostname(raw);
  return v.ok ? null : v.error;
}

export function describeResult(r) {
  if (r.status === 'NOERROR' || r.status === 'NXDOMAIN') return statusHelp[r.status];
  return r.error || statusHelp[r.status] || r.status;
}

/** Flatten per-type results into display rows. */
export function recordRows(results) {
  return results.flatMap((r) => r.answers.filter((a) => a.type === r.type || a.type === 'CNAME').map((a) => ({ ...a, queryType: r.type, resolver: r.resolver })));
}

export const priorityText = (a) => (a.priority != null ? String(a.priority) : '-');
export const valueNode = (a) => {
  if (a.soa) return h('span', {}, `${a.soa.mname} ${a.soa.rname}`, h('br'), `serial ${a.soa.serial}, refresh ${a.soa.refresh}, retry ${a.soa.retry}, expire ${a.soa.expire}, minimum ${a.soa.minimum}`);
  if (a.type === 'SRV') return `${a.value} (port ${a.port}, weight ${a.weight})`;
  return a.value;
};
export const ttlText = (a) => formatTtl(a.ttl);

export function resultsText(results) {
  const lines = [];
  for (const r of results) {
    lines.push(`# ${r.type} ${r.name} via ${r.resolver} [${r.status}]${r.error ? ` ${r.error}` : ''}`);
    for (const a of r.answers) lines.push(`${a.name}\t${a.ttl}\t${a.type}\t${a.priority != null ? `${a.priority} ` : ''}${a.value}`);
  }
  return lines.join('\n');
}
