import { alert } from '../../components/alert.js';
import { h } from '../../core/dom.js';
import { badge, resultsTable } from '../../components/results-table.js';
import { formatDuration, httpStatusText, statusKind } from '../../core/formatters.js';

export const chainTable = (chain) => resultsTable([
  { key: 'url', label: 'URL', mono: true },
  { key: 'status', label: 'Status', render: (c) => (c.status ? badge(`${c.status} ${httpStatusText(c.status, c.statusText)}`, statusKind(c.status)) : badge('No response', 'err')) },
  { key: 'timeMs', label: 'Time', num: true, render: (c) => (c.timeMs != null ? formatDuration(c.timeMs) : '-') },
  { key: 'location', label: 'Redirects to', mono: true, render: (c) => c.location || c.error || '-' },
], chain);

const CATEGORY = {
  DNS: 'DNS failure', CONNECTION: 'Connection failure', TIMEOUT: 'Timeout', TLS: 'TLS / certificate error', BLOCKED: 'Blocked by safety policy',
  REDIRECT_LIMIT: 'Too many redirects', REDIRECT_LOOP: 'Redirect loop', INVALID_REDIRECT: 'Invalid redirect', UNKNOWN: 'Unclassified error',
};

export function errorNote(d) {
  if (!d.error) return null;
  return alert('warning', h('strong', {}, `${CATEGORY[d.error.category] || d.error.category}: `), d.error.message, d.error.hop > 0 ? ` (at redirect hop ${d.error.hop})` : '');
}
