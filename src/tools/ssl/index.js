import { mountTool } from '../shared/tool-page.js';
import { h } from '../../core/dom.js';
import { badge, block, kvList, resultsTable } from '../../components/results-table.js';
import { formatDate } from '../../core/formatters.js';
import { normalizeHostname } from '../../core/validators.js';

const KIND = { VALID: 'ok', EXPIRING_SOON: 'warn', UNTRUSTED: 'err', SELF_SIGNED: 'err', EXPIRED: 'err', NOT_YET_VALID: 'err', HOSTNAME_MISMATCH: 'err' };

mountTool({
  validate: (v) => {
    const r = normalizeHostname(v.host, { allowIp: true });
    if (!r.ok) return r.error;
    const p = Number(v.port || 443);
    return Number.isInteger(p) && p >= 1 && p <= 65535 ? null : 'Port must be between 1 and 65535.';
  },
  request: (v) => ({ path: '/api/ssl', params: { host: v.host, port: v.port || '443' } }),
  loadingText: 'Performing a TLS handshake…',
  toText: (d) => {
    const l = d.chain[0];
    return [`Host: ${d.host}:${d.port}`, `Status: ${d.status.code} - ${d.status.text}`, `Subject: ${l.subject.text}`, `Issuer: ${l.issuer.text}`, `Valid from: ${l.notBefore}`, `Valid until: ${l.notAfter}`,
      `Days remaining: ${d.daysRemaining}`, `Hostname match: ${d.hostnameMatch}`, `SANs: ${l.subjectAltNames.map((s) => s.value).join(', ')}`, `SHA-256: ${l.sha256}`].join('\n');
  },
  render: (d) => {
    const l = d.chain[0];
    return h('div', {},
      block('Certificate status', kvList([
        ['Status', h('span', {}, badge(d.status.code.replaceAll('_', ' '), KIND[d.status.code] || ''), ` ${d.status.text}`)],
        ['Hostname validation', badge(d.hostnameMatch ? 'Matches' : 'Does not match', d.hostnameMatch ? 'ok' : 'err')],
        ['Remaining validity', d.daysRemaining >= 0 ? `${d.daysRemaining} days` : `Expired ${-d.daysRemaining} days ago`],
        ['Platform trust', d.platformTrust.evaluated ? h('span', {}, badge(d.platformTrust.trusted ? 'Trusted' : 'Not trusted', d.platformTrust.trusted ? 'ok' : 'err'), ` ${d.platformTrust.reason}`) : `Not evaluated. ${d.platformTrust.reason}`],
      ])),
      block('Leaf certificate', kvList([
        ['Subject', l.subject.text, 'mono'], ['Issuer', l.issuer.text, 'mono'], ['Valid from', formatDate(l.notBefore)], ['Valid until', formatDate(l.notAfter)],
        ['Subject alternative names', l.subjectAltNames.map((s) => s.value).join('\n')], ['Serial number', l.serialNumber, 'mono'],
        ['Public key', l.publicKey.algorithm === 'RSA' ? `RSA ${l.publicKey.bits} bit` : `${l.publicKey.algorithm}${l.publicKey.curve ? ` ${l.publicKey.curve}` : ''}`],
        ['Signature algorithm', l.signatureAlgorithm], ['SHA-256 fingerprint', l.sha256, 'mono'],
      ])),
      block(`Certificate chain (${d.chain.length})`, resultsTable([
        { key: 'position', label: 'Role' },
        { key: 'subject', label: 'Subject', mono: true, render: (c) => c.subject.text },
        { key: 'issuer', label: 'Issuer', mono: true, render: (c) => c.issuer.text },
        { key: 'notAfter', label: 'Expires', nowrap: true, render: (c) => formatDate(c.notAfter) },
        { key: 'issuedByNext', label: 'Linked to next', render: (c) => (c.issuedByNext == null ? '-' : c.issuedByNext ? badge('Issuer matches', 'ok') : badge('Name mismatch', 'warn')) },
      ], d.chain)),
      block('Handshake', kvList([['Protocol observed', d.handshake.protocol], ['Cipher suite', d.handshake.cipherSuite], ['Versions probed', d.handshake.probedVersions.join(', ')], ['Handshake time', `${d.handshake.timeMs} ms`]])),
      h('p', { class: 'result-meta' }, d.limitations));
  },
});
