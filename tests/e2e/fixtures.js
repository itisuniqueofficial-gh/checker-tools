// Deterministic long-content fixtures (tests only): long URLs, hashes, JSON and a wide table in the shared report format.
export const LONG_URL = `https://${'very-long-subdomain-name.'.repeat(4)}example.com/${'path/segment-without-breaks-'.repeat(6)}?query=${'x'.repeat(120)}`;
export const HASH = 'a3f5c9d1e7b2'.repeat(11);
const JSON_TEXT = JSON.stringify({ deeply: { nested: { array: Array.from({ length: 6 }, (_, i) => ({ id: i, url: LONG_URL, hash: HASH })) } } }, null, 2);

export const LONG_REPORT = {
  ok: true, tool: 'fixture', status: 'warn', target: LONG_URL, checkedAt: new Date().toISOString(), durationMs: 1234, vantage: 'Cloudflare TEST', subrequests: 3,
  headline: `Fixture result for overflow testing with a long target ${LONG_URL}`,
  findings: [
    { severity: 'high', title: `A finding whose title contains an unbreakable token ${HASH}`, evidence: `Header: content-security-policy: default-src 'self' ${LONG_URL} ${LONG_URL}`, remediation: `Change ${LONG_URL} to something shorter.` },
    { severity: 'info', title: 'Second finding', evidence: HASH },
  ],
  sections: [
    { type: 'kv', title: 'Key values', rows: [['Final URL', LONG_URL, true], ['SHA-512', HASH, true], ['TXT record', `v=spf1 ${'include:_spf.very-long-provider-name.example '.repeat(8)}-all`, true]] },
    { type: 'table', title: 'Wide table', columns: ['#', 'Status', 'URL', 'Header value', 'Record', 'Time'].map((label, i) => ({ key: `c${i}`, label, mono: i > 1 })), rows: Array.from({ length: 4 }, (_, r) => ({ c0: r + 1, c1: { text: '301', kind: 'warn' }, c2: LONG_URL, c3: `max-age=31536000; includeSubDomains; preload; ${HASH}`, c4: `${HASH}.ip6.arpa`, c5: '12 ms' })) },
    { type: 'list', title: 'List', items: [LONG_URL, HASH] },
    { type: 'code', title: 'JSON', text: JSON_TEXT },
    { type: 'text', title: 'Text', text: `${HASH}${HASH}` },
    { type: 'serp', title: 'Preview', url: LONG_URL, title_text: HASH, description: LONG_URL },
  ],
  providers: [{ name: 'Fixture provider', status: 'ok', note: LONG_URL }],
  unavailable: [{ what: 'Something', reason: LONG_URL }],
  notes: [`Note with ${LONG_URL}`],
};

