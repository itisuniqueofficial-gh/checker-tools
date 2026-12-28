// IP reputation sources: DNS blocklists queried over DNS-over-HTTPS, the Tor exit list, blocklist.de and (when configured) AbuseIPDB.
// "Not listed" only ever means "not listed by these sources"; unavailable sources are reported, never counted as clean.
import { queryDns, reverseName } from '../services/dns-service.js';
import { fetchJson, fetchText, providerEntry, requireSecret } from './provider.js';

export const DNSBLS = [
  { zone: 'bl.spamcop.net', name: 'SpamCop', url: 'https://www.spamcop.net/bl.shtml', about: 'IPs that sent mail reported as spam.' },
  { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT Level 1', url: 'https://www.uceprotect.net/', about: 'Individual IPs seen sending spam.' },
  { zone: 'psbl.surriel.com', name: 'Passive Spam Block List', url: 'https://psbl.org/', about: 'IPs that sent spam to spam traps.' },
  { zone: 'all.s5h.net', name: 'S5H', url: 'https://www.usenix.org.uk/content/rbl.html', about: 'IPs seen sending spam or abusive traffic.' },
];

export async function checkDnsbls(ip, ctx) {
  const rev = reverseName(ip).replace('.in-addr.arpa', '');
  const out = [];
  for (const bl of DNSBLS) {
    if (ctx.budget.remaining < 6) { out.push({ ...bl, state: 'skipped', note: 'Upstream request limit reached.' }); continue; }
    const r = await queryDns({ name: `${rev}.${bl.zone}`, type: 'A', fetchFn: ctx.fetchFn, signal: ctx.signal });
    const answers = r.answers.filter((a) => a.type === 'A').map((a) => a.value);
    // 127.255.255.x are error/refusal codes used by lists that reject public resolvers; they are not listings.
    if (answers.some((a) => a.startsWith('127.255.255.'))) out.push({ ...bl, state: 'unavailable', note: `The list refused the query from a public resolver (${answers[0]}).` });
    else if (answers.some((a) => a.startsWith('127.'))) out.push({ ...bl, state: 'listed', note: `Return code ${answers.filter((a) => a.startsWith('127.')).join(', ')}` });
    else if (r.status === 'NXDOMAIN' || (r.status === 'NOERROR' && !answers.length)) out.push({ ...bl, state: 'clear' });
    else out.push({ ...bl, state: 'unavailable', note: r.error || `DNS status ${r.status}` });
  }
  return out;
}

export async function torExitCheck(ip, ctx) {
  const entry = providerEntry('Tor Project exit list', 'https://check.torproject.org/torbulkexitlist');
  const r = await fetchText(ctx, 'https://check.torproject.org/torbulkexitlist', { maxBytes: 400_000 });
  if (!r.ok) return { ok: false, error: r.error, provider: { ...entry, status: 'unavailable', note: r.error } };
  const set = new Set(r.text.split('\n').map((s) => s.trim()).filter(Boolean));
  return { ok: true, listed: set.has(ip), count: set.size, provider: { ...entry, status: 'ok' } };
}

export async function blocklistDe(ip, ctx) {
  const entry = providerEntry('blocklist.de', 'https://www.blocklist.de/');
  const r = await fetchText(ctx, `https://api.blocklist.de/api.php?ip=${encodeURIComponent(ip)}&start=1`);
  if (!r.ok) return { ok: false, error: r.error, provider: { ...entry, status: 'unavailable', note: r.error } };
  const attacks = /attacks:\s*(\d+)/i.exec(r.text);
  const reports = /reports:\s*(\d+)/i.exec(r.text);
  if (!attacks) return { ok: false, error: 'Unexpected response format.', provider: { ...entry, status: 'unavailable', note: 'Unexpected response format.' } };
  return { ok: true, attacks: Number(attacks[1]), reports: Number(reports?.[1] ?? 0), provider: { ...entry, status: 'ok' } };
}

/** AbuseIPDB needs an API key (secret ABUSEIPDB_API_KEY). Throws PROVIDER_NOT_CONFIGURED when it is missing. */
export async function abuseIpdb(ip, ctx) {
  const key = requireSecret(ctx.env, 'ABUSEIPDB_API_KEY', 'AbuseIPDB');
  const entry = providerEntry('AbuseIPDB', 'https://www.abuseipdb.com/');
  const r = await fetchJson(ctx, `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, { headers: { Key: key } });
  if (!r.ok) return { ok: false, error: r.error, provider: { ...entry, status: r.rateLimited ? 'rate limited' : 'unavailable', note: r.error } };
  const d = r.data?.data || {};
  return { ok: true, score: d.abuseConfidenceScore, reports: d.totalReports, lastReported: d.lastReportedAt, isp: d.isp, usageType: d.usageType, isTor: d.isTor, provider: { ...entry, status: 'ok' } };
}
