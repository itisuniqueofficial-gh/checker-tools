// HackerTarget reverse IP lookup: domains observed on the same IP address (free tier, rate limited, incomplete by nature).
import { fetchText, providerEntry } from './provider.js';

const ENTRY = providerEntry('HackerTarget reverse IP', 'https://hackertarget.com/reverse-ip-lookup/');

export async function reverseIp(target, ctx) {
  const r = await fetchText(ctx, `https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(target)}`);
  if (!r.ok) return { ok: false, error: r.error, provider: { ...ENTRY, status: r.rateLimited ? 'rate limited' : 'unavailable', note: r.error } };
  const body = r.text.trim();
  if (/^API count exceeded/i.test(body)) return { ok: false, error: 'The free daily quota of this provider is used up. Try again later.', provider: { ...ENTRY, status: 'rate limited', note: 'daily quota exceeded' } };
  // Only an explicit "no records" answer is an empty result. Every other "error ..." body (invalid host, bad parameter, blocked)
  // is a provider failure and must not read as "no domains found".
  if (/^no (dns a )?records found/i.test(body)) return { ok: true, names: [], provider: { ...ENTRY, status: 'ok', note: body.slice(0, 80) } };
  if (/^error/i.test(body)) return { ok: false, error: `The provider answered: ${body.slice(0, 120)}`, provider: { ...ENTRY, status: 'unavailable', note: body.slice(0, 120) } };
  // The index sometimes contains reverse-DNS zone names; they are not websites.
  const names = body.split('\n').map((s) => s.trim().toLowerCase()).filter((n) => n && /^[a-z0-9.-]+$/.test(n) && !/\.(ip6|in-addr)\.arpa$/.test(n));
  return { ok: true, names: [...new Set(names)], provider: { ...ENTRY, status: 'ok' } };
}
