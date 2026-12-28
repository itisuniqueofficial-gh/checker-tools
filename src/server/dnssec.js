// DNSSEC inspection shared by the DNSSEC Checker (posture) and DNSSEC Validator (chain-of-trust verification).
// Signature validity (RRSIG) is delegated to the validating resolvers: this code verifies key tags and DS digests itself
// and reports what the resolvers' Authenticated Data (AD) flag says about the answer.
import { queryDns } from '../services/dns-service.js';
import { ALGORITHMS, DIGESTS, dsDigest, keyTag, parseDnskey, parseDs } from '../engines/dnssec.js';

export async function inspectDnssec(domain, ctx) {
  const q = (type, provider = 'cloudflare') => queryDns({ name: domain, type, provider, fetchFn: ctx.fetchFn, signal: ctx.signal });
  const [dnskeyRes, dsRes, aCf, aGoogle] = await Promise.all([q('DNSKEY'), q('DS'), q('A'), q('A', 'google')]);
  const keys = dnskeyRes.answers.filter((a) => a.type === 'DNSKEY').map((a) => ({ ttl: a.ttl, ...parseDnskey(a.value) })).filter((k) => k.key);
  for (const k of keys) k.tag = keyTag(k);
  const dsList = dsRes.answers.filter((a) => a.type === 'DS').map((a) => ({ ttl: a.ttl, ...parseDs(a.value) })).filter((d) => d.keyTag !== undefined);
  for (const ds of dsList) {
    const key = keys.find((k) => k.tag === ds.keyTag && k.algorithm === ds.algorithm);
    ds.keyFound = Boolean(key);
    ds.computed = key ? await dsDigest(domain, key, ds.digestType) : null;
    ds.digestMatches = ds.computed ? ds.computed === ds.digest : null; // null = digest type cannot be computed here
    ds.keyIsKsk = key ? key.isKsk : null;
  }
  const resolvers = [aCf, aGoogle].map((r) => ({ resolver: r.resolver, status: r.status, authenticated: r.authenticated, error: r.error }));
  const lookupFailed = [dnskeyRes, dsRes].some((r) => !['NOERROR', 'NXDOMAIN'].includes(r.status) && r.status !== 'SERVFAIL');
  return { domain, keys, dsList, resolvers, lookupFailed, statuses: { dnskey: dnskeyRes.status, ds: dsRes.status, a: aCf.status }, ALGORITHMS, DIGESTS };
}

export const algName = (n) => ALGORITHMS[n]?.name || `algorithm ${n}`;
export const digestName = (n) => DIGESTS[n]?.name || `digest type ${n}`;

export function dnssecState(info) {
  const { keys, dsList, resolvers } = info;
  const validated = resolvers.some((r) => r.authenticated);
  const verifiedDs = dsList.filter((d) => d.digestMatches === true);
  if (!keys.length && !dsList.length) return { state: 'unsigned', validated };
  if (keys.length && !dsList.length) return { state: 'no-ds', validated };
  if (!keys.length && dsList.length) return { state: 'no-dnskey', validated };
  if (!verifiedDs.length) return { state: 'mismatch', validated };
  return { state: validated ? 'secure' : 'chain-ok-unvalidated', validated };
}
