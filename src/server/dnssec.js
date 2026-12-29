// DNSSEC inspection shared by the DNSSEC Checker (posture) and DNSSEC Validator (chain-of-trust verification).
// Signature validity (RRSIG) is delegated to the validating resolvers: this code verifies key tags and DS digests itself
// and reports what the resolvers' Authenticated Data (AD) flag says about the answer.
import { queryDns } from '../services/dns-service.js';
import { ALGORITHMS, DIGESTS, dsDigest, keyTag, parseDnskey, parseDs } from '../engines/dnssec.js';

// A reply that is neither NOERROR nor NXDOMAIN (SERVFAIL, TIMEOUT, HTTP error, bad body, exhausted request budget) says nothing
// about whether records exist, so it must never be read as "no records".
const ANSWERED = new Set(['NOERROR', 'NXDOMAIN']);

export async function inspectDnssec(domain, ctx) {
  // queryDns rethrows an exhausted request budget; here it becomes a failed lookup so the report says "could not be determined".
  const q = async (type, provider = 'cloudflare') => {
    try {
      return await queryDns({ name: domain, type, provider, fetchFn: ctx.fetchFn, signal: ctx.signal });
    } catch (err) {
      if (err?.code !== 'SUBREQUEST_BUDGET') throw err;
      return { status: 'BUDGET', error: err.message, answers: [], authenticated: false, resolver: provider };
    }
  };
  const [dnskeyRes, dsRes, aCf, aGoogle] = await Promise.all([q('DNSKEY'), q('DS'), q('A'), q('A', 'google')]);
  const keys = dnskeyRes.answers.filter((a) => a.type === 'DNSKEY').map((a) => ({ ttl: a.ttl, ...parseDnskey(a.value) })).filter((k) => k.key);
  for (const k of keys) k.tag = keyTag(k);
  const dsList = dsRes.answers.filter((a) => a.type === 'DS').map((a) => ({ ttl: a.ttl, ...parseDs(a.value) })).filter((d) => d.keyTag !== undefined);
  for (const ds of dsList) {
    const key = keys.find((k) => k.tag === ds.keyTag && k.algorithm === ds.algorithm);
    ds.keyFound = Boolean(key);
    // Digest types without a Web Crypto hash (GOST) cannot be recomputed here; that is "cannot verify", not "does not match".
    ds.digestSupported = Boolean(DIGESTS[ds.digestType]?.subtle);
    ds.computed = key && ds.digestSupported ? await dsDigest(domain, key, ds.digestType) : null;
    ds.digestMatches = ds.computed ? ds.computed === ds.digest : null;
    ds.keyIsKsk = key ? key.isKsk : null;
  }
  const resolvers = [aCf, aGoogle].map((r) => ({ resolver: r.resolver, status: r.status, authenticated: r.authenticated, error: r.error }));
  const failures = [['DNSKEY', dnskeyRes], ['DS', dsRes]].filter(([, r]) => !ANSWERED.has(r.status)).map(([query, r]) => ({ query, status: r.status, error: r.error }));
  return { domain, keys, dsList, resolvers, failures, lookupFailed: failures.length > 0, statuses: { dnskey: dnskeyRes.status, ds: dsRes.status, a: aCf.status }, ALGORITHMS, DIGESTS };
}

export const algName = (n) => ALGORITHMS[n]?.name || `algorithm ${n}`;
export const digestName = (n) => DIGESTS[n]?.name || `digest type ${n}`;

export function dnssecState(info) {
  const { keys, dsList, resolvers, failures = [] } = info;
  // Only resolvers that answered can vouch for the answer; a failed resolver query is "no information", not "not authenticated".
  const validated = resolvers.some((r) => r.authenticated);
  if (failures.length) {
    // SERVFAIL on DNSKEY while the parent publishes a DS is what a validating resolver returns for bogus signatures or keys,
    // but it is also what an outage returns, so it is reported as indeterminate with that hint, not as proof of breakage.
    const servfailWithDs = failures.length === 1 && failures[0].query === 'DNSKEY' && failures[0].status === 'SERVFAIL' && dsList.length > 0;
    return { state: 'indeterminate', validated, servfailWithDs };
  }
  const verifiedDs = dsList.filter((d) => d.digestMatches === true);
  if (!keys.length && !dsList.length) return { state: 'unsigned', validated };
  if (keys.length && !dsList.length) return { state: 'no-ds', validated };
  if (!keys.length && dsList.length) return { state: 'no-dnskey', validated };
  if (!verifiedDs.length && dsList.some((d) => d.keyFound && !d.digestSupported)) return { state: 'unverifiable', validated };
  if (!verifiedDs.length) return { state: 'mismatch', validated };
  return { state: validated ? 'secure' : 'chain-ok-unvalidated', validated };
}
