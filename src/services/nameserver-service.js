// Nameserver inspection: NS + SOA from DNS, addresses of each NS, and the
// registry's view of the delegation from RDAP for comparison.
import { queryDns, resolveAddresses } from './dns-service.js';
import { lookupDomain } from './rdap-service.js';
import { AppError } from '../core/error-handler.js';

export async function inspectNameservers(name, { provider, fetchFn, resolver, signal } = {}) {
  const [ns, soa, rdap] = await Promise.all([
    queryDns({ name, type: 'NS', provider }),
    queryDns({ name, type: 'SOA', provider }),
    lookupDomain(name, { fetchFn, resolver, signal, reduce: false }).then(
      (r) => (r.found
        ? { available: true, nameservers: r.merged.nameservers.map((n) => n.name), glue: r.merged.nameservers.filter((n) => n.ipv4.length || n.ipv6.length), source: r.sources.registry.url, dnssec: r.merged.dnssec }
        : { available: false, reason: 'The registry has no record for this exact name. Delegation data exists only for registered domains.' }),
      (e) => ({ available: false, reason: e instanceof AppError ? e.message : 'RDAP lookup failed.' }),
    ),
  ]);
  const nsNames = [...new Set(ns.answers.filter((a) => a.type === 'NS').map((a) => ({ n: a.value.toLowerCase(), ttl: a.ttl })).map((x) => x.n))];
  const ttlOf = (n) => ns.answers.find((a) => a.type === 'NS' && a.value.toLowerCase() === n)?.ttl;
  const servers = await Promise.all(nsNames.map(async (host) => {
    const r = await resolveAddresses(host, { provider });
    return { host, ttl: ttlOf(host), ipv4: r.a.answers.filter((x) => x.type === 'A').map((x) => ({ ip: x.value, ttl: x.ttl })), ipv6: r.aaaa.answers.filter((x) => x.type === 'AAAA').map((x) => ({ ip: x.value, ttl: x.ttl })), status: r.a.status === 'NOERROR' || r.aaaa.status === 'NOERROR' ? 'NOERROR' : r.a.status };
  }));
  const soaRec = soa.answers.find((a) => a.type === 'SOA') || soa.authority.find((a) => a.type === 'SOA');
  let delegation = rdap;
  if (rdap.available) {
    const reg = new Set(rdap.nameservers);
    const dns = new Set(nsNames);
    delegation = { ...rdap, onlyInRegistry: [...reg].filter((n) => !dns.has(n)), onlyInDns: [...dns].filter((n) => !reg.has(n)), consistent: reg.size === dns.size && [...reg].every((n) => dns.has(n)) };
  }
  return {
    name, provider: ns.provider, resolver: ns.resolver, status: ns.status, error: ns.error, timeMs: ns.timeMs,
    servers,
    soa: soaRec?.soa ? { ...soaRec.soa, ttl: soaRec.ttl, fromAuthoritySection: !soa.answers.some((a) => a.type === 'SOA') } : null,
    delegation,
    note: ns.status === 'NOERROR' && !nsNames.length ? 'No NS records at this exact name. It is probably not a zone apex; the SOA shown comes from the authority section.' : undefined,
  };
}
