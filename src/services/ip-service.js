// IP lookup built only from sources that exist: local classification, DNS (PTR,
// Team Cymru ASN mapping), RDAP network registration data, and, for the
// caller's own address, Cloudflare's request metadata.
import { LIMITS } from '../core/constants.js';
import { AppError } from '../core/error-handler.js';
import { classifyIp, cidrContains, ipToBytes, ipVersion } from '../core/validators.js';
import { readLimitedJson } from '../core/http-util.js';
import { queryDns, reverseName } from './dns-service.js';
import { getBootstrap, rdapFetch, parseVcard } from './rdap-service.js';

function cymruName(ip) {
  const rev = reverseName(ip);
  if (ipVersion(ip) === 4) return `${rev.replace('.in-addr.arpa', '')}.origin.asn.cymru.com`;
  return `${rev.replace('.ip6.arpa', '')}.origin6.asn.cymru.com`;
}

const txt = (r) => r.answers.find((a) => a.type === 'TXT')?.value;

async function lookupAsn(ip, opts) {
  const origin = await queryDns({ name: cymruName(ip), type: 'TXT', ...opts });
  const line = txt(origin);
  if (!line) return { available: false, status: origin.status, reason: origin.status === 'NOERROR' || origin.status === 'NXDOMAIN' ? 'No origin AS is announced for this address.' : origin.error };
  const [asns, prefix, country, registry, allocated] = line.split('|').map((s) => s.trim());
  const asn = asns.split(/\s+/)[0];
  const nameRes = await queryDns({ name: `AS${asn}.asn.cymru.com`, type: 'TXT', ...opts });
  const nameParts = (txt(nameRes) || '').split('|').map((s) => s.trim());
  return { available: true, asn: Number(asn), allAsns: asns.split(/\s+/).map(Number), prefix, country, registry, allocated, name: nameParts[4] || undefined, source: 'Team Cymru IP-to-ASN DNS service' };
}

async function lookupNetwork(ip, { fetchFn = fetch, resolver, signal } = {}) {
  const version = ipVersion(ip);
  const boot = await getBootstrap(version === 4 ? 'ipv4' : 'ipv6', { fetchFn });
  let best = null;
  for (const [cidrs, urls] of boot.services) {
    for (const c of cidrs) {
      const len = Number(c.split('/')[1]);
      if (cidrContains(c, ip) && (!best || len > best.len)) best = { len, urls };
    }
  }
  if (!best) return { available: false, reason: 'No RDAP service is registered for this address range.' };
  const base = best.urls.find((u) => u.startsWith('https://'));
  if (!base) return { available: false, reason: 'Only an insecure RDAP endpoint is published for this range; not used.' };
  const url = `${base.endsWith('/') ? base : `${base}/`}ip/${encodeURIComponent(ip)}`;
  const { res } = await rdapFetch(url, { fetchFn, resolver, signal });
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    return { available: false, reason: res.status === 429 ? 'The RDAP server is rate limiting requests.' : `The RDAP server answered HTTP ${res.status}.` };
  }
  const j = await readLimitedJson(res, LIMITS.maxResponseBytes);
  const cidr = (j.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`);
  const ent = (j.entities || []).map((e) => ({ roles: e.roles || [], ...parseVcard(e.vcardArray) })).find((e) => e.name || e.organization);
  return { available: true, name: j.name, handle: j.handle, type: j.type, country: j.country, range: j.startAddress && j.endAddress ? `${j.startAddress} - ${j.endAddress}` : undefined, cidr, parentHandle: j.parentHandle, organization: ent?.organization || ent?.name, source: url };
}

const settle = async (p) => {
  try {
    return await p;
  } catch (err) {
    return { available: false, reason: err instanceof AppError ? err.message : 'Lookup failed.' };
  }
};

/** @param {string} ip normalised IP literal */
export async function lookupIp(ip, { cf, ...opts } = {}) {
  // An IPv4-mapped IPv6 address (::ffff:8.8.8.8) is routed, registered and delegated as its IPv4 address; querying the IPv6
  // zones for it would report a made-up "no origin AS".
  const bytes = ipToBytes(ip);
  if (bytes?.length === 16 && bytes.slice(0, 10).every((x) => x === 0) && bytes[10] === 0xff && bytes[11] === 0xff) ip = bytes.slice(12).join('.');
  const cls = classifyIp(ip);
  if (!cls) throw new AppError('INVALID_INPUT', 'Enter a valid IPv4 or IPv6 address.', 400);
  const base = { ip, version: cls.version, public: cls.public, classification: cls.category };
  if (!cls.public) {
    return { ...base, note: 'This address is not publicly routable, so ASN, registry and reverse DNS data do not apply.' };
  }
  const [ptr, asn, network] = await Promise.all([
    queryDns({ name: reverseName(ip), type: 'PTR', ...opts }),
    settle(lookupAsn(ip, opts)),
    settle(lookupNetwork(ip, opts)),
  ]);
  const hostnames = ptr.answers.filter((a) => a.type === 'PTR').map((a) => a.value);
  const out = {
    ...base,
    reverseDns: { hostnames, status: ptr.status, resolver: ptr.resolver, ...(ptr.error ? { error: ptr.error } : {}) },
    asn,
    network,
    registrationCountry: network.country || asn.country || null,
    registrationCountryNote: 'Country of registration from registry data. It is not a verified physical location.',
    sources: ['Cloudflare DNS-over-HTTPS (PTR)', 'Team Cymru IP-to-ASN (DNS)', 'RDAP via IANA bootstrap'],
  };
  if (cf && cf.country) {
    out.requesterMetadata = { country: cf.country, region: cf.region, city: cf.city, timezone: cf.timezone, asn: cf.asn, asOrganization: cf.asOrganization, source: 'Cloudflare request metadata for your own connection' };
  }
  return out;
}
