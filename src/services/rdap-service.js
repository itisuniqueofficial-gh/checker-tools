// RDAP lookups. The authoritative server is discovered from the IANA bootstrap
// registry (RFC 9224); nothing is hardcoded per TLD. Only HTTPS is used.
import { LIMITS } from '../core/constants.js';
import { AppError, classifyNetworkError } from '../core/error-handler.js';
import { readLimitedJson } from '../core/http-util.js';
import { TTLCache, Deduper } from '../core/cache.js';
import { assertSafeUrl } from './http-service.js';

const BOOTSTRAP_URLS = {
  dns: 'https://data.iana.org/rdap/dns.json',
  ipv4: 'https://data.iana.org/rdap/ipv4.json',
  ipv6: 'https://data.iana.org/rdap/ipv6.json',
};
const bootstrapCache = new TTLCache({ max: 5 });
const lastGood = new Map();
const dedupe = new Deduper();

/** Fetch an IANA bootstrap file with a 24 h cache and stale-on-error fallback. */
export async function getBootstrap(kind, { fetchFn = fetch, now = Date.now() } = {}) {
  const url = BOOTSTRAP_URLS[kind];
  if (!url) throw new AppError('INVALID_INPUT', 'Unknown bootstrap registry.', 400);
  const hit = bootstrapCache.get(kind);
  if (hit) return { ...hit, cache: 'hit' };
  return dedupe.run(`bootstrap:${kind}`, async () => {
    try {
      const res = await fetchFn(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(LIMITS.rdapTimeoutMs), redirect: 'manual' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await readLimitedJson(res, LIMITS.maxResponseBytes * 2);
      if (!Array.isArray(body.services)) throw new Error('unexpected format');
      const value = { services: body.services, publication: body.publication, source: url, fetchedAt: new Date(now).toISOString() };
      bootstrapCache.set(kind, value, LIMITS.bootstrapTtlMs);
      lastGood.set(kind, value);
      return { ...value, cache: 'miss' };
    } catch (err) {
      const stale = lastGood.get(kind);
      if (stale) return { ...stale, cache: 'stale' };
      throw new AppError('BOOTSTRAP_UNAVAILABLE', 'The IANA RDAP bootstrap registry could not be retrieved.', 502, { reason: err instanceof AppError ? err.message : classifyNetworkError(err).message });
    }
  });
}

/** Longest-suffix match of a domain against the bootstrap `dns` services. */
export function findRdapBase(services, domain) {
  const labels = domain.toLowerCase().split('.');
  for (let i = 0; i < labels.length; i++) {
    const suffix = labels.slice(i).join('.');
    const svc = services.find(([tlds]) => tlds.includes(suffix));
    if (svc) return { suffix, urls: svc[1] };
  }
  return null;
}

function pickHttps(urls) {
  const https = urls.find((u) => u.startsWith('https://'));
  if (!https) throw new AppError('INSECURE_ONLY', 'The registry publishes only an insecure (http://) RDAP endpoint. This tool never downgrades to HTTP.', 502);
  return https.endsWith('/') ? https : `${https}/`;
}

export async function rdapFetch(url, { fetchFn, resolver, signal }) {
  let current = url;
  for (let hop = 0; hop < 4; hop++) {
    const safe = await assertSafeUrl(current, { resolver });
    if (safe.url.protocol !== 'https:') throw new AppError('INSECURE_REDIRECT', 'RDAP redirected to an insecure URL; refused.', 502);
    let res;
    try {
      res = await fetchFn(safe.url.toString(), {
        headers: { accept: 'application/rdap+json, application/json' },
        redirect: 'manual',
        signal: AbortSignal.any([AbortSignal.timeout(LIMITS.rdapTimeoutMs), ...(signal ? [signal] : [])]),
      });
    } catch (err) {
      const c = classifyNetworkError(err);
      throw new AppError(c.category === 'TIMEOUT' ? 'RDAP_TIMEOUT' : 'RDAP_UNAVAILABLE', `The RDAP server could not be reached: ${c.message}`, 502, { server: safe.url.origin });
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      await res.body?.cancel().catch(() => {});
      current = new URL(res.headers.get('location'), safe.url).toString();
      continue;
    }
    return { res, url: safe.url.toString() };
  }
  throw new AppError('RDAP_UNAVAILABLE', 'Too many RDAP redirects.', 502);
}

/* ---------- parsing ---------- */

const REDACTED_RE = /redacted|privacy|not disclosed|withheld|data protected|gdpr/i;

const strip = (v, prefix) => (typeof v === 'string' && v ? v.replace(new RegExp(`^${prefix}`, 'i'), '') : undefined);

export function parseVcard(vcardArray) {
  const props = Array.isArray(vcardArray?.[1]) ? vcardArray[1] : [];
  const get = (name) => props.filter((p) => p[0] === name).map((p) => p[3]);
  const adr = get('adr')[0];
  const out = {
    name: get('fn')[0] || undefined,
    organization: [].concat(get('org')[0] || [])[0] || undefined,
    email: strip(get('email')[0], 'mailto:'),
    phone: strip(get('tel')[0], 'tel:'),
    address: Array.isArray(adr) ? adr.filter(Boolean).join(', ') || undefined : (typeof adr === 'string' ? adr : undefined),
  };
  for (const k of Object.keys(out)) if (out[k] === undefined) delete out[k];
  out.redacted = Object.values(out).some((v) => typeof v === 'string' && REDACTED_RE.test(v));
  return out;
}

function parseEntity(e) {
  const contact = parseVcard(e.vcardArray);
  const ianaId = (e.publicIds || []).find((p) => /iana registrar id/i.test(p.type || ''))?.identifier;
  const nested = (e.entities || []).map(parseEntity);
  return { roles: e.roles || [], handle: e.handle, ianaId, ...contact, entities: nested, remarks: (e.remarks || []).map((r) => r.title).filter(Boolean) };
}

const flatten = (entities) => entities.flatMap((e) => [e, ...flatten(e.entities || [])]);

export function parseDomainResponse(json) {
  const events = (json.events || []).map((e) => ({ action: e.eventAction, date: e.eventDate }));
  const ev = (...actions) => events.find((e) => actions.includes(e.action))?.date;
  const entities = (json.entities || []).map(parseEntity);
  const all = flatten(entities);
  const withRole = (role) => all.find((e) => e.roles.includes(role));
  const registrarEntity = withRole('registrar');
  const abuse = all.find((e) => e.roles.includes('abuse'));
  const registrant = withRole('registrant');
  const redactedFlags = Array.isArray(json.redacted) ? json.redacted.map((r) => r?.name?.description || r?.name?.type).filter(Boolean) : [];
  const registrantRedacted = Boolean(registrant?.redacted) || redactedFlags.length > 0
    || (json.remarks || []).some((r) => /redact/i.test(`${r.title} ${r.type}`));
  const sd = json.secureDNS || {};
  return {
    domain: json.ldhName || json.unicodeName,
    unicodeName: json.unicodeName,
    handle: json.handle,
    status: json.status || [],
    registration: ev('registration'),
    expiration: ev('expiration'),
    lastChanged: ev('last changed'),
    lastRdapUpdate: ev('last update of RDAP database'),
    events,
    registrar: registrarEntity ? { name: registrarEntity.name || registrarEntity.organization, ianaId: registrarEntity.ianaId, handle: registrarEntity.handle, email: registrarEntity.email, phone: registrarEntity.phone, url: (json.links || []).find((l) => l.rel === 'registrar')?.href } : null,
    abuse: abuse ? { email: abuse.email, phone: abuse.phone } : null,
    registrant: registrant ? { name: registrant.name, organization: registrant.organization, email: registrant.email, phone: registrant.phone, address: registrant.address } : null,
    registrantRedacted,
    redactedFields: redactedFlags,
    nameservers: (json.nameservers || []).map((n) => ({ name: (n.ldhName || n.unicodeName || '').toLowerCase(), ipv4: n.ipAddresses?.v4 || [], ipv6: n.ipAddresses?.v6 || [] })),
    dnssec: { delegationSigned: sd.delegationSigned ?? null, zoneSigned: sd.zoneSigned ?? null, dsRecords: (sd.dsData || []).length },
    notices: [...(json.notices || []), ...(json.remarks || [])].map((n) => ({ title: n.title, description: [].concat(n.description || []).join(' ') })).slice(0, 10),
  };
}

function relatedLink(json, currentUrl) {
  const link = (json.links || []).find((l) => l.rel === 'related' && /rdap/i.test(l.type || '') && l.href && l.href !== currentUrl);
  return link?.href;
}

async function fetchDomain(url, ctx) {
  const { res } = await rdapFetch(url, ctx);
  if (res.status === 404) {
    await res.body?.cancel().catch(() => {});
    return { notFound: true };
  }
  if (res.status === 429) {
    await res.body?.cancel().catch(() => {});
    const retry = res.headers.get('retry-after');
    throw new AppError('RDAP_RATE_LIMITED', `The RDAP server is rate limiting requests${retry ? `; retry after ${retry}s` : ''}.`, 429, retry ? { retryAfter: Number(retry) || undefined } : undefined);
  }
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new AppError('RDAP_ERROR', `The RDAP server answered HTTP ${res.status}.`, 502);
  }
  return { json: await readLimitedJson(res, LIMITS.maxResponseBytes) };
}

/**
 * Full domain lookup: bootstrap -> registry -> (optional) registrar.
 * RDAP only knows registered domains, and there is no public-suffix list here, so a subdomain such as www.example.com answers
 * 404. With `reduce` (the default) a 404 is retried with one label removed while more than two labels remain, and the result
 * says which name was actually queried (`queried`). The registrable domain is therefore found without guessing a suffix.
 */
export async function lookupDomain(domain, { fetchFn = fetch, resolver, signal, reduce = true } = {}) {
  const bootstrap = await getBootstrap('dns', { fetchFn });
  const match = findRdapBase(bootstrap.services, domain);
  if (!match) throw new AppError('UNSUPPORTED_TLD', `No RDAP service is registered for the TLD ".${domain.split('.').pop()}" in the IANA bootstrap registry.`, 404);
  const base = pickHttps(match.urls);
  const ctx = { fetchFn, resolver, signal };
  const tried = [];
  let name = domain;
  let registryUrl;
  let reg;
  for (;;) {
    tried.push(name);
    registryUrl = `${base}domain/${encodeURIComponent(name)}`;
    reg = await fetchDomain(registryUrl, ctx);
    if (!reg.notFound || !reduce || name.split('.').length <= 2) break;
    name = name.split('.').slice(1).join('.');
  }
  const sources = { bootstrap: { url: bootstrap.source, publication: bootstrap.publication, cache: bootstrap.cache }, registry: { url: registryUrl, tld: match.suffix } };
  if (reg.notFound) {
    return { domain, queried: name, tried, found: false, message: `The registry reports no record for ${tried.join(', ')} (it may not be registered).`, sources };
  }
  const registry = parseDomainResponse(reg.json);
  let registrar = null;
  let registrarError = null;
  const link = relatedLink(reg.json, registryUrl);
  if (link && link.startsWith('https://')) {
    try {
      const r = await fetchDomain(link, ctx);
      if (r.json) {
        registrar = parseDomainResponse(r.json);
        sources.registrar = { url: link };
      }
    } catch (err) {
      registrarError = err instanceof AppError ? err.message : 'Registrar RDAP lookup failed.';
    }
  }
  return { domain, queried: name, tried, found: true, registry, registrar, registrarError, merged: mergeViews(registry, registrar), sources };
}

/** Registry values win; registrar fills gaps. Nothing is invented. */
export function mergeViews(registry, registrar) {
  if (!registrar) return registry;
  const out = { ...registry };
  for (const [k, v] of Object.entries(registrar)) {
    const empty = out[k] == null || (Array.isArray(out[k]) && !out[k].length) || (typeof out[k] === 'object' && !Array.isArray(out[k]) && !Object.values(out[k]).some((x) => x != null && x !== '' && x !== 0));
    if (empty && v != null) out[k] = v;
  }
  out.registrantRedacted = registry.registrantRedacted || registrar.registrantRedacted;
  return out;
}
