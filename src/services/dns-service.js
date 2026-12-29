// Shared DNS engine: every DNS-based tool (DNS, records, CNAME, nameservers,
// propagation, IP reverse lookups and SSRF checks) goes through this module.
import { DNS_TYPES, DNS_TYPE_NAMES, DNS_RCODES, DOH_PROVIDERS, DEFAULT_PROVIDER, LIMITS, PROPAGATION_TYPES } from '../core/constants.js';
import { AppError } from '../core/error-handler.js';
import { readLimitedJson, timeoutSignal } from '../core/http-util.js';
import { TTLCache, Deduper } from '../core/cache.js';
import { ipVersion, ipToBytes } from '../core/validators.js';

const cache = new TTLCache({ max: 500 });
const deduper = new Deduper();

const stripDot = (s) => (s.length > 1 ? s.replace(/\.$/, '') : s);

/** Convert an IP literal to its reverse-DNS (PTR) owner name. */
export function reverseName(ip) {
  const bytes = ipToBytes(ip);
  if (!bytes) return null;
  if (ipVersion(ip) === 4) return `${[...bytes].reverse().join('.')}.in-addr.arpa`;
  const nibbles = bytes.flatMap((b) => [(b >> 4).toString(16), (b & 15).toString(16)]);
  return `${nibbles.reverse().join('.')}.ip6.arpa`;
}

/** RFC 1035 character-string escapes: \DDD is a decimal byte value, \X is the literal character X. Bytes are decoded as UTF-8. */
function unescapeTxt(text) {
  const enc = new TextEncoder();
  const bytes = [];
  for (let i = 0; i < text.length;) {
    const dec = /^\\(\d{3})/.exec(text.slice(i, i + 4));
    if (dec) { bytes.push(Math.min(255, Number(dec[1]))); i += 4; continue; }
    if (text[i] === '\\' && i + 1 < text.length) i++; // \X: the next character stands for itself
    const ch = String.fromCodePoint(text.codePointAt(i));
    bytes.push(...enc.encode(ch));
    i += ch.length;
  }
  return new TextDecoder().decode(Uint8Array.from(bytes));
}

/** Turn provider presentation-format data into display fields. */
export function parseRecord(type, data) {
  const out = { value: data };
  let m;
  switch (type) {
    case 'TXT': {
      const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((x) => unescapeTxt(x[1]));
      // No quoted string at all means the resolver sent plain text; an empty string ("") is a real, empty value.
      out.value = parts.length ? parts.join('') : data;
      break;
    }
    case 'MX':
      if ((m = /^(\d+)\s+(\S+)$/.exec(data))) Object.assign(out, { priority: Number(m[1]), value: stripDot(m[2]) });
      break;
    case 'SRV':
      if ((m = /^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$/.exec(data))) {
        Object.assign(out, { priority: Number(m[1]), weight: Number(m[2]), port: Number(m[3]), value: stripDot(m[4]) });
      }
      break;
    case 'CNAME': case 'NS': case 'PTR':
      out.value = stripDot(data);
      break;
    case 'SOA':
      if ((m = /^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/.exec(data))) {
        out.soa = { mname: stripDot(m[1]), rname: stripDot(m[2]), serial: Number(m[3]), refresh: Number(m[4]), retry: Number(m[5]), expire: Number(m[6]), minimum: Number(m[7]) };
      }
      break;
    default:
  }
  return out;
}

function mapStatus(code) {
  return DNS_RCODES[code] || `RCODE${code}`;
}

/**
 * Query one record type at one DoH provider. Network problems and bad replies
 * become a result with status TIMEOUT or ERROR so multi-query callers can keep
 * partial data. Programmer errors (unknown provider/type) throw.
 */
export async function queryDns({ name, type, provider = DEFAULT_PROVIDER, fetchFn = fetch, timeoutMs = LIMITS.dnsTimeoutMs, signal, useCache = true }) {
  const p = DOH_PROVIDERS[provider];
  if (!p) throw new AppError('INVALID_PROVIDER', `Unknown resolver "${provider}".`, 400);
  if (!(type in DNS_TYPES)) throw new AppError('INVALID_TYPE', `Unsupported record type "${type}".`, 400);
  const key = `${provider}|${name}|${type}`;
  if (useCache && (fetchFn === fetch || fetchFn.cacheable)) {
    const hit = cache.get(key);
    if (hit) return { ...hit, cached: true };
  }
  const run = async () => {
    const started = Date.now();
    const base = { name, type, provider, resolver: p.label, operator: p.operator, source: p.url, answers: [], authority: [] };
    try {
      const url = `${p.url}?name=${encodeURIComponent(name)}&type=${DNS_TYPES[type]}`;
      const res = await fetchFn(url, { headers: { accept: 'application/dns-json' }, signal: timeoutSignal(timeoutMs, signal), redirect: 'manual' });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        return { ...base, status: 'ERROR', error: `Resolver returned HTTP ${res.status}.`, timeMs: Date.now() - started };
      }
      const body = await readLimitedJson(res, LIMITS.maxResponseBytes);
      const toRecord = (a) => {
        const t = DNS_TYPE_NAMES[a.type] || `TYPE${a.type}`;
        return { name: stripDot(a.name || name), type: t, ttl: a.TTL, ...parseRecord(t, String(a.data ?? '')) };
      };
      const answers = (body.Answer || []).map(toRecord);
      return {
        ...base,
        status: mapStatus(body.Status),
        rcode: body.Status,
        authenticated: Boolean(body.AD),
        truncated: Boolean(body.TC),
        // Keep only records of the requested type; CNAME hops are kept for chain display.
        answers: answers.filter((a) => a.type === type || a.type === 'CNAME'),
        authority: (body.Authority || []).filter((a) => a.type === 6).map(toRecord),
        timeMs: Date.now() - started,
      };
    } catch (err) {
      // An exhausted subrequest budget is not a DNS failure; let the caller report the item as not checked.
      if (err?.code === 'SUBREQUEST_BUDGET') throw err;
      if (err instanceof AppError) return { ...base, status: 'ERROR', error: err.message, timeMs: Date.now() - started };
      const timedOut = /abort|timeout/i.test(`${err?.name} ${err?.message}`);
      return { ...base, status: timedOut ? 'TIMEOUT' : 'ERROR', error: timedOut ? `Resolver did not answer within ${timeoutMs} ms.` : 'Could not reach the resolver.', timeMs: Date.now() - started };
    }
  };
  const result = await deduper.run(key, run);
  if (useCache && (fetchFn === fetch || fetchFn.cacheable) && (result.status === 'NOERROR' || result.status === 'NXDOMAIN')) {
    const ttl = Math.min(60, Math.min(...result.answers.map((a) => a.ttl ?? 30), 30)) * 1000;
    cache.set(key, result, ttl);
  }
  return result;
}

/** Query several types in parallel at one provider. */
export async function lookupDns({ name, types, provider, ...rest }) {
  if (!types.length || types.length > LIMITS.maxTypesPerRequest) throw new AppError('INVALID_TYPE', 'Select between 1 and 14 record types.', 400);
  const results = await Promise.all(types.map((type) => queryDns({ name, type, provider, ...rest })));
  return { name, provider, results };
}

/** Resolve A and AAAA addresses (following CNAMEs reported by the resolver). */
export async function resolveAddresses(name, opts = {}) {
  const [a, aaaa] = await Promise.all([queryDns({ name, type: 'A', ...opts }), queryDns({ name, type: 'AAAA', ...opts })]);
  const addresses = [...a.answers, ...aaaa.answers].filter((r) => r.type === 'A' || r.type === 'AAAA').map((r) => r.value);
  return { addresses: [...new Set(addresses)], a, aaaa };
}

/** Follow a CNAME chain explicitly, up to `maxHops`, detecting loops. */
export async function followCnameChain(name, { provider, maxHops = 10, ...rest } = {}) {
  const chain = [];
  const seen = new Set();
  let current = name;
  let last;
  for (let i = 0; i < maxHops; i++) {
    last = await queryDns({ name: current, type: 'CNAME', provider, ...rest });
    const rec = last.answers.find((r) => r.type === 'CNAME' && r.name.toLowerCase() === current);
    if (!rec) break;
    chain.push({ name: current, target: rec.value.toLowerCase(), ttl: rec.ttl, status: last.status });
    if (seen.has(rec.value.toLowerCase())) return { chain, loop: true, final: current, last };
    seen.add(current);
    current = rec.value.toLowerCase();
  }
  return { chain, loop: false, truncated: chain.length >= maxHops, final: current, last };
}

/** Same query against every provider, with a comparison of the answer sets. */
export async function propagate({ name, type, providers = Object.keys(DOH_PROVIDERS), ...rest }) {
  if (!PROPAGATION_TYPES.includes(type)) throw new AppError('INVALID_TYPE', `Propagation supports: ${PROPAGATION_TYPES.join(', ')}.`, 400);
  const results = await Promise.all(providers.map((provider) => queryDns({ name, type, provider, useCache: false, ...rest })));
  const sig = (r) => (r.status === 'NOERROR' || r.status === 'NXDOMAIN'
    ? `${r.status}:${r.answers.filter((a) => a.type === type).map((a) => a.value.toLowerCase()).sort().join(',')}`
    : null);
  const counts = new Map();
  for (const r of results) {
    const s = sig(r);
    if (s !== null) counts.set(s, (counts.get(s) || 0) + 1);
  }
  const ranked = [...counts.entries()].sort((x, y) => y[1] - x[1]);
  // With a tie there is no majority: marking one side "match" would be arbitrary, so nobody does.
  const tie = ranked.length > 1 && ranked[0][1] === ranked[1][1];
  const majority = tie ? undefined : ranked[0]?.[0];
  const rows = results.map((r) => ({ ...r, comparison: sig(r) === null ? 'unavailable' : sig(r) === majority ? 'match' : 'differs' }));
  const answered = rows.filter((r) => r.comparison !== 'unavailable').length;
  return {
    name, type, rows,
    // One answering resolver has nothing to agree with, so agreement needs at least two answers.
    summary: { queried: rows.length, answered, distinctAnswerSets: counts.size, consistent: counts.size === 1 && answered >= 2, tie },
  };
}
