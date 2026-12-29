// Input validation and IP classification. Used on the client for fast feedback
// and on the server as the authoritative check (never trust the client).
import { ALLOWED_HTTP_PORTS, LIMITS } from './constants.js';

/** @returns {number[]|null} four octets, or null when not a strict dotted IPv4. */
export function parseIPv4(str) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(str);
  if (!m) return null;
  // Leading zeros are refused: some resolvers and libraries read 010 as octal (8), so the address would be ambiguous.
  if (m.slice(1).some((o) => o.length > 1 && o.startsWith('0'))) return null;
  const bytes = m.slice(1).map(Number);
  return bytes.every((b) => b <= 255) ? bytes : null;
}

/** @returns {number[]|null} sixteen bytes, or null when not a valid IPv6 literal. */
export function parseIPv6(input) {
  let str = input;
  if (str.startsWith('[') && str.endsWith(']')) str = str.slice(1, -1);
  if (!str.includes(':') || str.includes('%') || /[^0-9a-fA-F:.]/.test(str)) return null;
  let tail = [];
  const lastColon = str.lastIndexOf(':');
  if (str.includes('.')) {
    const v4 = parseIPv4(str.slice(lastColon + 1));
    if (!v4) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    str = `${str.slice(0, lastColon + 1)}0:0`;
  }
  const halves = str.split('::');
  if (halves.length > 2) return null;
  const toGroups = (s) => (s === '' ? [] : s.split(':'));
  const head = toGroups(halves[0]);
  const rest = halves.length === 2 ? toGroups(halves[1]) : [];
  const all = [...head, ...rest];
  if (all.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  let groups;
  if (halves.length === 2) {
    const missing = 8 - head.length - rest.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill('0'), ...rest];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  const nums = groups.map((g) => parseInt(g, 16));
  if (tail.length) {
    nums[6] = tail[0];
    nums[7] = tail[1];
  }
  return nums.flatMap((n) => [n >> 8, n & 255]);
}

export function ipVersion(str) {
  if (parseIPv4(str)) return 4;
  if (parseIPv6(str)) return 6;
  return 0;
}

export function ipToBytes(str) {
  return parseIPv4(str) || parseIPv6(str);
}

function inCidr(bytes, base, prefix) {
  let bits = prefix;
  for (let i = 0; bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((bytes[i] & mask) !== (base[i] & mask)) return false;
  }
  return true;
}

const V4_RANGES = [
  ['0.0.0.0', 8, 'this-network'], ['10.0.0.0', 8, 'private'], ['100.64.0.0', 10, 'carrier-grade NAT'],
  ['127.0.0.0', 8, 'loopback'], ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'private'],
  ['192.0.0.0', 24, 'IETF protocol assignments'], ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, '6to4 relay (deprecated)'], ['192.168.0.0', 16, 'private'],
  ['198.18.0.0', 15, 'benchmarking'], ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'], ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
].map(([ip, prefix, label]) => [parseIPv4(ip), prefix, label]);

const V6_RANGES = [
  ['::', 128, 'unspecified'], ['::1', 128, 'loopback'], ['100::', 64, 'discard-only'],
  ['64:ff9b:1::', 48, 'local-use NAT64'], ['2001::', 23, 'IETF protocol assignments'],
  ['2001:db8::', 32, 'documentation'], ['3fff::', 20, 'documentation'],
  ['fc00::', 7, 'unique local'], ['fe80::', 10, 'link-local'], ['fec0::', 10, 'site-local (deprecated)'],
  ['ff00::', 8, 'multicast'],
].map(([ip, prefix, label]) => [parseIPv6(ip), prefix, label]);

/**
 * Classify an IP literal. Anything not clearly global unicast is non-public.
 * IPv4-in-IPv6 forms (mapped, NAT64, 6to4) inherit the embedded IPv4 verdict.
 * @returns {{version:4|6, public:boolean, category:string}|null}
 */
export function classifyIp(str) {
  const v4 = parseIPv4(str);
  if (v4) return classifyBytes4(v4);
  const v6 = parseIPv6(str);
  if (!v6) return null;
  const embedded = embeddedV4(v6);
  if (embedded) {
    const inner = classifyBytes4(embedded.bytes);
    return { version: 6, public: inner.public, category: `${embedded.kind} → ${inner.category}` };
  }
  for (const [base, prefix, label] of V6_RANGES) {
    if (inCidr(v6, base, prefix)) return { version: 6, public: false, category: label };
  }
  if (!inCidr(v6, parseIPv6('2000::'), 3)) return { version: 6, public: false, category: 'not global unicast' };
  return { version: 6, public: true, category: 'global unicast' };
}

function classifyBytes4(bytes) {
  if (bytes.every((b) => b === 255)) return { version: 4, public: false, category: 'broadcast' };
  for (const [base, prefix, label] of V4_RANGES) {
    if (inCidr(bytes, base, prefix)) return { version: 4, public: false, category: label };
  }
  return { version: 4, public: true, category: 'public' };
}

function embeddedV4(v6) {
  const zeros = (from, to) => v6.slice(from, to).every((b) => b === 0);
  if (zeros(0, 10) && v6[10] === 0xff && v6[11] === 0xff) return { kind: 'IPv4-mapped', bytes: v6.slice(12) };
  if (zeros(0, 12) && !zeros(12, 16) && !(zeros(12, 15) && v6[15] === 1)) return { kind: 'IPv4-compatible', bytes: v6.slice(12) };
  if (inCidr(v6, parseIPv6('64:ff9b::'), 96)) return { kind: 'NAT64', bytes: v6.slice(12) };
  if (v6[0] === 0x20 && v6[1] === 0x02) return { kind: '6to4', bytes: v6.slice(2, 6) };
  return null;
}

export const isPublicIp = (str) => classifyIp(str)?.public === true;

const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/;

/**
 * Normalise a DNS name: trims, lowercases, removes a trailing dot, converts IDN
 * to punycode through the WHATWG URL parser, and validates label syntax.
 * @returns {{ok:true,value:string}|{ok:false,error:string}}
 */
export function normalizeHostname(input, { allowIp = false } = {}) {
  if (typeof input !== 'string') return { ok: false, error: 'Enter a domain name.' };
  let s = input.trim().replace(/\.$/, '');
  if (!s) return { ok: false, error: 'Enter a domain name.' };
  if (/[\s/\\@:?#%[\]]/.test(s) && !(allowIp && ipVersion(s))) {
    return { ok: false, error: 'Enter only a hostname, without a scheme, path, port or credentials.' };
  }
  try {
    s = new URL(`http://${s}`).hostname;
  } catch {
    return { ok: false, error: 'This is not a valid hostname.' };
  }
  s = s.replace(/\.$/, '').toLowerCase();
  if (s.length > 253) return { ok: false, error: 'Hostname is longer than 253 characters.' };
  if (ipVersion(s)) return allowIp ? { ok: true, value: s } : { ok: false, error: 'Enter a domain name, not an IP address.' };
  const labels = s.split('.');
  if (labels.some((l) => !LABEL.test(l))) return { ok: false, error: 'Hostname contains an invalid label (use letters, digits, hyphens; max 63 characters each).' };
  if (/^\d+$/.test(labels[labels.length - 1])) return { ok: false, error: 'The top-level label cannot be numeric.' };
  return { ok: true, value: s };
}

/** Registrable-looking domain for RDAP: at least two labels. */
export function normalizeDomain(input) {
  const r = normalizeHostname(input);
  if (!r.ok) return r;
  if (!r.value.includes('.')) return { ok: false, error: 'Enter a full domain such as example.com.' };
  return r;
}

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.localdomain', '.home.arpa', '.lan', '.intranet', '.corp', '.private'];
const BLOCKED_NAMES = ['localhost', 'metadata', 'metadata.google.internal', 'instance-data'];

/** Name-based block for hosts that must never be fetched, before any DNS. */
export function isBlockedHostname(host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  return BLOCKED_NAMES.includes(h) || BLOCKED_SUFFIXES.some((s) => h.endsWith(s)) || !h.includes('.') && !ipVersion(h.replace(/^\[|\]$/g, ''));
}

/**
 * Syntactic and policy validation of a user supplied HTTP(S) URL. Does not do
 * DNS. A scheme-less input is rejected rather than guessed.
 * @returns {{ok:true,url:URL}|{ok:false,error:string}}
 */
export function validateHttpUrl(input) {
  if (typeof input !== 'string' || !input.trim()) return { ok: false, error: 'Enter a URL.' };
  const raw = input.trim();
  if (raw.length > LIMITS.maxUrlLength) return { ok: false, error: 'URL is too long.' };
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  if (/[\u0000-\u001f\u007f\s]/.test(raw)) return { ok: false, error: 'URL contains whitespace or control characters.' };
  let url;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: 'This is not a valid URL. Include the scheme, for example https://example.com.' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { ok: false, error: 'Only http:// and https:// URLs are supported.' };
  if (url.username || url.password) return { ok: false, error: 'URLs with embedded credentials are not allowed.' };
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (!ALLOWED_HTTP_PORTS.includes(port)) return { ok: false, error: `Port ${port} is not allowed. Allowed ports: ${ALLOWED_HTTP_PORTS.join(', ')}.` };
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const ip = classifyIp(host);
  if (ip) {
    if (!ip.public) return { ok: false, error: `Blocked: ${host} is a non-public address (${ip.category}).` };
  } else if (isBlockedHostname(host)) {
    return { ok: false, error: `Blocked: ${host} is not a public internet hostname.` };
  }
  url.hash = '';
  return { ok: true, url };
}

/** True when `ip` lies inside `cidr` (same IP family only). */
export function cidrContains(cidr, ip) {
  const [base, len] = cidr.split('/');
  const b = ipToBytes(base);
  const x = ipToBytes(ip);
  if (!b || !x || b.length !== x.length) return false;
  const prefix = Number(len);
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= b.length * 8 && inCidr(x, b, prefix);
}
