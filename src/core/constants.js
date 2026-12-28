// Shared constants used by the browser, the build script and Pages Functions.

export const SITE = {
  name: 'Checker Tools',
  url: 'https://checker.itisuniqueofficial.com',
  repo: 'https://github.com/itisuniqueofficial-gh/checker-tools',
  description: 'Free DNS, RDAP, HTTP, TLS and IP diagnostic tools that run real queries.',
};

export const DNS_TYPES = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33,
  DS: 43, DNSKEY: 48, HTTPS: 65, TLSA: 52, CAA: 257,
};
export const DNS_TYPE_NAMES = Object.fromEntries(Object.entries(DNS_TYPES).map(([k, v]) => [v, k]));
export const DNS_TYPE_LIST = Object.keys(DNS_TYPES);
export const PROPAGATION_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];

export const DNS_RCODES = {
  0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED',
};

// DNS-over-HTTPS JSON providers. `location` is deliberately absent: these are
// anycast services and the answering site cannot be verified from a JSON reply.
export const DOH_PROVIDERS = {
  cloudflare: { label: 'Cloudflare (1.1.1.1)', operator: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query' },
  google: { label: 'Google Public DNS (8.8.8.8)', operator: 'Google', url: 'https://dns.google/resolve' },
  adguard: { label: 'AdGuard DNS', operator: 'AdGuard', url: 'https://dns.adguard-dns.com/resolve' },
  nextdns: { label: 'NextDNS', operator: 'NextDNS', url: 'https://dns.nextdns.io/dns-query' },
  dnssb: { label: 'DNS.SB', operator: 'DNS.SB', url: 'https://doh.sb/dns-query' },
};
export const DEFAULT_PROVIDER = 'cloudflare';

export const LIMITS = {
  dnsTimeoutMs: 5000,
  rdapTimeoutMs: 8000,
  httpTimeoutMs: 8000,
  tlsTimeoutMs: 8000,
  maxRedirects: 10,
  maxTypesPerRequest: 14,
  maxUrlLength: 2048,
  maxResponseBytes: 1024 * 1024, // upper bound for any upstream JSON body we parse
  maxHeaderCount: 200,
  rateLimitPerMinute: 60,
  bootstrapTtlMs: 24 * 60 * 60 * 1000,
};

export const ALLOWED_HTTP_PORTS = [80, 443, 8080, 8443];

export const SECURITY_HEADERS = [
  'strict-transport-security', 'content-security-policy', 'x-content-type-options',
  'x-frame-options', 'referrer-policy', 'permissions-policy',
  'cross-origin-opener-policy', 'cross-origin-resource-policy', 'cross-origin-embedder-policy',
];
export const CACHE_HEADERS = ['cache-control', 'expires', 'etag', 'last-modified', 'age', 'vary', 'pragma', 'cf-cache-status', 'x-cache'];
export const CORS_HEADERS_PREFIX = 'access-control-';
