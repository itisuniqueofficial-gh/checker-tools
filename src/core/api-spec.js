// Single source for API behaviour (limits, cache) and documentation. Functions read
// the limits from here; docs, openapi.json and llms.txt are generated from it.
import { DNS_TYPE_LIST, DOH_PROVIDERS, PROPAGATION_TYPES } from './constants.js';
import { TOOLS } from '../catalog/index.js';

const providers = Object.keys(DOH_PROVIDERS);
const name = { name: 'name', required: true, description: 'Domain or hostname (IDN is converted to punycode).', example: 'example.com' };
const provider = { name: 'provider', required: false, description: 'DNS-over-HTTPS resolver.', enum: providers, default: 'cloudflare' };

export const API_LEGACY = [
  { id: 'dns', path: '/api/dns', tool: 'dns', limit: 60, cacheSeconds: 15, summary: 'DNS records over DNS-over-HTTPS',
    description: 'Queries one or more record types at the chosen public resolver. An IP address is accepted only with type PTR.',
    params: [name, { name: 'type', required: false, description: 'Comma-separated record types, or ALL.', enum: DNS_TYPE_LIST, default: 'A' }, provider],
    example: '/api/dns?name=example.com&type=A,MX' },
  { id: 'rdap', path: '/api/rdap', tool: 'rdap', limit: 20, cacheSeconds: 300, summary: 'Domain registration data via RDAP',
    description: 'Finds the RDAP server in the IANA bootstrap registry, queries the registry and, for thin registries, the registrar.',
    params: [name], example: '/api/rdap?name=example.com' },
  { id: 'headers', path: '/api/headers', tool: 'headers', limit: 20, cacheSeconds: 0, summary: 'HTTP response headers',
    description: 'Server-side request with SSRF protection. Redirects are followed manually and every hop is validated. Bodies are never read.',
    params: [{ name: 'url', required: true, description: 'Absolute http:// or https:// URL on ports 80, 443, 8080 or 8443.', example: 'https://example.com' }, { name: 'method', required: false, description: 'HTTP method.', enum: ['GET', 'HEAD'], default: 'GET' }],
    example: '/api/headers?url=https://example.com' },
  { id: 'status', path: '/api/status', tool: 'status', limit: 20, cacheSeconds: 0, summary: 'HTTP status and redirect chain',
    description: 'Same engine as /api/headers, returning status, timing, final URL and the redirect chain.',
    params: [{ name: 'url', required: true, description: 'Absolute http:// or https:// URL.', example: 'https://example.com' }],
    example: '/api/status?url=http://github.com' },
  { id: 'ssl', path: '/api/ssl', tool: 'ssl', limit: 10, cacheSeconds: 30, summary: 'TLS certificate chain',
    description: 'Performs a TLS 1.2 handshake and parses the certificate chain. Cloudflare-proxied hosts usually cannot be inspected.',
    params: [{ name: 'host', required: true, description: 'Hostname or public IP address.', example: 'github.com' }, { name: 'port', required: false, description: 'TLS port.', enum: ['443', '8443', '465', '993', '995', '636', '853'], default: '443' }],
    example: '/api/ssl?host=github.com' },
  { id: 'nameservers', path: '/api/nameservers', tool: 'nameservers', limit: 20, cacheSeconds: 30, summary: 'Nameservers and delegation',
    description: 'NS and SOA records, nameserver addresses, and the registry delegation from RDAP for comparison.',
    params: [name, provider], example: '/api/nameservers?name=cloudflare.com' },
  { id: 'ip', path: '/api/ip', tool: 'ip', limit: 30, cacheSeconds: 0, summary: 'IP classification, reverse DNS, ASN and network',
    description: 'Local classification, PTR, Team Cymru ASN data and RDAP network registration. Omit ip to inspect the caller.',
    params: [{ name: 'ip', required: false, description: 'IPv4 or IPv6 address.', example: '8.8.8.8' }], example: '/api/ip?ip=8.8.8.8' },
  { id: 'cname', path: '/api/cname', tool: 'cname', limit: 60, cacheSeconds: 15, summary: 'CNAME chain',
    description: 'Follows CNAME records hop by hop (maximum 10), then resolves the final name.',
    params: [name, provider], example: '/api/cname?name=www.github.com' },
  { id: 'propagation', path: '/api/propagation', tool: 'propagation', limit: 20, cacheSeconds: 5, summary: 'Resolver comparison',
    description: 'Queries five independent public resolvers and compares the answers. This is resolver agreement, not geographic propagation.',
    params: [name, { name: 'type', required: false, description: 'Record type.', enum: PROPAGATION_TYPES, default: 'A' }],
    example: '/api/propagation?name=example.com&type=A' },
];

/** One entry per generic server tool, derived from the tool catalog so docs, OpenAPI and llms.txt cannot drift from the code. */
export const API_CHECKS = TOOLS.filter((t) => t.mode === 'server').map((t) => ({
  id: t.id,
  path: `/api/check/${t.id}`,
  tool: t.id,
  limit: t.limit,
  cacheSeconds: t.cacheSeconds,
  summary: t.summary,
  description: t.description,
  params: t.fields.map((f) => ({
    name: f.name,
    required: Boolean(f.required),
    description: [f.label, f.hint].filter(Boolean).join('. '),
    ...(f.type === 'select' ? { enum: f.options.map((o) => String(typeof o === 'object' ? o.value : o)) } : {}),
    ...(f.default !== undefined ? { default: String(f.default) } : {}),
    ...(t.example?.[f.name] !== undefined ? { example: String(t.example[f.name]) } : {}),
  })),
  example: `/api/check/${t.id}?${new URLSearchParams(t.example || {}).toString()}`,
}));

export const API = [...API_LEGACY, ...API_CHECKS];
export const apiById = (id) => API.find((a) => a.id === id);
export const endpointOptions = (id) => {
  const a = apiById(id);
  return { name: a.id, limit: a.limit, cacheSeconds: a.cacheSeconds };
};

export const ERROR_CODES_EXTRA = {
  CHECK_TIMEOUT: [504, 'The check did not finish within 25 seconds.'],
  UNKNOWN_TOOL: [404, 'No checker with that id exists.'],
  PROVIDER_NOT_CONFIGURED: [503, 'The tool needs a third-party API key that the site owner has not configured. No data is fabricated.'],
  PROVIDER_RATE_LIMITED: [429, 'A third-party data provider is rate limiting requests.'],
  PROVIDER_ERROR: [502, 'A third-party data provider returned an error.'],
  SUBREQUEST_BUDGET: [429, 'The check needed more upstream requests than one call may use; the result is partial.'],
  TARGET_TOO_LARGE: [502, 'The target response exceeded the size limit and was only partly analysed.'],
};

export const ERROR_CODES_BASE = {
  INVALID_INPUT: [400, 'A parameter is missing or invalid.'],
  INVALID_TYPE: [400, 'Unsupported or too many record types.'],
  INVALID_PROVIDER: [400, 'Unknown resolver.'],
  URL_BLOCKED: [400, 'The destination is not a public internet address, or is otherwise not allowed.'],
  HOST_NOT_FOUND: [400, 'The hostname does not resolve.'],
  UNSUPPORTED_TLD: [404, 'The TLD has no RDAP service in the IANA bootstrap registry.'],
  CROSS_ORIGIN: [403, 'The API is for same-origin use only.'],
  RATE_LIMITED: [429, 'Too many requests; see the Retry-After header.'],
  RDAP_RATE_LIMITED: [429, 'The upstream RDAP server is rate limiting.'],
  RDAP_TIMEOUT: [502, 'The RDAP server did not answer in time.'],
  DNS_UNAVAILABLE: [502, 'DNS resolution failed, so the destination could not be validated.'],
  TLS_CONNECT_FAILED: [502, 'A TLS connection could not be opened.'],
  TLS_TIMEOUT: [504, 'The TLS handshake timed out.'],
  INTERNAL: [500, 'Unexpected server error.'],
};

export const ERROR_CODES = { ...ERROR_CODES_BASE, ...ERROR_CODES_EXTRA };
