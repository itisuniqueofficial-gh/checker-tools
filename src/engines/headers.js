// Pure header analysis shared by the website, security and crawler tools. No I/O: input is header data, output is facts and findings.
import { finding } from '../core/report.js';

/** Parse a comma separated header value into trimmed tokens, respecting quoted strings. */
export function splitHeaderList(value) {
  const out = [];
  let cur = '';
  let quoted = false;
  for (const ch of String(value ?? '')) {
    if (ch === '"') quoted = !quoted;
    if (ch === ',' && !quoted) { out.push(cur.trim()); cur = ''; } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** `max-age=3600, public` -> { 'max-age': 3600, public: true } */
export function parseCacheControl(value) {
  const out = {};
  for (const part of splitHeaderList(value)) {
    const [k, ...rest] = part.split('=');
    const key = k.trim().toLowerCase();
    if (!key) continue;
    const raw = rest.join('=').trim().replace(/^"|"$/g, '');
    out[key] = rest.length ? (/^\d+$/.test(raw) ? Number(raw) : raw) : true;
  }
  return out;
}

/**
 * Facts and findings about how a response may be cached. `h` is a lowercase header map (string values).
 * Thresholds are stated in the findings; none of this is a score.
 */
export function analyzeCache(h, { contentType = '' } = {}) {
  const cc = parseCacheControl(h['cache-control']);
  const findings = [];
  const age = h.age !== undefined ? Number(h.age) : null;
  const expires = h.expires ? Date.parse(h.expires) : null;
  const date = h.date ? Date.parse(h.date) : Date.now();
  const sMax = typeof cc['s-maxage'] === 'number' ? cc['s-maxage'] : null;
  const max = typeof cc['max-age'] === 'number' ? cc['max-age'] : null;
  let lifetime = null;
  let basis = null;
  if (max !== null) { lifetime = max; basis = 'Cache-Control: max-age'; } else if (expires !== null && !Number.isNaN(expires)) { lifetime = Math.max(0, Math.round((expires - date) / 1000)); basis = 'Expires header'; }
  const hasValidator = Boolean(h.etag || h['last-modified']);
  const isStaticType = /^(image|font)\/|text\/css|javascript|application\/(wasm|font)/i.test(contentType);
  const noStore = cc['no-store'] === true;
  const noCache = cc['no-cache'] === true;

  if (!h['cache-control'] && !h.expires) {
    findings.push(finding('low', 'No explicit caching policy', { evidence: 'Neither Cache-Control nor Expires was sent.', remediation: 'Send Cache-Control with an explicit max-age (or no-store for private data). Without it, caches apply heuristic freshness that you do not control.' }));
  }
  if (h.expires && Number.isNaN(expires)) findings.push(finding('low', 'Invalid Expires header', { evidence: `Expires: ${h.expires}`, remediation: 'Use an HTTP-date such as "Wed, 21 Oct 2026 07:28:00 GMT", or rely on Cache-Control: max-age.' }));
  if (noStore && isStaticType) findings.push(finding('medium', 'Static asset marked no-store', { evidence: `${contentType} is sent with Cache-Control: no-store, so browsers and CDNs cannot reuse it.`, remediation: 'Use a long max-age with fingerprinted file names for static assets.' }));
  if (!noStore && !noCache && lifetime === 0 && isStaticType) findings.push(finding('low', 'Static asset with zero freshness lifetime', { evidence: `${basis} gives 0 seconds for ${contentType}.`, remediation: 'Give fingerprinted static assets a long max-age (for example 31536000) and mark them immutable.' }));
  if (!noStore && lifetime !== null && lifetime > 0 && !hasValidator) findings.push(finding('info', 'Cacheable response without a validator', { evidence: 'No ETag or Last-Modified was sent, so once the response expires clients must download it again instead of revalidating.', remediation: 'Send an ETag or Last-Modified header so clients can use conditional requests.' }));
  if (cc.public && cc.private) findings.push(finding('low', 'Contradictory Cache-Control', { evidence: `Cache-Control: ${h['cache-control']} contains both public and private.`, remediation: 'Choose one: public for shared caches, private for per-user content.' }));
  if (cc['must-revalidate'] && lifetime === 0 && !noStore && !noCache) findings.push(finding('info', 'Always revalidated', { evidence: 'max-age=0 with must-revalidate means every use triggers a conditional request. This is correct for frequently changing HTML.' }));
  if (h.vary && h.vary.trim() === '*') findings.push(finding('medium', 'Vary: * defeats shared caching', { evidence: 'Vary: * tells caches the response varies on everything, so it cannot be reused.', remediation: 'List only the request headers that really change the response, for example Vary: Accept-Encoding.' }));
  if (h.pragma && /no-cache/i.test(h.pragma) && !h['cache-control']) findings.push(finding('info', 'Only the obsolete Pragma header is used', { evidence: `Pragma: ${h.pragma}`, remediation: 'Pragma is an HTTP/1.0 request header. Use Cache-Control instead.' }));
  if (sMax !== null && max !== null && sMax < max) findings.push(finding('info', 'Shared caches revalidate sooner than browsers', { evidence: `s-maxage=${sMax} is shorter than max-age=${max}.` }));

  return {
    directives: cc,
    lifetimeSeconds: lifetime,
    lifetimeBasis: basis,
    sharedLifetimeSeconds: sMax ?? lifetime,
    age,
    remainingSeconds: lifetime !== null && age !== null ? Math.max(0, lifetime - age) : null,
    validators: { etag: h.etag || null, lastModified: h['last-modified'] || null },
    vary: h.vary || null,
    cacheable: !noStore && !(cc.private === true && !cc.public) ? (noCache ? 'revalidate-each-time' : lifetime !== 0 ? 'yes' : 'revalidate-each-time') : noStore ? 'no' : 'browser-only',
    findings,
  };
}

const CDN_SIGNATURES = [
  { name: 'Cloudflare', test: (h) => h['cf-ray'] || /cloudflare/i.test(h.server || '') },
  { name: 'Fastly', test: (h) => h['x-served-by']?.includes('cache-') || /fastly/i.test(h.via || '') || h['x-fastly-request-id'] },
  { name: 'Amazon CloudFront', test: (h) => h['x-amz-cf-id'] || /cloudfront/i.test(h.via || '') || /cloudfront/i.test(h['x-cache'] || '') },
  { name: 'Akamai', test: (h) => h['x-akamai-transformed'] || /akamai/i.test(h.server || '') || h['akamai-grn'] },
  { name: 'Vercel', test: (h) => h['x-vercel-id'] || /vercel/i.test(h.server || '') },
  { name: 'Netlify', test: (h) => h['x-nf-request-id'] || /netlify/i.test(h.server || '') },
  { name: 'Google Cloud CDN', test: (h) => /google frontend|gws/i.test(h.server || '') && h.via },
  { name: 'Azure Front Door / CDN', test: (h) => h['x-azure-ref'] || h['x-msedge-ref'] },
  { name: 'Bunny CDN', test: (h) => /bunnycdn/i.test(h.server || '') || h['cdn-pullzone'] },
  { name: 'GitHub Pages / Fastly', test: (h) => /github\.com/i.test(h.server || '') && h['x-github-request-id'] },
];

/** CDNs detected from response headers (evidence only; absence of a signature proves nothing). */
export function detectCdn(h) {
  return CDN_SIGNATURES.filter((c) => c.test(h)).map((c) => c.name);
}

/** The cache-status headers CDNs expose, as { header, value } pairs. */
export function cacheStatusHeaders(h) {
  return ['cf-cache-status', 'x-cache', 'x-cache-hits', 'x-served-by', 'x-vercel-cache', 'x-nf-cache', 'x-fastly-request-id', 'cdn-cache', 'x-proxy-cache', 'age', 'via']
    .filter((k) => h[k] !== undefined).map((k) => ({ header: k, value: String(h[k]) }));
}

/** `h3=":443"; ma=86400, h3-29=":443"` -> [{ protocol: 'h3', authority: ':443', maxAge: 86400 }] */
export function parseAltSvc(value) {
  if (!value || /^clear$/i.test(value.trim())) return [];
  return splitHeaderList(value).map((entry) => {
    const [first, ...params] = entry.split(';').map((s) => s.trim());
    const m = /^([^=]+)="?([^"]*)"?$/.exec(first);
    if (!m) return null;
    const maTxt = params.find((p) => p.toLowerCase().startsWith('ma='));
    return { protocol: decodeURIComponent(m[1]), authority: m[2], maxAge: maTxt ? Number(maTxt.slice(3)) : 86400 };
  }).filter(Boolean);
}

/** Strict-Transport-Security parser. */
export function parseHsts(value) {
  if (!value) return null;
  const out = { raw: value, maxAge: null, includeSubDomains: false, preload: false, unknown: [] };
  for (const part of value.split(';').map((p) => p.trim()).filter(Boolean)) {
    const [k, v] = part.split('=');
    const key = k.toLowerCase();
    if (key === 'max-age') out.maxAge = /^"?\d+"?$/.test((v || '').trim()) ? Number(v.replace(/"/g, '')) : NaN;
    else if (key === 'includesubdomains') out.includeSubDomains = true;
    else if (key === 'preload') out.preload = true;
    else out.unknown.push(part);
  }
  return out;
}

/** Compression facts for one request. */
export function classifyEncoding(contentEncoding) {
  const v = (contentEncoding || '').toLowerCase().trim();
  if (!v || v === 'identity') return 'none';
  if (v.includes('br')) return 'br';
  if (v.includes('zstd')) return 'zstd';
  if (v.includes('gzip') || v.includes('x-gzip')) return 'gzip';
  if (v.includes('deflate')) return 'deflate';
  return v;
}

export const COMPRESSIBLE_TYPE = /^text\/|json|javascript|xml|svg|wasm|font\/(ttf|otf)|vnd\.ms-fontobject|x-font/i;

/**
 * CORS analysis from probe results.
 * @param {{label:string, origin:string|null, status:number|null, headers:Record<string,string>}[]} probes
 */
export function analyzeCors(probes, { testOrigin }) {
  const findings = [];
  const by = Object.fromEntries(probes.map((p) => [p.label, p]));
  const acao = (p) => p?.headers?.['access-control-allow-origin'];
  const acac = (p) => /^true$/i.test(p?.headers?.['access-control-allow-credentials'] || '');
  const vary = (p) => (p?.headers?.vary || '').toLowerCase();
  const main = by.simple;
  const reflected = by.other && acao(by.other) && acao(by.other) === by.other.origin;
  const reflectsTest = main && acao(main) && acao(main) === testOrigin;
  const wildcard = main && acao(main) === '*';
  const nullAllowed = by.null && acao(by.null) === 'null';

  if (wildcard && acac(main)) findings.push(finding('high', 'Wildcard origin combined with credentials', { evidence: 'Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.', remediation: 'Browsers reject this combination; return a specific allowed origin instead of * when credentials are needed.' }));
  if (reflected && acac(by.other)) findings.push(finding('high', 'Arbitrary origins are reflected with credentials allowed', { evidence: `A random origin (${by.other.origin}) was echoed in Access-Control-Allow-Origin while Access-Control-Allow-Credentials was true.`, remediation: 'Validate the Origin header against an allow-list before echoing it. Any website can read authenticated responses when this is reflected.' }));
  else if (reflected) findings.push(finding('medium', 'Arbitrary origins are reflected', { evidence: `A random origin (${by.other.origin}) was echoed in Access-Control-Allow-Origin.`, remediation: 'If the resource is public use * explicitly; if not, validate the Origin against an allow-list.' }));
  if (nullAllowed && acac(by.null)) findings.push(finding('high', 'The "null" origin is allowed with credentials', { evidence: 'Origin: null was echoed with Access-Control-Allow-Credentials: true. Sandboxed iframes and local files send this origin.', remediation: 'Never allow the null origin on credentialed endpoints.' }));
  else if (nullAllowed) findings.push(finding('medium', 'The "null" origin is allowed', { evidence: 'Origin: null was echoed in Access-Control-Allow-Origin.', remediation: 'Remove null from the allow-list unless sandboxed documents genuinely need access.' }));
  if (!wildcard && (reflectsTest || reflected) && !vary(main).includes('origin')) findings.push(finding('low', 'Dynamic Access-Control-Allow-Origin without Vary: Origin', { evidence: 'The allowed origin changes per request but the response does not send Vary: Origin.', remediation: 'Add Vary: Origin so caches do not serve one origin\'s CORS headers to another origin.' }));
  if (wildcard && !acac(main)) findings.push(finding('info', 'Resource is readable by any website', { evidence: 'Access-Control-Allow-Origin: * without credentials. This is normal for public APIs, fonts and open data.' }));
  const pre = by.preflight;
  if (pre && pre.status !== null && (pre.status < 200 || pre.status >= 300)) findings.push(finding('medium', 'Preflight request was not successful', { evidence: `OPTIONS returned HTTP ${pre.status}.`, remediation: 'Answer OPTIONS requests with 204 (or 200) and the Access-Control-Allow-* headers for cross-origin calls that need a preflight.' }));
  return { findings, verdict: { wildcard: Boolean(wildcard), reflectsAnyOrigin: Boolean(reflected), allowsNull: Boolean(nullAllowed), credentials: acac(main), allowsTestOrigin: Boolean(wildcard || reflectsTest) } };
}
