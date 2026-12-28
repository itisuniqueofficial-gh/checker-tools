// Single source of truth for every security header the site sends.
// Used by the build (public/_headers for static files), by the API wrapper (Pages Functions responses),
// by scripts/check-headers.js and scripts/verify-headers.js, and by tests.
//
// Derived from what the application actually loads: same-origin scripts, one inline boot script (SHA-256 hash),
// one self-hosted font, one stylesheet and same-origin fetch() calls. Cloudflare Web Analytics is enabled on the
// hosting account, so its two origins are allowed and nothing else is.

export const ANALYTICS = {
  script: 'https://static.cloudflareinsights.com',
  connect: 'https://cloudflareinsights.com',
};

/**
 * CSP for HTML documents.
 * @param {string[]} scriptHashes `sha256-...` values of the only inline scripts that are allowed.
 */
export function documentCsp(scriptHashes) {
  const directives = {
    'default-src': ["'none'"],
    'script-src': ["'self'", ...scriptHashes.map((h) => `'${h}'`), ANALYTICS.script],
    'style-src': ["'self'"],
    'img-src': ["'self'"],
    'font-src': ["'self'"],
    'connect-src': ["'self'", ANALYTICS.connect],
    'media-src': ["'none'"],
    'object-src': ["'none'"],
    'frame-src': ["'none'"],
    // 'self' only: the regex tester runs user patterns in a same-origin Web Worker so catastrophic backtracking cannot freeze the page
    'worker-src': ["'self'"],
    'manifest-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'none'"],
    'frame-ancestors': ["'none'"],
    'upgrade-insecure-requests': [],
  };
  return Object.entries(directives).map(([name, values]) => (values.length ? `${name} ${values.join(' ')}` : name)).join('; ');
}

/** CSP for non-document resources and JSON: nothing may load or run, and nothing may frame them. */
export const RESOURCE_CSP = "default-src 'none'; frame-ancestors 'none'; sandbox";

/**
 * Powerful features the site never uses are disabled. `clipboard-write` is intentionally left at its default
 * (self) because the Copy buttons use navigator.clipboard.writeText. Only names Chromium recognises are listed,
 * so browsers do not log "unrecognized feature" warnings (a test enforces this).
 */
export const PERMISSIONS_POLICY = [
  'accelerometer', 'autoplay', 'camera', 'clipboard-read', 'display-capture', 'fullscreen', 'geolocation',
  'gyroscope', 'hid', 'idle-detection', 'magnetometer', 'microphone', 'midi', 'payment', 'picture-in-picture', 'publickey-credentials-get',
  'screen-wake-lock', 'serial', 'sync-xhr', 'usb', 'xr-spatial-tracking',
].map((f) => `${f}=()`).join(', ');

export const REFERRER_POLICY = 'same-origin';
// One year, host only. includeSubDomains is deliberately absent: the zone-level HSTS (which does include subdomains)
// is owned by the account owner, and checker-tools.pages.dev has no subdomains of ours to protect.
export const HSTS = 'max-age=31536000';

/** Headers every response (HTML, files, JSON) carries. */
export const COMMON_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': REFERRER_POLICY,
  'Strict-Transport-Security': HSTS,
};

/** Extra headers for HTML documents. COEP is intentionally not set: it would block the Cloudflare analytics beacon and nothing here needs cross-origin isolation. */
export const DOCUMENT_HEADERS = {
  'Permissions-Policy': PERMISSIONS_POLICY,
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Frame-Options': 'DENY',
  // Deprecated and can introduce XS-leaks in old browsers; "0" disables the legacy auditor explicitly.
  'X-XSS-Protection': '0',
};

/** Headers for the JSON API (Pages Functions). */
export const API_SECURITY_HEADERS = {
  ...COMMON_HEADERS,
  'Content-Security-Policy': RESOURCE_CSP,
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': PERMISSIONS_POLICY,
  'X-Frame-Options': 'DENY',
  'X-Robots-Tag': 'noindex',
};

/** Parse a CSP string into { directive: [values] }. */
export function parseCsp(csp) {
  return Object.fromEntries(csp.split(';').map((d) => d.trim()).filter(Boolean).map((d) => { const [name, ...values] = d.split(/\s+/); return [name, values]; }));
}

export const REQUIRED_DIRECTIVES = ['default-src', 'script-src', 'style-src', 'font-src', 'img-src', 'connect-src', 'media-src', 'object-src', 'base-uri', 'form-action', 'frame-ancestors'];

/** Returns a list of problems with a CSP string (empty when it meets the project's rules). */
export function lintCsp(csp) {
  const problems = [];
  const d = parseCsp(csp);
  for (const name of REQUIRED_DIRECTIVES) if (!(name in d)) problems.push(`missing ${name}`);
  for (const [name, values] of Object.entries(d)) {
    for (const v of values) {
      if (/^'unsafe-(inline|eval|hashes)'$/.test(v)) problems.push(`${name} contains ${v}`);
      if (v === '*' || /^https?:$/.test(v) || v === 'data:' || v === 'blob:' || v === 'filesystem:') problems.push(`${name} contains over-broad source ${v}`);
      if (/^https?:\/\/\*/.test(v)) problems.push(`${name} contains wildcard host ${v}`);
      if (/^http:\/\//.test(v)) problems.push(`${name} allows insecure origin ${v}`);
    }
  }
  if (d['default-src']?.join(' ') !== "'none'") problems.push("default-src must be 'none'");
  if (d['object-src']?.join(' ') !== "'none'") problems.push("object-src must be 'none'");
  if (d['base-uri']?.join(' ') !== "'none'") problems.push("base-uri must be 'none'");
  if (d['frame-ancestors']?.join(' ') !== "'none'") problems.push("frame-ancestors must be 'none'");
  return problems;
}
