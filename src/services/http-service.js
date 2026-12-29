// SSRF-guarded outbound HTTP. One redirect-following engine (requestChain) serves every tool that talks to a user supplied URL:
// headers, status, redirects, page analysis, CORS, caching, compression, exposed-file probes and so on.
import { LIMITS } from '../core/constants.js';
import { AppError, classifyNetworkError } from '../core/error-handler.js';
import { classifyIp, validateHttpUrl } from '../core/validators.js';
import { resolveAddresses } from './dns-service.js';

export const DEFAULT_USER_AGENT = 'CheckerTools/1.0 (+https://github.com/itisuniqueofficial-gh/checker-tools)';
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
const METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Request headers a caller may add. Everything else is rejected so the service can never be used as a general proxy or to
 * smuggle credentials: only headers that change how a response is produced for diagnostic purposes are accepted.
 */
const ALLOWED_EXTRA_HEADERS = new Set(['origin', 'access-control-request-method', 'access-control-request-headers', 'accept-encoding', 'accept-language', 'accept', 'range', 'if-none-match', 'if-modified-since', 'cache-control']);

function checkExtraHeaders(extra = {}) {
  const out = {};
  for (const [k, v] of Object.entries(extra)) {
    const name = k.toLowerCase();
    if (!ALLOWED_EXTRA_HEADERS.has(name)) throw new AppError('INVALID_INPUT', `Request header "${k}" is not allowed.`, 400);
    const value = String(v);
    if (value.length > 512 || /[\r\n]/.test(value) || value.includes('\0')) throw new AppError('INVALID_INPUT', `Request header "${k}" has an invalid value.`, 400);
    out[name] = value;
  }
  return out;
}

const stripDots = (h) => h.toLowerCase().replace(/\.+$/, '');
const hostSet = (selfHost) => new Set([].concat(selfHost || []).map(stripDots));
/** The service's own hosts, including Pages preview aliases (<hash>.checker-tools.pages.dev), are never requested. */
const isSelf = (host, selfHost) => {
  const h = stripDots(host);
  const set = hostSet(selfHost);
  if (set.has(h)) return true;
  for (const s of set) if (s.endsWith('.pages.dev') && h.endsWith(`.${s}`)) return true;
  return false;
};

/**
 * Validate a URL and ensure every address its hostname resolves to is public.
 * Throws AppError(URL_BLOCKED | INVALID_INPUT | DNS_UNAVAILABLE | HOST_NOT_FOUND).
 */
export async function assertSafeUrl(input, { resolver = resolveAddresses, selfHost } = {}) {
  const v = validateHttpUrl(input);
  if (!v.ok) throw new AppError(v.error.startsWith('Blocked') ? 'URL_BLOCKED' : 'INVALID_INPUT', v.error, 400);
  const url = v.url;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isSelf(host, selfHost)) throw new AppError('URL_BLOCKED', 'Blocked: this service will not request itself.', 400);
  if (classifyIp(host)) return { url, addresses: [host] };
  const res = await resolver(host);
  if (!res.addresses.length) {
    const conclusive = ['NOERROR', 'NXDOMAIN'].includes(res.a.status) && ['NOERROR', 'NXDOMAIN'].includes(res.aaaa.status);
    if (!conclusive) throw new AppError('DNS_UNAVAILABLE', 'DNS resolution failed, so the destination could not be validated.', 502);
    throw new AppError('HOST_NOT_FOUND', `${host} does not resolve to any address.`, 400);
  }
  const bad = res.addresses.find((ip) => !classifyIp(ip)?.public);
  if (bad) throw new AppError('URL_BLOCKED', `Blocked: ${host} resolves to a non-public address (${classifyIp(bad)?.category ?? 'invalid'}).`, 400);
  return { url, addresses: res.addresses };
}

/** Read at most `max` bytes, cancelling the stream afterwards. Never throws for oversize: reports `truncated`. */
export async function readCapped(response, max) {
  if (!response.body) return { bytes: new Uint8Array(0), truncated: false };
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.byteLength > max) {
      chunks.push(value.subarray(0, max - total));
      total = max;
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  const bytes = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { bytes.set(c, off); off += c.byteLength; }
  return { bytes, truncated };
}

/** Decode with the charset declared in Content-Type when the runtime supports it, UTF-8 otherwise. */
export function decodeBody(bytes, contentType) {
  const charset = /charset=["']?([\w-]+)/i.exec(contentType || '')?.[1];
  try {
    return new TextDecoder(charset || 'utf-8').decode(bytes);
  } catch {
    return new TextDecoder('utf-8').decode(bytes);
  }
}

const lowerMap = (headers, setCookies) => {
  const map = {};
  for (const [k, v] of headers) if (k !== 'set-cookie') map[k] = v;
  if (setCookies.length) map['set-cookie'] = setCookies;
  return map;
};

/**
 * Perform a request, following redirects manually so each hop is validated. Response bodies of intermediate hops are never read.
 * The final body is read (up to `readBody.maxBytes`) only when `readBody` is set.
 *
 * Limitation: the runtime resolves DNS itself when it connects, so a hostile authoritative server could answer differently
 * between our check and the connection. Cloudflare's network also refuses connections to private ranges, which is the backstop.
 *
 * @param {string} input
 * @param {object} [o]
 * @param {'GET'|'HEAD'|'OPTIONS'} [o.method]
 * @param {Record<string,string>} [o.headers] only names in ALLOWED_EXTRA_HEADERS
 * @param {string} [o.userAgent]
 * @param {boolean} [o.followRedirects]
 * @param {{maxBytes:number}} [o.readBody]
 * @param {boolean} [o.soft] the URL came from fetched content (a link, an image, a sitemap entry), not from the user: a blocked
 *   or invalid first hop is reported in `error` like any later hop instead of being thrown, so one bad link cannot abort a scan.
 */
export async function requestChain(input, {
  method = 'GET', headers: extra, userAgent = DEFAULT_USER_AGENT, followRedirects = true, readBody,
  fetchFn = fetch, resolver, selfHost, timeoutMs = LIMITS.httpTimeoutMs, maxRedirects = LIMITS.maxRedirects, signal, soft = false,
} = {}) {
  if (!METHODS.has(method)) throw new AppError('INVALID_INPUT', 'Method must be GET, HEAD or OPTIONS.', 400);
  const added = checkExtraHeaders(extra);
  const overall = Date.now();
  const chain = [];
  let current = input;
  let finalResponse = null;
  let error = null;
  let body = null;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    let safe;
    try {
      safe = await assertSafeUrl(current, { resolver, selfHost });
    } catch (err) {
      // Running out of subrequests is not a property of the target: it must reach the handler, which reports "not checked".
      if (err.code === 'SUBREQUEST_BUDGET') throw err;
      if (hop === 0 && !soft && err.code !== 'HOST_NOT_FOUND') throw err;
      const category = { HOST_NOT_FOUND: 'DNS', DNS_UNAVAILABLE: 'DNS' }[err.code] || 'BLOCKED';
      error = { category, message: err.message, hop };
      chain.push({ url: current, status: null, error: error.message });
      break;
    }
    const started = Date.now();
    let res;
    try {
      const abort = AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(signal ? [signal] : [])]);
      res = await fetchFn(safe.url.toString(), {
        method,
        redirect: 'manual',
        headers: { 'user-agent': userAgent, accept: '*/*', 'accept-encoding': 'identity', ...added },
        signal: abort,
      });
    } catch (err) {
      if (err?.code === 'SUBREQUEST_BUDGET') throw err;
      error = { ...classifyNetworkError(err), hop };
      chain.push({ url: safe.url.toString(), status: null, error: error.message, timeMs: Date.now() - started });
      break;
    }
    const timeMs = Date.now() - started;
    const location = res.headers.get('location');
    const isRedirect = followRedirects && REDIRECT_CODES.has(res.status) && location;
    const entry = { url: safe.url.toString(), status: res.status, statusText: res.statusText || '', timeMs, location: location || undefined };
    if (isRedirect || !readBody || method === 'HEAD') await res.body?.cancel().catch(() => {});
    chain.push(entry);
    if (isRedirect) {
      if (hop === maxRedirects) {
        error = { category: 'REDIRECT_LIMIT', message: `Stopped after ${maxRedirects} redirects.`, hop };
        finalResponse = res;
        break;
      }
      try {
        current = new URL(location, safe.url).toString();
      } catch {
        error = { category: 'INVALID_REDIRECT', message: 'The server sent an invalid Location header.', hop };
        finalResponse = res;
        break;
      }
      if (chain.some((c) => c.url === current)) {
        error = { category: 'REDIRECT_LOOP', message: 'The redirect chain loops back to a URL already visited.', hop };
        finalResponse = res;
        break;
      }
      continue;
    }
    finalResponse = res;
    if (readBody && method !== 'HEAD') {
      try {
        const { bytes, truncated } = await readCapped(res, readBody.maxBytes);
        body = { text: decodeBody(bytes, res.headers.get('content-type')), bytes: bytes.byteLength, truncated, bytesRaw: bytes };
        entry.bodyTimeMs = Date.now() - started;
      } catch (err) {
        error = { ...classifyNetworkError(err), hop };
      }
    }
    break;
  }

  const last = chain[chain.length - 1];
  // Runtimes differ: some iterate each Set-Cookie separately, others join them. Use getSetCookie() as the one source so every
  // cookie appears exactly once.
  const entries = finalResponse ? [...finalResponse.headers.entries()] : [];
  const setCookies = finalResponse?.headers.getSetCookie ? finalResponse.headers.getSetCookie() : entries.filter(([k]) => k === 'set-cookie').map(([, v]) => v);
  const headers = [...entries.filter(([k]) => k !== 'set-cookie'), ...setCookies.map((c) => ['set-cookie', c])].slice(0, LIMITS.maxHeaderCount);
  const type = finalResponse?.headers.get('content-type') || null;
  return {
    requestedUrl: input,
    method,
    finalUrl: finalResponse ? last.url : null,
    status: finalResponse ? finalResponse.status : null,
    statusText: finalResponse?.statusText || '',
    contentType: type,
    contentLength: finalResponse?.headers.get('content-length') ? Number(finalResponse.headers.get('content-length')) : null,
    redirectCount: chain.filter((c) => c.status && REDIRECT_CODES.has(c.status) && c.location).length,
    chain,
    headers,
    headerMap: lowerMap(headers, setCookies),
    setCookies,
    body,
    responseTimeMs: finalResponse ? last.timeMs : null,
    totalTimeMs: Date.now() - overall,
    error,
    note: 'Only response headers are read unless a tool analyses the page; some sites return different headers to automated clients.',
  };
}

/** Backwards-compatible header/status trace: no body is read and a note is attached (used by the headers and status tools). */
export async function traceHttp(input, options = {}) {
  if (options.method && !['GET', 'HEAD'].includes(options.method)) throw new AppError('INVALID_INPUT', 'Method must be GET or HEAD.', 400);
  const r = await requestChain(input, options);
  const { headerMap, setCookies, body, ...rest } = r;
  void headerMap; void setCookies; void body;
  return { ...rest, note: 'Only response headers are read; bodies are discarded. Some sites return different headers to automated clients.' };
}
