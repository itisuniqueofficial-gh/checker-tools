// SSRF-guarded outbound HTTP inspection. Used by the headers and status tools
// and by the RDAP service when it follows registry-supplied links.
import { LIMITS } from '../core/constants.js';
import { AppError, classifyNetworkError } from '../core/error-handler.js';
import { classifyIp, validateHttpUrl } from '../core/validators.js';
import { resolveAddresses } from './dns-service.js';

const USER_AGENT = 'CheckerTools/1.0 (+https://github.com/itisuniqueofficial-gh/checker-tools)';
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

/**
 * Validate a URL and ensure every address its hostname resolves to is public.
 * Throws AppError(URL_BLOCKED | INVALID_INPUT | DNS_UNAVAILABLE). A host that
 * does not exist throws HOST_NOT_FOUND so callers can report it as a DNS error.
 */
export async function assertSafeUrl(input, { resolver = resolveAddresses, selfHost } = {}) {
  const v = validateHttpUrl(input);
  if (!v.ok) throw new AppError(v.error.startsWith('Blocked') ? 'URL_BLOCKED' : 'INVALID_INPUT', v.error, 400);
  const url = v.url;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (selfHost && host === selfHost) throw new AppError('URL_BLOCKED', 'Blocked: this service will not request itself.', 400);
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

/**
 * Perform a request while following redirects manually so each hop is
 * validated. Response bodies are never read: the stream is cancelled after the
 * headers arrive, which bounds memory and transfer.
 *
 * Limitation: the runtime resolves DNS itself when it connects, so a hostile
 * authoritative server could answer differently between our check and the
 * connection. Cloudflare's network also refuses connections to private
 * ranges, which is the backstop; see README "Security".
 */
export async function traceHttp(input, { method = 'GET', fetchFn = fetch, resolver, selfHost, timeoutMs = LIMITS.httpTimeoutMs, maxRedirects = LIMITS.maxRedirects, signal } = {}) {
  if (!['GET', 'HEAD'].includes(method)) throw new AppError('INVALID_INPUT', 'Method must be GET or HEAD.', 400);
  const overall = Date.now();
  const chain = [];
  let current = input;
  let finalResponse = null;
  let error = null;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    let safe;
    try {
      safe = await assertSafeUrl(current, { resolver, selfHost });
    } catch (err) {
      if (hop === 0 && err.code !== 'HOST_NOT_FOUND') throw err;
      const category = err.code === 'HOST_NOT_FOUND' ? 'DNS' : 'BLOCKED';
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
        headers: { 'user-agent': USER_AGENT, accept: '*/*', 'accept-encoding': 'identity' },
        signal: abort,
      });
    } catch (err) {
      error = { ...classifyNetworkError(err), hop };
      chain.push({ url: safe.url.toString(), status: null, error: error.message, timeMs: Date.now() - started });
      break;
    }
    const timeMs = Date.now() - started;
    const location = res.headers.get('location');
    await res.body?.cancel().catch(() => {});
    chain.push({ url: safe.url.toString(), status: res.status, statusText: res.statusText || '', timeMs, location: location || undefined });
    if (REDIRECT_CODES.has(res.status) && location) {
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
    break;
  }

  const last = chain[chain.length - 1];
  const headers = finalResponse ? [...finalResponse.headers.entries()].slice(0, LIMITS.maxHeaderCount) : [];
  if (finalResponse?.headers.getSetCookie) {
    const cookies = finalResponse.headers.getSetCookie();
    if (cookies.length > 1) {
      const idx = headers.findIndex(([k]) => k === 'set-cookie');
      if (idx >= 0) headers.splice(idx, 1, ...cookies.map((c) => ['set-cookie', c]));
    }
  }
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
    responseTimeMs: finalResponse ? last.timeMs : null,
    totalTimeMs: Date.now() - overall,
    error,
    note: 'Only response headers are read; bodies are discarded. Some sites return different headers to automated clients.',
  };
}
