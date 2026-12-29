// Server-side response helpers, rate limiting and the shared endpoint wrapper.
import { AppError, errorBody } from './error-handler.js';
import { LIMITS } from './constants.js';
import { API_SECURITY_HEADERS } from './security-headers.js';

export const API_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  ...API_SECURITY_HEADERS,
};

export function jsonResponse(body, { status = 200, cacheSeconds = 0, extra = {} } = {}) {
  const cache = cacheSeconds > 0 && status === 200 ? `public, max-age=${cacheSeconds}` : 'no-store';
  return new Response(JSON.stringify(body), { status, headers: { ...API_HEADERS, 'cache-control': cache, ...extra } });
}

/**
 * A response served from the edge cache is not a live result: say so in the body (`cache.hit`, when it was generated
 * and how old it is) and in an `x-checker-cache: HIT` header, so the page can tell the user. Only deterministic
 * public data is ever cached, for at most the endpoint's `cacheSeconds`.
 */
export async function markCached(hit, cacheSeconds) {
  let body;
  try { body = await hit.json(); } catch { return hit; }
  const generated = Date.parse(body.generatedAt);
  const ageSeconds = Number.isFinite(generated) ? Math.max(0, Math.round((Date.now() - generated) / 1000)) : null;
  return jsonResponse({ ...body, cache: { hit: true, generatedAt: body.generatedAt ?? null, ageSeconds, maxAgeSeconds: cacheSeconds } }, { cacheSeconds, extra: { 'x-checker-cache': 'HIT' } });
}

const buckets = new Map();

/**
 * Fixed-window per-client limiter held in isolate memory. It is best effort:
 * every isolate keeps its own counters. Pair it with a Cloudflare WAF rate
 * limiting rule for hard limits (see README).
 */
export function rateLimit(key, { limit = LIMITS.rateLimitPerMinute, windowMs = 60000, now = Date.now() } = {}) {
  if (buckets.size > 5000) buckets.clear();
  let b = buckets.get(key);
  if (!b || b.resetAt <= now) {
    b = { count: 0, resetAt: now + windowMs };
    buckets.set(key, b);
  }
  b.count += 1;
  return { allowed: b.count <= limit, remaining: Math.max(0, limit - b.count), retryAfter: Math.ceil((b.resetAt - now) / 1000) };
}
export const resetRateLimits = () => buckets.clear();

/**
 * Wrap an endpoint implementation.
 * @param {(ctx:{url:URL, params:URLSearchParams, request:Request, env:object, signal:AbortSignal})=>Promise<object>} run
 * @param {{name:string, cacheSeconds?:number, limit?:number}} opts
 */
export function createEndpoint(run, optionsOrResolver = {}) {
  return async function onRequest(context) {
    const { request, env = {} } = context;
    let name = 'api';
    try {
      const resolved = typeof optionsOrResolver === 'function' ? optionsOrResolver(context) : optionsOrResolver;
      name = resolved.name;
      const { cacheSeconds = 0, limit = LIMITS.rateLimitPerMinute } = resolved;
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: { ...API_HEADERS, allow: 'GET, HEAD, OPTIONS' } });
      if (request.method !== 'GET' && request.method !== 'HEAD') throw new AppError('METHOD_NOT_ALLOWED', 'Use GET.', 405);
      const url = new URL(request.url);
      const origin = request.headers.get('origin');
      if ((origin && origin !== url.origin) || request.headers.get('sec-fetch-site') === 'cross-site') {
        throw new AppError('CROSS_ORIGIN', 'Cross-origin use of this API is not allowed.', 403);
      }
      const client = request.headers.get('cf-connecting-ip') || 'unknown';
      const rl = rateLimit(`${name}:${client}`, { limit });
      if (!rl.allowed) {
        throw new AppError('RATE_LIMITED', `Rate limit exceeded. Retry in ${rl.retryAfter}s.`, 429, { retryAfter: rl.retryAfter });
      }
      const cacheKey = cacheSeconds > 0 && typeof caches !== 'undefined' && caches.default ? new Request(url.toString(), { method: 'GET' }) : null;
      if (cacheKey) {
        const hit = await caches.default.match(cacheKey);
        if (hit) return markCached(hit, cacheSeconds);
      }
      const data = await run({ url, params: url.searchParams, request, env, signal: request.signal, context });
      const res = jsonResponse({ ok: true, ...data, generatedAt: new Date().toISOString() }, { cacheSeconds });
      if (cacheKey && context.waitUntil) context.waitUntil(caches.default.put(cacheKey, res.clone()));
      return res;
    } catch (err) {
      const status = err instanceof AppError ? err.status : 500;
      const extra = err?.code === 'RATE_LIMITED' ? { 'retry-after': String(err.details.retryAfter) } : {};
      if (!(err instanceof AppError)) console.error(`[${name}]`, err?.stack || err);
      return jsonResponse(errorBody(err), { status, extra });
    }
  };
}
