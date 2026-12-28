// Shared plumbing for third-party data providers. A provider failure is reported as data (never as a made-up result);
// providers that need a secret refuse with PROVIDER_NOT_CONFIGURED when it is absent.
import { AppError } from '../core/error-handler.js';
import { readLimitedJson, readLimitedText, timeoutSignal } from '../core/http-util.js';

/**
 * GET JSON from a named provider. Never throws for network or HTTP problems; returns { ok:false, error } instead.
 * @param {object} ctx request context (budgeted fetch)
 * @param {string} url must be a fixed provider URL built by the adapter, never a user-supplied host
 */
export async function fetchJson(ctx, url, { headers = {}, timeoutMs = 7000, maxBytes = 1_500_000 } = {}) {
  try {
    const res = await ctx.fetchFn(url, { headers: { accept: 'application/json', 'user-agent': 'CheckerTools/1.0 (+https://checker.itisuniqueofficial.com)', ...headers }, signal: timeoutSignal(timeoutMs, ctx.signal), redirect: Object.keys(headers).some((k) => k.toLowerCase() === 'key') ? 'manual' : 'follow' }); // a credential header must never follow a redirect to another origin
    if (res.status === 429) { await res.body?.cancel().catch(() => {}); return { ok: false, rateLimited: true, status: 429, error: 'The provider is rate limiting requests. Try again later.' }; }
    if (!res.ok) { await res.body?.cancel().catch(() => {}); return { ok: false, status: res.status, error: `The provider answered HTTP ${res.status}.` }; }
    return { ok: true, status: res.status, link: res.headers.get('link'), data: await readLimitedJson(res, maxBytes) };
  } catch (err) {
    if (err instanceof AppError) return { ok: false, error: err.message };
    const timedOut = /abort|timeout/i.test(`${err?.name} ${err?.message}`);
    return { ok: false, error: timedOut ? 'The provider did not answer in time.' : 'The provider could not be reached.' };
  }
}

/** Read a secret from the Worker environment or refuse honestly. */
export function requireSecret(env, name, providerLabel) {
  const v = env?.[name];
  if (!v || typeof v !== 'string') throw new AppError('PROVIDER_NOT_CONFIGURED', `${providerLabel} needs an API key that is not configured on this deployment (secret ${name}). No result is shown rather than an invented one.`, 503, { secret: name });
  return v;
}

export const providerEntry = (name, url, extra = {}) => ({ name, url, ...extra });

/** Same as fetchJson but returns the body as text (capped). */
export async function fetchText(ctx, url, { headers = {}, timeoutMs = 7000, maxBytes = 1_500_000 } = {}) {
  try {
    const res = await ctx.fetchFn(url, { headers: { accept: 'text/plain,*/*', 'user-agent': 'CheckerTools/1.0 (+https://checker.itisuniqueofficial.com)', ...headers }, signal: timeoutSignal(timeoutMs, ctx.signal), redirect: 'follow' });
    if (res.status === 429) { await res.body?.cancel().catch(() => {}); return { ok: false, rateLimited: true, status: 429, error: 'The provider is rate limiting requests. Try again later.' }; }
    if (!res.ok) { await res.body?.cancel().catch(() => {}); return { ok: false, status: res.status, error: `The provider answered HTTP ${res.status}.` }; }
    return { ok: true, status: res.status, text: await readLimitedText(res, maxBytes) };
  } catch (err) {
    if (err instanceof AppError) return { ok: false, error: err.message };
    const timedOut = /abort|timeout/i.test(`${err?.name} ${err?.message}`);
    return { ok: false, error: timedOut ? 'The provider did not answer in time.' : 'The provider could not be reached.' };
  }
}
