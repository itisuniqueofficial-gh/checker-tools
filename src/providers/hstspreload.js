// hstspreload.org: the official submission site for the Chromium HSTS preload list (also used by Firefox, Safari and Edge).
import { fetchJson, providerEntry } from './provider.js';

const ENTRY = providerEntry('hstspreload.org', 'https://hstspreload.org/');

export async function preloadStatus(domain, ctx) {
  const r = await fetchJson(ctx, `https://hstspreload.org/api/v2/status?domain=${encodeURIComponent(domain)}`);
  return r.ok ? { ok: true, status: r.data.status, provider: { ...ENTRY, status: 'ok' } } : { ok: false, error: r.error, provider: { ...ENTRY, status: 'unavailable', note: r.error } };
}

/** What the preload site says would block submission. This makes hstspreload.org request the domain itself. */
export async function preloadable(domain, ctx) {
  const r = await fetchJson(ctx, `https://hstspreload.org/api/v2/preloadable?domain=${encodeURIComponent(domain)}`, { timeoutMs: 12000 });
  return r.ok ? { ok: true, errors: r.data.errors || [], warnings: r.data.warnings || [] } : { ok: false, error: r.error };
}
