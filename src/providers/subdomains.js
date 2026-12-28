// Subdomain discovery from public datasets. These list names that appear in Certificate Transparency logs or in a passive DNS
// index; they are never complete. Wildcard entries are returned separately.
import { fetchJson, fetchText, providerEntry } from './provider.js';

const clean = (name, domain) => {
  const n = String(name).trim().toLowerCase().replace(/\.$/, '');
  return n === domain || n.endsWith(`.${domain}`) ? n : null;
};

export async function certspotter(domain, ctx) {
  const entry = providerEntry('Cert Spotter (SSLMate)', 'https://sslmate.com/certspotter/');
  const r = await fetchJson(ctx, `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`, { maxBytes: 8_000_000, timeoutMs: 12000 });
  if (!r.ok) return { ok: false, error: r.error, provider: { ...entry, status: r.rateLimited ? 'rate limited' : 'unavailable', note: r.error } };
  const names = new Set();
  for (const c of Array.isArray(r.data) ? r.data : []) for (const n of c.dns_names || []) names.add(n);
  return { ok: true, names: [...names], provider: { ...entry, status: 'ok', note: 'Certificate Transparency logs' } };
}

export async function crtsh(domain, ctx) {
  const entry = providerEntry('crt.sh (Sectigo)', 'https://crt.sh/');
  const r = await fetchJson(ctx, `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`, { maxBytes: 8_000_000, timeoutMs: 15000 });
  if (!r.ok) return { ok: false, error: r.error, provider: { ...entry, status: 'unavailable', note: r.error } };
  const names = new Set();
  for (const c of Array.isArray(r.data) ? r.data : []) for (const n of String(c.name_value || '').split('\n')) names.add(n);
  return { ok: true, names: [...names], provider: { ...entry, status: 'ok', note: 'Certificate Transparency logs' } };
}

export async function hackertarget(domain, ctx) {
  const entry = providerEntry('HackerTarget host search', 'https://hackertarget.com/');
  const r = await fetchText(ctx, `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`);
  if (!r.ok) return { ok: false, error: r.error, provider: { ...entry, status: r.rateLimited ? 'rate limited' : 'unavailable', note: r.error } };
  if (/^error|api count exceeded|invalid/i.test(r.text.trim())) return { ok: false, error: r.text.trim().slice(0, 120), provider: { ...entry, status: 'unavailable', note: r.text.trim().slice(0, 120) } };
  const names = r.text.split('\n').map((l) => l.split(',')[0]).filter(Boolean);
  return { ok: true, names, provider: { ...entry, status: 'ok', note: 'Passive DNS index' } };
}

/** Normalise raw names into { hosts, wildcards } under `domain`. */
export function normalizeNames(rawNames, domain) {
  const hosts = new Set();
  const wildcards = new Set();
  for (const raw of rawNames) {
    const n = String(raw).trim().toLowerCase();
    if (n.startsWith('*.')) { const w = clean(n.slice(2), domain); if (w) wildcards.add(`*.${w}`); continue; }
    const c = clean(n, domain);
    if (c && c !== domain && /^[a-z0-9_]([a-z0-9_.-]*[a-z0-9])?$/.test(c)) hosts.add(c);
  }
  return { hosts: [...hosts].sort(), wildcards: [...wildcards].sort() };
}
