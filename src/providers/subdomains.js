// Subdomain discovery from public datasets. These list names that appear in Certificate Transparency logs or in a passive DNS
// index; they are never complete. Wildcard entries are returned separately.
import { fetchJson, fetchText, providerEntry } from './provider.js';

const clean = (name, domain) => {
  const n = String(name).trim().toLowerCase().replace(/\.$/, '');
  return n === domain || n.endsWith(`.${domain}`) ? n : null;
};

const CERTSPOTTER = 'https://api.certspotter.com/v1/issuances';
const CERTSPOTTER_MAX_PAGES = 3;

/** The rel="next" URL of an RFC 8288 Link header, only when it stays on the fixed Cert Spotter endpoint and results remain. */
export function nextCertspotterPage(link) {
  for (const part of String(link || '').split(/,(?=\s*<)/)) {
    const m = /^\s*<([^>]+)>(.*)$/.exec(part);
    if (!m || !/rel="?next"?/i.test(m[2]) || /results="false"/i.test(m[2])) continue;
    try {
      const u = new URL(m[1]);
      // Never follow a link to another host: the provider URL must stay fixed.
      if (u.origin + u.pathname === CERTSPOTTER) return u.toString();
    } catch { /* malformed link: stop paging */ }
  }
  return null;
}

export async function certspotter(domain, ctx) {
  const entry = providerEntry('Cert Spotter (SSLMate)', 'https://sslmate.com/certspotter/');
  const names = new Set();
  let url = `${CERTSPOTTER}?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`;
  let pages = 0;
  let more = false;
  while (url) {
    const r = await fetchJson(ctx, url, { maxBytes: 8_000_000, timeoutMs: 12000 });
    if (!r.ok) {
      if (pages === 0) return { ok: false, error: r.error, provider: { ...entry, status: r.rateLimited ? 'rate limited' : 'unavailable', note: r.error } };
      more = true; // a later page failed: what was read is real, but the list is cut off
      break;
    }
    pages++;
    for (const c of Array.isArray(r.data) ? r.data : []) for (const n of c.dns_names || []) names.add(n);
    url = nextCertspotterPage(r.link);
    if (url && (pages >= CERTSPOTTER_MAX_PAGES || ctx.budget.remaining < 30)) { more = true; break; } // paging costs one upstream request per page
  }
  const note = more ? `Certificate Transparency logs: first ${pages} page(s) of results only (100 certificates each, oldest first); more exist, so newer subdomains may be missing` : 'Certificate Transparency logs';
  return { ok: true, names: [...names], truncated: more, pages, provider: { ...entry, status: 'ok', note } };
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
