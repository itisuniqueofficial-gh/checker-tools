// RIPEstat data API (RIPE NCC): routing and registry data for autonomous systems. https://stat.ripe.net/docs/
import { fetchJson, providerEntry } from './provider.js';

const BASE = 'https://stat.ripe.net/data';
export const RIPESTAT = providerEntry('RIPEstat (RIPE NCC)', 'https://stat.ripe.net/');

export async function asOverview(asn, ctx) {
  const r = await fetchJson(ctx, `${BASE}/as-overview/data.json?resource=AS${asn}`);
  if (!r.ok) return r;
  const d = r.data?.data;
  if (!d) return { ok: false, error: 'RIPEstat returned no data.' };
  return { ok: true, holder: d.holder || null, announced: Boolean(d.announced), block: d.block ? { resource: d.block.resource, name: d.block.name, desc: d.block.desc } : null };
}

export async function announcedPrefixes(asn, ctx) {
  const r = await fetchJson(ctx, `${BASE}/announced-prefixes/data.json?resource=AS${asn}`, { maxBytes: 6_000_000, timeoutMs: 9000 });
  if (!r.ok) return r;
  const list = (r.data?.data?.prefixes || []).map((p) => p.prefix);
  return { ok: true, prefixes: list, v4: list.filter((p) => !p.includes(':')), v6: list.filter((p) => p.includes(':')) };
}
