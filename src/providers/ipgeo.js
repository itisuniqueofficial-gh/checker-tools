// IP geolocation adapters. Each returns the same normalized shape or { ok:false, error }. They are tried in order and the first
// that answers is used; every attempt is reported so the user can see which source supplied the data.
import { fetchJson, providerEntry } from './provider.js';

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

const ADAPTERS = [
  {
    name: 'ipwho.is', url: 'https://ipwho.is/',
    async lookup(ip, ctx) {
      const r = await fetchJson(ctx, `https://ipwho.is/${encodeURIComponent(ip)}`);
      if (!r.ok) return r;
      const d = r.data;
      if (d.success === false) return { ok: false, rateLimited: /rate.?limit|too many/i.test(d.message || ''), error: d.message || 'No data for this address.' };
      return { ok: true, data: { country: d.country, countryCode: d.country_code, region: d.region, city: d.city, postal: d.postal, latitude: num(d.latitude), longitude: num(d.longitude), timezone: d.timezone?.id, utcOffset: d.timezone?.utc, asn: d.connection?.asn ?? null, org: d.connection?.org, isp: d.connection?.isp, domain: d.connection?.domain, connectionType: d.connection?.type, continent: d.continent } };
    },
  },
  {
    name: 'ipapi.co', url: 'https://ipapi.co/',
    async lookup(ip, ctx) {
      const r = await fetchJson(ctx, `https://ipapi.co/${encodeURIComponent(ip)}/json/`);
      if (!r.ok) return r;
      const d = r.data;
      if (d.error) return { ok: false, rateLimited: /rate.?limit/i.test(String(d.reason || '')), error: d.reason ? `ipapi.co: ${d.reason}` : 'No data for this address.' };
      return { ok: true, data: { country: d.country_name, countryCode: d.country_code, region: d.region, city: d.city, postal: d.postal, latitude: num(d.latitude), longitude: num(d.longitude), timezone: d.timezone, utcOffset: d.utc_offset, asn: d.asn ? Number(String(d.asn).replace(/^AS/i, '')) : null, org: d.org, continent: d.continent_code } };
    },
  },
  {
    name: 'ipinfo.io', url: 'https://ipinfo.io/',
    async lookup(ip, ctx) {
      const r = await fetchJson(ctx, `https://ipinfo.io/${encodeURIComponent(ip)}/json`);
      if (!r.ok) return r;
      const d = r.data;
      if (d.bogon) return { ok: false, error: 'This is a reserved (bogon) address.' };
      const [lat, lon] = String(d.loc || '').split(',').map(Number);
      const m = /^AS(\d+)\s+(.*)$/.exec(d.org || '');
      return { ok: true, data: { country: undefined, countryCode: d.country, region: d.region, city: d.city, postal: d.postal, latitude: num(lat), longitude: num(lon), timezone: d.timezone, asn: m ? Number(m[1]) : null, org: m ? m[2] : d.org, hostname: d.hostname } };
    },
  },
];

/** @returns {{data: object|null, source: string|null, attempts: object[]}} */
export async function geolocate(ip, ctx) {
  const attempts = [];
  for (const a of ADAPTERS) {
    const r = await a.lookup(ip, ctx);
    attempts.push(providerEntry(a.name, a.url, r.ok ? { status: 'ok' } : { status: r.rateLimited ? 'rate limited' : 'unavailable', note: r.error }));
    if (r.ok) return { data: r.data, source: a.name, attempts };
    if (ctx.budget.remaining < 3) {
      // Say which sources were never asked instead of silently ending the list.
      for (const rest of ADAPTERS.slice(ADAPTERS.indexOf(a) + 1)) attempts.push(providerEntry(rest.name, rest.url, { status: 'skipped', note: 'Upstream request limit reached.' }));
      break;
    }
  }
  return { data: null, source: null, attempts };
}
