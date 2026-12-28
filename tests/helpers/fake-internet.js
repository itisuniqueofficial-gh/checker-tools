// A deterministic in-memory "internet" for offline handler tests: DNS-over-HTTPS answers and web responses are declared by the
// test, so no network is used. It lives under tests/ only and is never imported by product code.
const TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, DS: 43, DNSKEY: 48, HTTPS: 65, CAA: 257 };

/**
 * @param {{dns?: Record<string, Record<string, string[]>>, web?: Record<string, {status?:number, headers?:object, body?:string|Uint8Array}|Function>, onRequest?:Function}} spec
 * dns keys are "name" -> { A: ['1.2.3.4'], TXT: ['v=spf1 -all'] }; a name missing from dns answers NXDOMAIN.
 * web keys are "METHOD url" or "url".
 */
export function fakeInternet({ dns = {}, web = {}, onRequest } = {}) {
  const requests = [];
  const fn = async (input, init = {}) => {
    const url = String(input);
    const method = (init.method || 'GET').toUpperCase();
    requests.push({ url, method, headers: Object.fromEntries(new Headers(init.headers || {}).entries()) });
    onRequest?.(url, method, init);
    const doh = /^https:\/\/(cloudflare-dns\.com\/dns-query|dns\.google\/resolve)\?/.exec(url);
    if (doh) {
      const u = new URL(url);
      const name = u.searchParams.get('name').toLowerCase();
      const typeNum = Number(u.searchParams.get('type'));
      const typeName = Object.keys(TYPES).find((k) => TYPES[k] === typeNum);
      const zone = dns[name];
      if (!zone) return Response.json({ Status: 3, Answer: [] });
      const values = zone[typeName] || [];
      const cname = zone.CNAME && typeName !== 'CNAME' && !values.length ? zone.CNAME : null;
      const answers = (cname || values).map((data) => ({ name: `${name}.`, type: cname ? TYPES.CNAME : typeNum, TTL: 60, data: typeName === 'TXT' && !cname ? `"${data}"` : data }));
      return Response.json({ Status: 0, AD: Boolean(zone.AD), Answer: answers });
    }
    const hit = web[`${method} ${url}`] ?? web[url];
    if (!hit) throw Object.assign(new TypeError('fetch failed'), { cause: new Error('ENOTFOUND') });
    const r = typeof hit === 'function' ? await hit({ url, method, init }) : hit;
    return new Response(method === 'HEAD' ? null : r.body ?? '', { status: r.status ?? 200, headers: r.headers ?? { 'content-type': 'text/html; charset=utf-8' } });
  };
  fn.requests = requests;
  return fn;
}

export const page = (html, headers = {}) => ({ status: 200, headers: { 'content-type': 'text/html; charset=utf-8', ...headers }, body: html });
