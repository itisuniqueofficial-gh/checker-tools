// Test-only fake internet with explicit DNS failure modes, plus a fake raw-socket TLS server. Not imported by product code.
// dns: { name: { A: ['1.2.3.4'], TXT: ['v=spf1 -all'], CNAME: 'target.', _ad: true, _rcode: 3, _fail: 'timeout',
//                _DNSKEY: { fail: 'timeout' | 'http500' | 'html', rcode: 2, ad: true } } }
// A name that is not listed answers NXDOMAIN. TXT strings are given without quotes.
const TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, DS: 43, DNSKEY: 48, CAA: 257 };

export function netFake({ dns = {}, web = {}, log = [] } = {}) {
  const fn = async (input, init = {}) => {
    const url = String(input);
    const method = (init.method || 'GET').toUpperCase();
    log.push(`${method} ${url}`);
    const doh = /^https:\/\/(cloudflare-dns\.com\/dns-query|dns\.google\/resolve)\?/.exec(url);
    if (doh) {
      const u = new URL(url);
      const name = u.searchParams.get('name').toLowerCase();
      const typeNum = Number(u.searchParams.get('type'));
      const type = Object.keys(TYPES).find((k) => TYPES[k] === typeNum);
      const z = dns[name];
      if (!z) return Response.json({ Status: 3, AD: false, Answer: [] });
      const spec = z[`_${type}`] || {};
      if (z._fail === 'timeout' || spec.fail === 'timeout') throw Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' });
      if (z._fail === 'http500' || spec.fail === 'http500') return new Response('boom', { status: 500 });
      if (spec.fail === 'html') return new Response('<html>blocked</html>', { status: 200, headers: { 'content-type': 'text/html' } });
      const vals = z[type] || [];
      const cname = z.CNAME && type !== 'CNAME' && !vals.length ? z.CNAME : null;
      const answers = (cname ? [cname] : vals).map((d) => ({ name: `${name}.`, type: cname ? TYPES.CNAME : typeNum, TTL: 60, data: type === 'TXT' && !cname ? `"${d}"` : d }));
      return Response.json({ Status: spec.rcode ?? z._rcode ?? 0, AD: spec.ad ?? z._ad ?? false, Answer: answers });
    }
    const hit = web[`${method} ${url}`] ?? web[url];
    if (!hit) throw Object.assign(new TypeError('fetch failed'), { cause: new Error('ENOTFOUND') });
    const r = typeof hit === 'function' ? await hit({ url, method, init }) : hit;
    return new Response(method === 'HEAD' ? null : r.body ?? '', { status: r.status ?? 200, headers: r.headers ?? { 'content-type': 'text/html; charset=utf-8' } });
  };
  fn.log = log;
  return fn;
}

/* ---------------------------------------------------------------- TLS */
const u16 = (n) => [(n >> 8) & 255, n & 255];

/** Which version a ClientHello offers: 'TLS 1.3' when it carries supported_versions 1.3, otherwise its legacy version. */
export function offeredVersion(hello) {
  const bytes = [...hello];
  for (let i = 0; i + 7 <= bytes.length; i++) if (bytes[i] === 0x00 && bytes[i + 1] === 0x2b && bytes[i + 2] === 0 && bytes[i + 3] === 3 && bytes[i + 4] === 2 && bytes[i + 5] === 3 && bytes[i + 6] === 4) return 'TLS 1.3';
  return { 0x0303: 'TLS 1.2', 0x0302: 'TLS 1.1', 0x0301: 'TLS 1.0' }[(hello[9] << 8) | hello[10]];
}

/** A ServerHello record that names `wire` (0x0301..0x0304) as the version. */
export function serverHello(wire, cipher = 0xc02f) {
  const exts = wire === 0x0304 ? [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04] : [];
  const body = [...u16(wire === 0x0304 ? 0x0303 : wire), ...new Array(32).fill(7), 0, ...u16(cipher), 0, ...u16(exts.length), ...exts];
  const hs = [2, 0, ...u16(body.length), ...body];
  return Uint8Array.from([22, 3, 3, ...u16(hs.length), ...hs]);
}
export const alertRecord = (code) => Uint8Array.from([21, 3, 3, 0, 2, 2, code]);

/** respond(offeredVersion, address) -> Uint8Array to send | null to close without data. */
export function fakeConnect(respond) {
  const calls = [];
  const connect = (addr) => {
    calls.push(addr);
    let gotHello;
    const hello = new Promise((r) => { gotHello = r; });
    return {
      opened: Promise.resolve({}),
      writable: new WritableStream({ write(chunk) { gotHello(chunk); } }),
      readable: new ReadableStream({
        async pull(ctrl) {
          const out = respond(offeredVersion(await hello), addr);
          if (out) ctrl.enqueue(out);
          ctrl.close();
        },
      }),
      close: async () => {},
    };
  };
  connect.calls = calls;
  return connect;
}
