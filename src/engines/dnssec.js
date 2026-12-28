// DNSSEC helpers: key tags and DS digests (RFC 4034 / RFC 4509 / RFC 6605), plus algorithm and digest metadata.
export const ALGORITHMS = {
  1: { name: 'RSAMD5', status: 'deprecated' }, 3: { name: 'DSA', status: 'deprecated' }, 5: { name: 'RSASHA1', status: 'deprecated' }, 6: { name: 'DSA-NSEC3-SHA1', status: 'deprecated' }, 7: { name: 'RSASHA1-NSEC3-SHA1', status: 'deprecated' },
  8: { name: 'RSASHA256', status: 'ok' }, 10: { name: 'RSASHA512', status: 'ok' }, 12: { name: 'ECC-GOST', status: 'deprecated' }, 13: { name: 'ECDSAP256SHA256', status: 'recommended' }, 14: { name: 'ECDSAP384SHA384', status: 'ok' }, 15: { name: 'ED25519', status: 'recommended' }, 16: { name: 'ED448', status: 'ok' },
};
export const DIGESTS = { 1: { name: 'SHA-1', subtle: 'SHA-1', status: 'deprecated' }, 2: { name: 'SHA-256', subtle: 'SHA-256', status: 'ok' }, 3: { name: 'GOST R 34.11-94', status: 'deprecated' }, 4: { name: 'SHA-384', subtle: 'SHA-384', status: 'ok' } };

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');

export function parseDnskey(value) {
  const m = /^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)/.exec(value);
  if (!m) return null;
  return { flags: Number(m[1]), protocol: Number(m[2]), algorithm: Number(m[3]), key: m[4], isKsk: (Number(m[1]) & 1) === 1, isZoneKey: (Number(m[1]) & 0x100) !== 0, revoked: (Number(m[1]) & 0x80) !== 0 };
}
export function parseDs(value) {
  const m = /^(\d+)\s+(\d+)\s+(\d+)\s+([0-9a-fA-F]+)/.exec(value);
  return m ? { keyTag: Number(m[1]), algorithm: Number(m[2]), digestType: Number(m[3]), digest: m[4].toLowerCase() } : null;
}

export function dnskeyRdata(k) {
  const pub = b64(k.key);
  const out = new Uint8Array(4 + pub.length);
  out[0] = k.flags >> 8; out[1] = k.flags & 255; out[2] = k.protocol; out[3] = k.algorithm;
  out.set(pub, 4);
  return out;
}

/** RFC 4034 Appendix B key tag. */
export function keyTag(k) {
  const r = dnskeyRdata(k);
  let ac = 0;
  for (let i = 0; i < r.length; i++) ac += i & 1 ? r[i] : r[i] << 8;
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

export function wireName(name) {
  const parts = name.replace(/\.$/, '').toLowerCase().split('.').filter(Boolean);
  const out = [];
  for (const p of parts) { const b = new TextEncoder().encode(p); out.push(b.length, ...b); }
  out.push(0);
  return Uint8Array.from(out);
}

/** Digest a DS record would carry for this key: hash(owner name in wire format | DNSKEY RDATA). */
export async function dsDigest(owner, k, digestType) {
  const d = DIGESTS[digestType];
  if (!d?.subtle) return null;
  const rdata = dnskeyRdata(k);
  const name = wireName(owner);
  const buf = new Uint8Array(name.length + rdata.length);
  buf.set(name); buf.set(rdata, name.length);
  return hex(new Uint8Array(await crypto.subtle.digest(d.subtle, buf)));
}
