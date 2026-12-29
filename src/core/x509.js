// Minimal X.509 DER parser: just the fields a certificate checker displays.
// It does NOT verify signatures or build trust paths.
import { ipToBytes } from './validators.js';

const OIDS = {
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU',
  '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'emailAddress',
};
const SIG_ALGS = {
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512', '1.3.101.112': 'Ed25519',
};
const CURVES = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };

function tlv(buf, pos) {
  if (pos + 2 > buf.length) throw new Error('DER: truncated');
  const tag = buf[pos];
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || pos + 2 + n > buf.length) throw new Error('DER: bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
    hdr += n;
  }
  const start = pos + hdr;
  const end = start + len;
  if (end > buf.length) throw new Error('DER: length exceeds buffer');
  return { tag, start, end, raw: buf.subarray(pos, end) };
}

function children(buf, node) {
  const out = [];
  for (let p = node.start; p < node.end;) {
    const c = tlv(buf, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

function oid(buf, n) {
  const b = buf.subarray(n.start, n.end);
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

function str(buf, n) {
  const b = buf.subarray(n.start, n.end);
  if (n.tag === 0x1e) { // BMPString
    let s = '';
    for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode((b[i] << 8) | b[i + 1]);
    return s;
  }
  return new TextDecoder(n.tag === 0x0c ? 'utf-8' : 'latin1').decode(b);
}

function parseName(buf, node) {
  const attrs = [];
  for (const rdn of children(buf, node)) {
    for (const atv of children(buf, rdn)) {
      const [o, v] = children(buf, atv);
      const key = OIDS[oid(buf, o)] || oid(buf, o);
      attrs.push([key, str(buf, v)]);
    }
  }
  const get = (k) => attrs.find(([a]) => a === k)?.[1];
  return { attributes: Object.fromEntries(attrs.map(([k, v]) => [k, v])), commonName: get('CN'), organization: get('O'), country: get('C'), text: attrs.map(([k, v]) => `${k}=${v}`).join(', ') };
}

function parseTime(buf, n) {
  const s = new TextDecoder().decode(buf.subarray(n.start, n.end));
  const m = n.tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s);
  if (!m) throw new Error('X509: bad time');
  let year = Number(m[1]);
  if (n.tag === 0x17) year += year >= 50 ? 1900 : 2000;
  return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] || 0))).toISOString();
}

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

function ipText(b) {
  if (b.length === 4) return [...b].join('.');
  const g = [];
  for (let i = 0; i < b.length; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
  return g.join(':');
}

export async function sha256Hex(bytes) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

/** @param {Uint8Array} der */
export async function parseCertificate(der) {
  const cert = tlv(der, 0);
  const [tbs, sigAlg] = children(der, cert);
  const f = children(der, tbs);
  let i = 0;
  let version = 1;
  if (f[i].tag === 0xa0) {
    version = der[children(der, f[i])[0].start] + 1;
    i++;
  }
  const serial = hex(der.subarray(f[i].start, f[i].end)).replace(/^(00)+(?=.)/, '');
  const issuer = parseName(der, f[i + 2]);
  const [nb, na] = children(der, f[i + 3]);
  const subject = parseName(der, f[i + 4]);
  const spki = children(der, f[i + 5]);
  const spkiAlg = children(der, spki[0]);
  const keyOid = oid(der, spkiAlg[0]);
  let publicKey = { algorithm: keyOid };
  if (keyOid === '1.2.840.113549.1.1.1') {
    const bits = tlv(der, spki[1].start + 1); // skip unused-bits byte
    const mod = children(der, bits)[0];
    let size = (mod.end - mod.start) * 8;
    if (der[mod.start] === 0) size -= 8;
    publicKey = { algorithm: 'RSA', bits: size };
  } else if (keyOid === '1.2.840.10045.2.1') {
    publicKey = { algorithm: 'EC', curve: CURVES[oid(der, spkiAlg[1])] || oid(der, spkiAlg[1]) };
  } else if (keyOid === '1.3.101.112') {
    publicKey = { algorithm: 'Ed25519' };
  }
  const sans = [];
  let isCa = null;
  const extWrap = f.slice(i + 6).find((n) => n.tag === 0xa3);
  if (extWrap) {
    for (const ext of children(der, children(der, extWrap)[0])) {
      const parts = children(der, ext);
      const id = oid(der, parts[0]);
      const value = parts[parts.length - 1];
      if (id === '2.5.29.17') {
        const inner = tlv(der, value.start);
        for (const gn of children(der, inner)) {
          const b = der.subarray(gn.start, gn.end);
          if (gn.tag === 0x82) sans.push({ type: 'DNS', value: new TextDecoder().decode(b) });
          else if (gn.tag === 0x87) sans.push({ type: 'IP', value: ipText(b) });
          else if (gn.tag === 0x81) sans.push({ type: 'Email', value: new TextDecoder().decode(b) });
          else if (gn.tag === 0x86) sans.push({ type: 'URI', value: new TextDecoder().decode(b) });
        }
      } else if (id === '2.5.29.19') {
        const bc = children(der, tlv(der, value.start));
        isCa = bc.length > 0 && bc[0].tag === 0x01 && der[bc[0].start] !== 0;
      }
    }
  }
  return {
    version,
    serialNumber: serial,
    signatureAlgorithm: SIG_ALGS[oid(der, children(der, sigAlg)[0])] || oid(der, children(der, sigAlg)[0]),
    issuer,
    subject,
    notBefore: parseTime(der, nb),
    notAfter: parseTime(der, na),
    publicKey,
    subjectAltNames: sans,
    isCa,
    selfSigned: issuer.text === subject.text,
    sha256: await sha256Hex(der),
  };
}

/** Byte key of an IP literal (brackets allowed), so 2001:db8::1 and 2001:db8:0:0:0:0:0:1 compare equal. */
const ipBytesKey = (text) => { const b = ipToBytes(String(text).replace(/^\[|\]$/g, '')); return b ? b.join('.') : null; };

/**
 * RFC 6125 style match. IP addresses match only an iPAddress SAN, compared as bytes. For names, the dNSName SANs are used;
 * the Common Name is not a fallback, because browsers have ignored it since Chrome 58 and RFC 9110/6125 deprecate it, so
 * accepting a CN-only certificate would call a certificate valid that every browser rejects. Wildcard only as the full left-most label.
 */
export function matchesHostname(cert, host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  const sans = cert.subjectAltNames;
  const wanted = ipBytesKey(h);
  if (wanted) return sans.some((s) => s.type === 'IP' && ipBytesKey(s.value) === wanted);
  const candidates = sans.filter((s) => s.type === 'DNS').map((s) => s.value.toLowerCase());
  return candidates.some((n) => {
    if (n === h) return true;
    if (!n.startsWith('*.')) return false;
    const rest = n.slice(2);
    const idx = h.indexOf('.');
    return idx > 0 && h.slice(idx + 1) === rest && rest.includes('.');
  });
}
