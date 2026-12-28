// Pure parsers for SPF (RFC 7208), DMARC (RFC 7489) and DKIM key records (RFC 6376). DNS access lives in src/server/email.js.
import { ipVersion } from '../core/validators.js';

const SPF_QUAL = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };

export function parseSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const mechanisms = [];
  const modifiers = [];
  const errors = [];
  for (const t of terms) {
    // RFC 7208 section 6: any "name=value" term is a modifier and unknown names must be ignored, not rejected.
    const mod = /^([a-z][a-z0-9._-]*)=(.*)$/i.exec(t);
    if (mod) {
      const name = mod[1].toLowerCase();
      if (['redirect', 'exp'].includes(name) && modifiers.some((x) => x.name === name)) errors.push(`The "${name}" modifier appears more than once`);
      if (!mod[2]) errors.push(`"${name}" needs a value`);
      modifiers.push({ name, value: mod[2] });
      continue;
    }
    const m = /^([+\-~?])?(all|include|a|mx|ptr|ip4|ip6|exists)(?::(.+?))?(?:\/(\d+))?(?:\/\/(\d+))?$/i.exec(t);
    if (!m) { errors.push(`Unrecognized term "${t}"`); continue; }
    const type = m[2].toLowerCase();
    const arg = m[3];
    const cidr = m[4];
    const cidr6 = m[5];
    if (['include', 'exists'].includes(type) && !arg) errors.push(`"${type}" needs a domain`);
    if (type === 'all' && (arg !== undefined || cidr !== undefined)) errors.push(`"all" takes no argument: "${t}"`);
    if (type === 'ip4' || type === 'ip6') {
      const want = type === 'ip4' ? 4 : 6;
      if (!arg) errors.push(`"${type}" needs an address`);
      else if (ipVersion(arg) !== want) errors.push(`"${t}" is not a valid ${type === 'ip4' ? 'IPv4' : 'IPv6'} address`);
      else if (cidr !== undefined && Number(cidr) > (want === 4 ? 32 : 128)) errors.push(`"${t}" has an invalid prefix length /${cidr}`);
      if (cidr6 !== undefined) errors.push(`"${t}" has a dual CIDR; ${type} takes one prefix length`);
    }
    if (['a', 'mx'].includes(type)) {
      if (cidr !== undefined && Number(cidr) > 32) errors.push(`"${t}" has an invalid IPv4 prefix length /${cidr}`);
      if (cidr6 !== undefined && Number(cidr6) > 128) errors.push(`"${t}" has an invalid IPv6 prefix length //${cidr6}`);
    }
    mechanisms.push({ qualifier: m[1] || '+', type, arg, cidr, raw: t });
  }
  return { mechanisms, modifiers, errors };
}

/** Mechanisms that cost a DNS lookup under RFC 7208 section 4.6.4. */
export const SPF_LOOKUP_TYPES = new Set(['include', 'a', 'mx', 'ptr', 'exists']);

export const spfQualifierName = (q) => SPF_QUAL[q];

export function parseDmarc(record) {
  const tags = {};
  const errors = [];
  for (const part of record.split(';')) {
    const p = part.trim();
    if (!p) continue;
    const eq = p.indexOf('=');
    if (eq === -1) { errors.push(`"${p}" is not a tag=value pair`); continue; }
    const k = p.slice(0, eq).trim().toLowerCase();
    const v = p.slice(eq + 1).trim();
    if (k in tags) errors.push(`Tag "${k}" appears more than once`); else tags[k] = v;
  }
  return { tags, errors };
}

export const parseMailtoList = (v) => (v || '').split(',').map((s) => s.trim()).filter(Boolean).map((s) => { const m = /^mailto:([^!]+)(?:!(\d+[kmgt]?))?$/i.exec(s); return m ? { address: m[1], domain: m[1].split('@')[1]?.toLowerCase() ?? '', size: m[2] } : { invalid: s }; });

export function parseDkim(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const p = part.trim();
    const eq = p.indexOf('=');
    if (eq > 0) tags[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).replace(/\s+/g, '').trim();
  }
  return tags;
}

export function decodeBase64(b64) {
  try { return Uint8Array.from(atob(String(b64).replace(/\s+/g, '')), (c) => c.charCodeAt(0)); } catch { return null; }
}

/**
 * RSA modulus size in bits from a base64 SubjectPublicKeyInfo (or bare RSAPublicKey) as published in DKIM p=.
 * Every DER length must fit inside its parent and the outer SEQUENCE must end exactly at the last byte: a key cut off by the
 * 255-character TXT string limit (the most common DKIM publishing mistake) therefore yields null instead of a healthy size.
 */
export function rsaKeyBits(b64) {
  const bytes = decodeBase64(b64);
  if (!bytes || !bytes.length) return null;
  let i = 0;
  const tlv = (limit, tag) => {
    if (i + 2 > limit || bytes[i] !== tag) throw new Error('der');
    i++;
    let len = bytes[i++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 3 || i + n > limit) throw new Error('der');
      len = 0;
      for (let k = 0; k < n; k++) len = (len << 8) | bytes[i++];
    }
    if (i + len > limit) throw new Error('der');
    return i + len;
  };
  try {
    const outerEnd = tlv(bytes.length, 0x30);
    if (outerEnd !== bytes.length) return null;
    let innerEnd = outerEnd;
    if (bytes[i] === 0x30) { // SPKI: skip AlgorithmIdentifier, enter the BIT STRING that wraps the RSAPublicKey
      i = tlv(outerEnd, 0x30);
      const bitEnd = tlv(outerEnd, 0x03);
      if (bitEnd !== outerEnd || bytes[i] !== 0) return null; // no unused bits in a key
      i++;
      innerEnd = tlv(bitEnd, 0x30);
      if (innerEnd !== bitEnd) return null;
    }
    const modEnd = tlv(innerEnd, 0x02);
    let start = i;
    let len = modEnd - i;
    i = modEnd;
    if (tlv(innerEnd, 0x02) !== innerEnd) return null; // the public exponent must follow and end the key
    while (bytes[start] === 0 && len > 1) { start++; len--; }
    const top = bytes[start];
    return (len - 1) * 8 + (top ? 32 - Math.clz32(top) : 0);
  } catch { return null; }
}

export const COMMON_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'dkim', 'mail', 'email', 'smtp', 'mandrill', 'mxvault', 'zoho', 'sendgrid', 'mailgun', 'amazonses', 'protonmail', 'fm1', 'fm2', 'cm', 'everlytickey1', 'pm'];
