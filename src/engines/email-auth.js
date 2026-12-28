// Pure parsers for SPF (RFC 7208), DMARC (RFC 7489) and DKIM key records (RFC 6376). DNS access lives in src/server/email.js.

const SPF_QUAL = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };

export function parseSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const mechanisms = [];
  const modifiers = [];
  const errors = [];
  for (const t of terms) {
    const mod = /^(redirect|exp)=(.+)$/i.exec(t);
    if (mod) { modifiers.push({ name: mod[1].toLowerCase(), value: mod[2] }); continue; }
    const m = /^([+\-~?])?(all|include|a|mx|ptr|ip4|ip6|exists)(?:([:=])(.+?))?(?:\/(\d+))?(?:\/\/(\d+))?$/i.exec(t);
    if (!m) { errors.push(`Unrecognized term "${t}"`); continue; }
    const type = m[2].toLowerCase();
    const arg = m[4];
    if (['include', 'exists'].includes(type) && !arg) errors.push(`"${type}" needs a domain`);
    if (['ip4', 'ip6'].includes(type) && !arg) errors.push(`"${type}" needs an address`);
    mechanisms.push({ qualifier: m[1] || '+', type, arg, cidr: m[5], raw: t });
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

/** RSA modulus size in bits from a base64 SubjectPublicKeyInfo (or bare RSAPublicKey) as published in DKIM p=. */
export function rsaKeyBits(b64) {
  let bytes;
  try { bytes = Uint8Array.from(atob(b64.replace(/\s+/g, '')), (c) => c.charCodeAt(0)); } catch { return null; }
  let i = 0;
  const readLen = () => { let l = bytes[i++]; if (l & 0x80) { const n = l & 0x7f; l = 0; for (let k = 0; k < n; k++) l = (l << 8) | bytes[i++]; } return l; };
  const expect = (tag) => { if (bytes[i++] !== tag) throw new Error('der'); return readLen(); };
  try {
    expect(0x30);
    if (bytes[i] === 0x30) { // SPKI: skip AlgorithmIdentifier, enter BIT STRING
      i++; const algLen = readLen(); i += algLen;
      expect(0x03); i++; // unused-bits byte
      expect(0x30);
    }
    const n = expect(0x02);
    let len = n;
    let start = i;
    while (bytes[start] === 0 && len > 1) { start++; len--; }
    const top = bytes[start];
    return (len - 1) * 8 + (top ? 32 - Math.clz32(top) : 0);
  } catch { return null; }
}

export const COMMON_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'dkim', 'mail', 'email', 'smtp', 'mandrill', 'mxvault', 'zoho', 'sendgrid', 'mailgun', 'amazonses', 'protonmail', 'fm1', 'fm2', 'cm', 'everlytickey1', 'pm'];
