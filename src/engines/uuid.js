// UUID generation (v4 random, v7 time-ordered, RFC 9562) and parsing. Randomness comes from an injectable
// getRandomValues so tests are deterministic; the default is the platform CSPRNG (crypto.getRandomValues).

const defaultRandom = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const format = (b) => { const h = hex(b); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; };

export function uuidV4(random = defaultRandom) {
  const b = random(16);
  b[6] = (b[6] & 0x0f) | 0x40; // version 4
  b[8] = (b[8] & 0x3f) | 0x80; // variant 10xx
  return format(b);
}

/**
 * Generator for UUID version 7: 48-bit Unix millisecond timestamp, then 74 random bits.
 * UUIDs made in the same millisecond must still sort in creation order (RFC 9562 section 6.2), so within one
 * millisecond the random part is incremented by a random step instead of being drawn again.
 */
export function createUuidV7Generator({ now = () => Date.now(), random = defaultRandom } = {}) {
  let lastMs = -1;
  let rand = 0n; // 74 bits: rand_a (12) followed by rand_b (62)
  const MAX = (1n << 74n) - 1n;
  const draw = () => { let v = 0n; for (const x of random(10)) v = (v << 8n) | BigInt(x); return v & MAX; };
  return () => {
    let ms = Math.max(now(), lastMs);
    if (ms === lastMs) {
      // Random step keeps consecutive values unpredictable while preserving order. The top bit is cleared first so the
      // counter has room: after an overflow the timestamp moves to the next millisecond.
      const step = (BigInt(random(4).reduce((acc, x) => (acc << 8) | x, 0)) & 0xffffn) + 1n;
      rand += step;
      if (rand > MAX) { ms = lastMs + 1; rand = draw() >> 8n; }
    } else {
      // Start in the lower half of the range so the counter cannot overflow within a millisecond in practice.
      rand = draw() >> 1n;
    }
    lastMs = ms;
    const b = new Uint8Array(16);
    let t = BigInt(ms);
    for (let i = 5; i >= 0; i--) { b[i] = Number(t & 0xffn); t >>= 8n; }
    const randA = Number((rand >> 62n) & 0xfffn);
    const randB = rand & ((1n << 62n) - 1n);
    b[6] = 0x70 | (randA >> 8);
    b[7] = randA & 0xff;
    b[8] = 0x80 | Number((randB >> 56n) & 0x3fn);
    for (let i = 9; i < 16; i++) b[i] = Number((randB >> BigInt((15 - i) * 8)) & 0xffn);
    return format(b);
  };
}

export const NIL = '00000000-0000-0000-0000-000000000000';
export const MAX_UUID = 'ffffffff-ffff-ffff-ffff-ffffffffffff';
const VERSION_NAMES = { 1: 'time-based (Gregorian)', 2: 'DCE security', 3: 'name-based (MD5)', 4: 'random', 5: 'name-based (SHA-1)', 6: 'reordered time-based', 7: 'Unix-time ordered', 8: 'custom (vendor-defined)' };

/** Parse text that should be a UUID. Accepts braces, a urn:uuid: prefix and the 32-digit form without hyphens. */
export function parseUuid(input) {
  const s = input.trim().replace(/^urn:uuid:/i, '').replace(/^\{(.*)\}$/, '$1');
  let hexOnly;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) hexOnly = s.replace(/-/g, '');
  else if (/^[0-9a-f]{32}$/i.test(s)) hexOnly = s;
  else return { ok: false, error: 'Not a UUID: expected 32 hexadecimal digits, normally written 8-4-4-4-12 with hyphens.' };
  hexOnly = hexOnly.toLowerCase();
  const canonical = `${hexOnly.slice(0, 8)}-${hexOnly.slice(8, 12)}-${hexOnly.slice(12, 16)}-${hexOnly.slice(16, 20)}-${hexOnly.slice(20)}`;
  const versionNibble = parseInt(hexOnly[12], 16);
  const variantNibble = parseInt(hexOnly[16], 16);
  const variant = variantNibble < 8 ? 'NCS (reserved, backward compatibility)' : variantNibble < 12 ? 'RFC 9562 / RFC 4122 (10xx)' : variantNibble < 14 ? 'Microsoft (reserved, 110x)' : 'Reserved for the future (111x)';
  const rfc = variantNibble >= 8 && variantNibble < 12;
  const result = { ok: true, canonical, nil: canonical === NIL, max: canonical === MAX_UUID, version: rfc ? versionNibble : null, versionName: rfc ? VERSION_NAMES[versionNibble] ?? 'unassigned' : null, variant, timestampMs: null };
  if (result.nil || result.max) return result;
  if (rfc && versionNibble === 7) result.timestampMs = parseInt(hexOnly.slice(0, 12), 16);
  if (rfc && versionNibble === 1) {
    // 60-bit count of 100 ns intervals since 1582-10-15; convert to Unix milliseconds.
    const ticks = (BigInt(`0x${hexOnly.slice(13, 16)}`) << 48n) | (BigInt(`0x${hexOnly.slice(8, 12)}`) << 32n) | BigInt(`0x${hexOnly.slice(0, 8)}`);
    result.timestampMs = Number(ticks / 10000n - 12219292800000n);
  }
  if (rfc && versionNibble === 6) {
    const ticks = (BigInt(`0x${hexOnly.slice(0, 8)}`) << 28n) | (BigInt(`0x${hexOnly.slice(8, 12)}`) << 12n) | BigInt(`0x${hexOnly.slice(13, 16)}`);
    result.timestampMs = Number(ticks / 10000n - 12219292800000n);
  }
  return result;
}
