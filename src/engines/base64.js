// Strict Base64 / Base64URL (RFC 4648) on bytes. Written out instead of using atob/btoa because those work on
// "binary strings", accept unusual input silently and cannot report where the input is wrong.

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_SAFE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export const utf8Encode = (s) => new TextEncoder().encode(s);
/** Decodes UTF-8 or returns null when the bytes are not valid UTF-8. */
export function utf8Decode(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return null; }
}

export function bytesToBase64(bytes, { urlSafe = false, padding = true } = {}) {
  const alphabet = urlSafe ? URL_SAFE : STD;
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += alphabet[(n >> 18) & 63] + alphabet[(n >> 12) & 63];
    out += i + 1 < bytes.length ? alphabet[(n >> 6) & 63] : (padding ? '=' : '');
    out += i + 2 < bytes.length ? alphabet[n & 63] : (padding ? '=' : '');
  }
  return out;
}

/**
 * Decode Base64 or Base64URL. Whitespace is ignored (MIME-style line wrapping).
 * Returns { ok: true, bytes, padded, alphabet } or { ok: false, error, index } where index is an offset in `input`.
 * With `alphabet: 'standard'` or `'url'` the other alphabet's characters are rejected; 'auto' accepts either but not a mix.
 */
export function base64ToBytes(input, { alphabet = 'auto' } = {}) {
  const chars = [];
  const offsets = [];
  for (let i = 0; i < input.length; i++) { if (!/\s/.test(input[i])) { chars.push(input[i]); offsets.push(i); } }
  let seen = null; // 'standard' | 'url' once a distinguishing character appears
  let padStart = -1;
  const lookup = new Map();
  for (let i = 0; i < 64; i++) lookup.set(STD[i], i);
  lookup.set('-', 62);
  lookup.set('_', 63);
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    if (c === '=') { if (padStart === -1) padStart = i; continue; }
    if (padStart !== -1) return { ok: false, error: 'Characters appear after the "=" padding.', index: offsets[i] };
    if (!lookup.has(c)) return { ok: false, error: `"${String.fromCodePoint(input.codePointAt(offsets[i]))}" is not a Base64 character.`, index: offsets[i] };
    const kind = c === '+' || c === '/' ? 'standard' : c === '-' || c === '_' ? 'url' : null;
    if (kind) {
      if (alphabet !== 'auto' && kind !== alphabet) return { ok: false, error: `"${c}" belongs to the ${kind === 'url' ? 'URL-safe' : 'standard'} alphabet, but the ${alphabet === 'url' ? 'URL-safe' : 'standard'} alphabet is selected.`, index: offsets[i] };
      if (seen && seen !== kind) return { ok: false, error: `"${c}" mixes the standard and URL-safe alphabets.`, index: offsets[i] };
      seen = kind;
    }
  }
  const data = padStart === -1 ? chars.length : padStart;
  const padCount = padStart === -1 ? 0 : chars.length - padStart;
  if (padCount > 2) return { ok: false, error: 'Base64 padding is at most two "=" characters.', index: offsets[padStart] };
  if (data % 4 === 1) return { ok: false, error: `The data length (${data} character${data === 1 ? '' : 's'}) is not valid: a single leftover character cannot encode a byte.`, index: offsets[Math.max(0, data - 1)] };
  if (padCount && (data + padCount) % 4 !== 0) return { ok: false, error: `Wrong amount of "=" padding: the length must be a multiple of 4 when padding is used (found ${data + padCount}).`, index: offsets[padStart] };
  const bytes = new Uint8Array(Math.floor((data * 6) / 8));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < data; i++) {
    acc = (acc << 6) | lookup.get(chars[i]);
    bits += 6;
    if (bits >= 8) { bits -= 8; bytes[o++] = (acc >> bits) & 255; acc &= (1 << bits) - 1; }
  }
  // Leftover bits must be zero in canonical encodings; non-zero means a corrupted or hand-edited tail.
  const canonical = acc === 0;
  return { ok: true, bytes, padded: padCount > 0, alphabet: seen ?? 'ambiguous', canonical };
}
