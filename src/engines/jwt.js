// JSON Web Token (RFC 7519 / JWS RFC 7515) decoding and, only when the user supplies a key, signature verification
// with WebCrypto. Nothing here makes a network request or stores a token.
import { base64ToBytes, utf8Decode, utf8Encode } from './base64.js';

const HS = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' };
const RS = { RS256: 'SHA-256', RS384: 'SHA-384', RS512: 'SHA-512' };
const PS = { PS256: ['SHA-256', 32], PS384: ['SHA-384', 48], PS512: ['SHA-512', 64] };
const ES = { ES256: ['SHA-256', 'P-256'], ES384: ['SHA-384', 'P-384'], ES512: ['SHA-512', 'P-521'] };
export const VERIFIABLE = [...Object.keys(HS), ...Object.keys(RS), ...Object.keys(PS), ...Object.keys(ES)];

function decodeSegment(seg, what) {
  if (!/^[A-Za-z0-9_-]*$/.test(seg)) {
    const bad = /[^A-Za-z0-9_-]/u.exec(seg); // u: show a whole emoji, not half of a surrogate pair
    return { ok: false, error: `The ${what} contains "${bad[0]}", which is not a Base64URL character.` };
  }
  const r = base64ToBytes(seg, { alphabet: 'url' });
  if (!r.ok) return { ok: false, error: `The ${what} is not valid Base64URL: ${r.error}` };
  return { ok: true, bytes: r.bytes };
}

function decodeJsonSegment(seg, what) {
  const d = decodeSegment(seg, what);
  if (!d.ok) return d;
  const text = utf8Decode(d.bytes);
  if (text === null) return { ok: false, error: `The ${what} is not valid UTF-8 text.` };
  try { return { ok: true, value: JSON.parse(text), text }; } catch (e) { return { ok: false, error: `The ${what} is not valid JSON (${e.message}).` }; }
}

/** Accepts a bare token or "Bearer <token>" or "Authorization: Bearer ...", with stray whitespace or line breaks. */
export function cleanToken(input) {
  return input.trim().replace(/^authorization:\s*/i, '').replace(/^bearer\s+/i, '').replace(/\s+/g, '');
}

/**
 * @returns {{ok:false, error:string}|{ok:true, header:object, payload:object|null, headerText:string, payloadText:string|null, signature:Uint8Array, signingInput:string, parts:number, encrypted?:boolean}}
 */
export function decodeJwt(input) {
  const token = cleanToken(input);
  const parts = token.split('.');
  if (parts.length === 5) {
    const h = decodeJsonSegment(parts[0], 'header');
    // Five dot-separated parts only look like a JWE when the first one really is a JSON header; otherwise say what is wrong.
    if (!h.ok) return { ok: false, error: `This has five dot-separated parts, as an encrypted token (JWE) would, but the header cannot be read: ${h.error}` };
    if (h.value === null || typeof h.value !== 'object' || Array.isArray(h.value)) return { ok: false, error: 'This has five dot-separated parts, as an encrypted token (JWE) would, but the header is not a JSON object.' };
    return { ok: true, encrypted: true, parts: 5, header: h.value, headerText: h.text };
  }
  if (parts.length !== 3) return { ok: false, error: `A JWT has three dot-separated parts (header.payload.signature), but this has ${parts.length}.` };
  const header = decodeJsonSegment(parts[0], 'header');
  if (!header.ok) return header;
  if (header.value === null || typeof header.value !== 'object' || Array.isArray(header.value)) return { ok: false, error: 'The header must be a JSON object.' };
  const payloadBytes = decodeSegment(parts[1], 'payload');
  if (!payloadBytes.ok) return payloadBytes;
  const payloadText = utf8Decode(payloadBytes.bytes);
  if (payloadText === null) return { ok: false, error: 'The payload is not valid UTF-8 text.' };
  let payload = null;
  let payloadIsJson = true;
  try { payload = JSON.parse(payloadText); } catch { payloadIsJson = false; }
  const sig = decodeSegment(parts[2], 'signature');
  if (!sig.ok) return sig;
  return { ok: true, parts: 3, header: header.value, headerText: header.text, payload, payloadIsJson, payloadText, signature: sig.bytes, signingInput: `${parts[0]}.${parts[1]}` };
}

function pemToDer(pem) {
  const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/.exec(pem);
  if (!m) return { ok: false, error: 'The key is not PEM text (no -----BEGIN ... ----- block) and not a JWK (JSON).' };
  if (m[1] !== 'PUBLIC KEY') return { ok: false, error: `PEM type "${m[1]}" is not supported. Use a "PUBLIC KEY" (SPKI) block, or a JWK. For an RSA PRIVATE KEY or a certificate, extract the public key first (for example: openssl x509 -pubkey -noout).` };
  const r = base64ToBytes(m[2], { alphabet: 'standard' });
  return r.ok ? { ok: true, der: r.bytes } : { ok: false, error: `The PEM body is not valid Base64: ${r.error}` };
}

/**
 * Verify a decoded token's signature. `key` is the HMAC secret (HS*), or a PEM public key / JWK public key (RS*, PS*, ES*).
 * @returns {Promise<{status:'valid'|'invalid'|'unsupported'|'error', message:string}>}
 */
export async function verifyJwt(decoded, key, subtle = globalThis.crypto?.subtle) {
  const alg = decoded.header.alg;
  if (!subtle) return { status: 'error', message: 'WebCrypto (crypto.subtle) is not available here. It needs a secure context (HTTPS or localhost).' };
  if (!VERIFIABLE.includes(alg)) return { status: 'unsupported', message: alg === 'none' ? 'The token is unsigned (alg "none"), so there is no signature to verify.' : `Algorithm ${JSON.stringify(alg)} is not supported for verification here (supported: ${VERIFIABLE.join(', ')}).` };
  const data = utf8Encode(decoded.signingInput);
  try {
    if (alg in HS) {
      const k = await subtle.importKey('raw', utf8Encode(key), { name: 'HMAC', hash: HS[alg] }, false, ['verify']);
      const ok = await subtle.verify('HMAC', k, decoded.signature, data);
      return ok ? { status: 'valid', message: 'The signature matches the secret.' } : { status: 'invalid', message: 'The signature does NOT match this secret and token.' };
    }
    let jwk = null;
    const trimmed = key.trim();
    if (trimmed.startsWith('{')) {
      try { jwk = JSON.parse(trimmed); } catch (e) { return { status: 'error', message: `The key looks like JSON but is not valid: ${e.message}` }; }
      if (jwk.d || jwk.p || jwk.q) return { status: 'error', message: 'This JWK contains private key fields. Paste the public key only: a private key must never be pasted into a website.' };
    }
    const spki = jwk ? null : pemToDer(trimmed);
    if (spki && !spki.ok) return { status: 'error', message: spki.error };
    const algo = alg in RS ? { name: 'RSASSA-PKCS1-v1_5', hash: RS[alg] } : alg in PS ? { name: 'RSA-PSS', hash: PS[alg][0] } : { name: 'ECDSA', namedCurve: ES[alg][1] };
    const k = jwk ? await subtle.importKey('jwk', jwk, algo, false, ['verify']) : await subtle.importKey('spki', spki.der, algo, false, ['verify']);
    const verifyAlgo = alg in RS ? 'RSASSA-PKCS1-v1_5' : alg in PS ? { name: 'RSA-PSS', saltLength: PS[alg][1] } : { name: 'ECDSA', hash: ES[alg][0] };
    const ok = await subtle.verify(verifyAlgo, k, decoded.signature, data);
    return ok ? { status: 'valid', message: 'The signature matches the public key.' } : { status: 'invalid', message: 'The signature does NOT match this public key and token.' };
  } catch (e) {
    return { status: 'error', message: `The key could not be used for ${alg}: ${e?.message || e?.name || 'import failed'}. Check that the key type matches the algorithm (for example an EC key for ES256).` };
  }
}
