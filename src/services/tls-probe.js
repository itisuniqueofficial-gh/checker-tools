// TLS handshake probes: which protocol versions a server accepts and which application protocol (ALPN) it selects.
// Only the first server flight (ServerHello or an alert) is read; no key exchange is completed and no data is sent.
// Servers behind Cloudflare's own network cannot be probed from a Worker (sockets to Cloudflare addresses are refused).
import { AppError, classifyNetworkError } from '../core/error-handler.js';
import { ipVersion } from '../core/validators.js';
import { ALERTS, ByteReader, SUITES, assertPublicTarget, ext, u16, u24 } from './tls-service.js';

export const PROTOCOL_VERSIONS = { 'TLS 1.0': 0x0301, 'TLS 1.1': 0x0302, 'TLS 1.2': 0x0303, 'TLS 1.3': 0x0304 };
const VERSION_NAMES = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
const CBC_SUITES = [0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035];
const TLS13_SUITES = { 0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256' };
const HELLO_RETRY_RANDOM = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

/** Build a ClientHello that offers exactly one protocol version (and optionally ALPN). */
export function buildProbeHello(host, version, { alpn = [] } = {}) {
  const wire = PROTOCOL_VERSIONS[version];
  if (!wire) throw new Error(`Unknown version ${version}`);
  const is13 = wire === 0x0304;
  const suites = is13 ? Object.keys(TLS13_SUITES).map(Number) : wire === 0x0303 ? Object.keys(SUITES).map(Number) : CBC_SUITES;
  const extensions = [];
  if (!ipVersion(host)) {
    const name = [...new TextEncoder().encode(host)];
    extensions.push(...ext(0x0000, [...u16(name.length + 3), 0, ...u16(name.length), ...name]));
  }
  extensions.push(...ext(0x000a, [...u16(6), ...u16(0x001d), ...u16(0x0017), ...u16(0x0018)]));
  if (!is13) extensions.push(...ext(0x000b, [1, 0]));
  if (wire >= 0x0303) {
    const sigs = [0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603];
    extensions.push(...ext(0x000d, [...u16(sigs.length * 2), ...sigs.flatMap(u16)]));
  }
  if (alpn.length) {
    const list = alpn.flatMap((p) => [p.length, ...new TextEncoder().encode(p)]);
    extensions.push(...ext(0x0010, [...u16(list.length), ...list]));
  }
  if (is13) {
    extensions.push(...ext(0x002b, [2, 0x03, 0x04]));
    // x25519 accepts any 32 bytes as a public value; we only need the server's choice of version, not a shared secret.
    const share = [...u16(0x001d), ...u16(32), ...crypto.getRandomValues(new Uint8Array(32))];
    extensions.push(...ext(0x0033, [...u16(share.length), ...share]));
    extensions.push(...ext(0x002d, [1, 1]));
  } else {
    extensions.push(...ext(0xff01, [0]));
  }
  const legacy = Math.min(wire, 0x0303);
  const sessionId = is13 ? [32, ...crypto.getRandomValues(new Uint8Array(32))] : [0];
  const body = [legacy >> 8, legacy & 255, ...crypto.getRandomValues(new Uint8Array(32)), ...sessionId, ...u16(suites.length * 2), ...suites.flatMap(u16), 1, 0, ...u16(extensions.length), ...extensions];
  const hs = [1, ...u24(body.length), ...body];
  return new Uint8Array([22, 3, 1, ...u16(hs.length), ...hs]);
}

/** Parse a ServerHello handshake message body. */
export function parseServerHello(msg) {
  const random = [...msg.subarray(2, 34)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const sidLen = msg[34];
  let p = 35 + sidLen;
  const cipher = (msg[p] << 8) | msg[p + 1];
  p += 3; // cipher suite + compression method
  const out = { legacyVersion: (msg[0] << 8) | msg[1], cipher, helloRetryRequest: random === HELLO_RETRY_RANDOM, alpn: null, selectedVersion: null };
  if (p + 2 <= msg.length) {
    const end = Math.min(msg.length, p + 2 + ((msg[p] << 8) | msg[p + 1]));
    p += 2;
    while (p + 4 <= end) {
      const type = (msg[p] << 8) | msg[p + 1];
      const len = (msg[p + 2] << 8) | msg[p + 3];
      const data = msg.subarray(p + 4, p + 4 + len);
      if (type === 0x0010 && data.length >= 3) out.alpn = new TextDecoder().decode(data.subarray(3, 3 + data[2]));
      if (type === 0x002b && data.length >= 2) out.selectedVersion = (data[0] << 8) | data[1];
      p += 4 + len;
    }
  }
  out.version = VERSION_NAMES[out.selectedVersion ?? out.legacyVersion] || `0x${(out.selectedVersion ?? out.legacyVersion).toString(16)}`;
  out.cipherName = SUITES[cipher] || TLS13_SUITES[cipher] || `0x${cipher.toString(16).padStart(4, '0')}`;
  return out;
}

/**
 * Probe one protocol version. Never throws for network or protocol outcomes: the outcome is data.
 * outcome: 'hello' (the server accepted the offered version) | 'alert' | 'closed' | 'timeout' | 'error'
 */
export async function probeHandshake({ host, address, port = 443, connect, version = 'TLS 1.2', alpn = [], timeoutMs = 5000, resolver }) {
  // `address` pins the connection to one IP (used to test IPv6 and IPv4 separately); `host` is still sent as the SNI name.
  await assertPublicTarget(address || host, resolver);
  let socket;
  let timer;
  const started = Date.now();
  try {
    socket = connect({ hostname: address || host, port }, { secureTransport: 'off', allowHalfOpen: false });
    const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve({ outcome: 'timeout' }), timeoutMs); });
    const work = (async () => {
      const writer = socket.writable.getWriter();
      await writer.write(buildProbeHello(host, version, { alpn }));
      writer.releaseLock();
      const reader = new ByteReader(socket.readable);
      try {
        for (;;) {
          const head = await reader.read(5);
          const type = head[0];
          const body = await reader.read((head[3] << 8) | head[4]);
          if (type === 21) return { outcome: 'alert', alert: ALERTS[body[1]] || `alert ${body[1]}`, level: body[0] };
          if (type !== 22) return { outcome: 'error', message: 'The server did not answer with TLS records.' };
          if (body[0] === 2) {
            const len = (body[1] << 16) | (body[2] << 8) | body[3];
            const hello = parseServerHello(body.subarray(4, 4 + len));
            return { outcome: 'hello', ...hello, timeMs: Date.now() - started };
          }
        }
      } catch (err) {
        if (err instanceof AppError && err.code === 'TLS_CLOSED') return { outcome: 'closed' };
        throw err;
      } finally {
        await reader.cancel();
      }
    })();
    return await Promise.race([work, timeout]);
  } catch (err) {
    return { outcome: 'error', message: classifyNetworkError(err).message, category: classifyNetworkError(err).category };
  } finally {
    clearTimeout(timer);
    try { await socket?.close(); } catch { /* already closed */ }
  }
}
