// Real TLS certificate inspection. Workers' fetch() does not expose peer
// certificates, so this opens a raw socket and performs the first part of a
// TLS 1.2 handshake. In TLS 1.2 the server's Certificate message is sent in
// clear text, so it can be read without implementing the cryptography.
//
// Scope and limits (also in README):
//  - Only TLS 1.2 is offered. A server that accepts only TLS 1.3 cannot be read.
//  - The handshake is abandoned after the Certificate message; no data is sent.
//  - Certificate signatures are not verified here. "Platform trust" comes from
//    a separate HTTPS fetch made by the runtime, which does verify them.
import { LIMITS } from '../core/constants.js';
import { AppError, classifyNetworkError } from '../core/error-handler.js';
import { classifyIp, ipVersion } from '../core/validators.js';
import { parseCertificate, matchesHostname } from '../core/x509.js';
import { daysUntil } from '../core/formatters.js';
import { resolveAddresses } from './dns-service.js';

export const TLS_PORTS = [443, 8443, 465, 993, 995, 636, 853];
const HTTPS_PORTS = [443, 8443];

export const SUITES = {
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0x009e: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', 0x009f: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
  0xc009: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA', 0xc00a: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
  0xc013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 0xc014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
  0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256', 0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384',
  0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA', 0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
};
export const ALERTS = { 40: 'handshake_failure', 46: 'certificate_unknown', 47: 'illegal_parameter', 70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error', 112: 'unrecognized_name' };

export const u16 = (n) => [(n >> 8) & 255, n & 255];
export const u24 = (n) => [(n >> 16) & 255, (n >> 8) & 255, n & 255];
export const ext = (type, data) => [...u16(type), ...u16(data.length), ...data];

export function buildClientHello(host) {
  const suites = Object.keys(SUITES).map(Number);
  const extensions = [];
  if (!ipVersion(host)) {
    const name = [...new TextEncoder().encode(host)];
    extensions.push(...ext(0x0000, [...u16(name.length + 3), 0, ...u16(name.length), ...name]));
  }
  extensions.push(...ext(0x000a, [...u16(6), ...u16(0x001d), ...u16(0x0017), ...u16(0x0018)]));
  extensions.push(...ext(0x000b, [1, 0]));
  const sigs = [0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603];
  extensions.push(...ext(0x000d, [...u16(sigs.length * 2), ...sigs.flatMap(u16)]));
  extensions.push(...ext(0xff01, [0]));
  const random = crypto.getRandomValues(new Uint8Array(32));
  const body = [3, 3, ...random, 0, ...u16(suites.length * 2), ...suites.flatMap(u16), 1, 0, ...u16(extensions.length), ...extensions];
  const hs = [1, ...u24(body.length), ...body];
  return new Uint8Array([22, 3, 1, ...u16(hs.length), ...hs]);
}

/** Buffered reader over a ReadableStream of Uint8Array. */
export class ByteReader {
  constructor(stream) {
    this.reader = stream.getReader();
    this.buf = new Uint8Array(0);
  }

  async read(n) {
    while (this.buf.length < n) {
      const { done, value } = await this.reader.read();
      if (done) throw new AppError('TLS_CLOSED', 'The server closed the connection before sending a certificate (it may not support TLS 1.2 or may not speak TLS on this port).', 502);
      const next = new Uint8Array(this.buf.length + value.length);
      next.set(this.buf);
      next.set(value, this.buf.length);
      this.buf = next;
      if (this.buf.length > 256 * 1024) throw new AppError('TLS_TOO_LARGE', 'The server sent more handshake data than expected.', 502);
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  cancel() {
    return this.reader.cancel().catch(() => {});
  }
}

/** Run the handshake until the Certificate message is complete. */
export async function readServerCertificates(socket, host) {
  const writer = socket.writable.getWriter();
  await writer.write(buildClientHello(host));
  writer.releaseLock();
  const reader = new ByteReader(socket.readable);
  let hs = new Uint8Array(0);
  let hello = null;
  try {
    for (;;) {
      const head = await reader.read(5);
      const type = head[0];
      const len = (head[3] << 8) | head[4];
      if (type !== 21 && type !== 22) throw new AppError('TLS_PROTOCOL', 'The server did not answer with TLS records. This port may not use TLS.', 502);
      const body = await reader.read(len);
      if (type === 21) {
        const code = body[1];
        throw new AppError('TLS_ALERT', `The server rejected the handshake with TLS alert "${ALERTS[code] || code}". It may require TLS 1.3 or a different server name.`, 502, { alert: ALERTS[code] || code });
      }
      const next = new Uint8Array(hs.length + body.length);
      next.set(hs);
      next.set(body, hs.length);
      hs = next;
      for (;;) {
        if (hs.length < 4) break;
        const mlen = (hs[1] << 16) | (hs[2] << 8) | hs[3];
        if (hs.length < 4 + mlen) break;
        const msg = hs.subarray(4, 4 + mlen);
        if (hs[0] === 2) {
          const sidLen = msg[34];
          const suite = (msg[35 + sidLen] << 8) | msg[36 + sidLen];
          hello = { version: msg[0] === 3 && msg[1] === 3 ? 'TLS 1.2' : `0x${msg[0].toString(16)}${msg[1].toString(16).padStart(2, '0')}`, cipherSuite: SUITES[suite] || `0x${suite.toString(16)}` };
        } else if (hs[0] === 11) {
          const certs = [];
          let p = 3;
          while (p < msg.length) {
            const clen = (msg[p] << 16) | (msg[p + 1] << 8) | msg[p + 2];
            certs.push(msg.slice(p + 3, p + 3 + clen));
            p += 3 + clen;
          }
          return { certs, hello };
        }
        hs = hs.subarray(4 + mlen);
      }
    }
  } finally {
    await reader.cancel();
    try { await socket.close(); } catch { /* already closed */ }
  }
}

function statusOf(leaf, hostnameMatch, now, trust) {
  const t = now.getTime();
  if (t > Date.parse(leaf.notAfter)) return { code: 'EXPIRED', text: 'The certificate has expired.' };
  if (t < Date.parse(leaf.notBefore)) return { code: 'NOT_YET_VALID', text: 'The certificate is not valid yet.' };
  if (!hostnameMatch) return { code: 'HOSTNAME_MISMATCH', text: 'The certificate does not cover this hostname.' };
  if (leaf.selfSigned) return { code: 'SELF_SIGNED', text: 'The certificate is self-signed (issuer and subject are identical), so public clients will not trust it.' };
  if (trust?.evaluated && trust.trusted === false) return { code: 'UNTRUSTED', text: 'The certificate is in date and matches the hostname, but the runtime does not trust its chain (for example self-signed or missing intermediate).' };
  const d = daysUntil(leaf.notAfter, t);
  if (d < 14) return { code: 'EXPIRING_SOON', text: `The certificate expires in ${d} day(s).` };
  const suffix = trust && !trust.evaluated ? ' Chain trust could not be evaluated, and signatures are not verified by this tool.' : '';
  return { code: 'VALID', text: `The certificate is within its validity period and covers this hostname.${suffix}` };
}

/** Throws unless every address of `host` is public. Returns the IP classification when `host` is an IP literal (else null). */
export async function assertPublicTarget(host, resolver = resolveAddresses) {
  const literal = classifyIp(host);
  if (literal) {
    if (!literal.public) throw new AppError('URL_BLOCKED', `Blocked: ${host} is a non-public address (${literal.category}).`, 400);
    return literal;
  }
  const res = await resolver(host);
  if (!res.addresses.length) throw new AppError('HOST_NOT_FOUND', `${host} does not resolve to any address.`, 400);
  const bad = res.addresses.find((a) => !classifyIp(a)?.public);
  if (bad) throw new AppError('URL_BLOCKED', `Blocked: ${host} resolves to a non-public address.`, 400);
  return null;
}

/**
 * @param {{host:string, port?:number, connect:Function, fetchFn?:Function, resolver?:Function, now?:Date, timeoutMs?:number}} p
 */
export async function inspectCertificate({ host, port = 443, connect, fetchFn = fetch, resolver = resolveAddresses, now = new Date(), timeoutMs = LIMITS.tlsTimeoutMs }) {
  if (!TLS_PORTS.includes(port)) throw new AppError('INVALID_INPUT', `Port ${port} is not allowed. Allowed ports: ${TLS_PORTS.join(', ')}.`, 400);
  const literal = await assertPublicTarget(host, resolver);

  const started = Date.now();
  let socket;
  let result;
  let timer;
  try {
    socket = connect({ hostname: host, port }, { secureTransport: 'off', allowHalfOpen: false });
    const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new AppError('TLS_TIMEOUT', `The TLS handshake did not complete within ${timeoutMs} ms.`, 504)), timeoutMs); });
    result = await Promise.race([readServerCertificates(socket, host), timeout]);
  } catch (err) {
    try { await socket?.close(); } catch { /* ignore */ }
    if (err instanceof AppError) throw err;
    const c = classifyNetworkError(err);
    throw new AppError('TLS_CONNECT_FAILED', `Could not open a TLS connection to ${host}:${port}. ${c.message} Note: Cloudflare Workers cannot open sockets to addresses inside Cloudflare's own network, so sites served through Cloudflare cannot be inspected here.`, 502, { category: c.category });
  } finally {
    clearTimeout(timer);
  }
  const handshakeMs = Date.now() - started;
  if (!result.certs.length) throw new AppError('TLS_NO_CERT', 'The server completed the exchange without presenting a certificate.', 502);

  const chain = [];
  for (const der of result.certs.slice(0, 10)) chain.push(await parseCertificate(der));
  const leaf = chain[0];
  const hostnameMatch = matchesHostname(leaf, host);
  const chainLinks = chain.slice(0, -1).map((c, i) => c.issuer.text === chain[i + 1].subject.text);

  let platformTrust = { evaluated: false, reason: 'Trust is only evaluated for HTTPS ports.' };
  if (HTTPS_PORTS.includes(port) && !literal) {
    try {
      const r = await fetchFn(`https://${host}${port === 443 ? '' : `:${port}`}/`, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
      await r.body?.cancel().catch(() => {});
      platformTrust = { evaluated: true, trusted: true, reason: 'The Cloudflare runtime completed an HTTPS request using its trusted CA store.' };
    } catch (err) {
      const c = classifyNetworkError(err);
      platformTrust = c.category === 'TLS'
        ? { evaluated: true, trusted: false, reason: 'The runtime rejected the certificate chain (untrusted, expired, incomplete or mismatched).' }
        : { evaluated: false, reason: `Trust could not be evaluated: ${c.message}` };
    }
  }

  return {
    host, port,
    handshake: { protocol: result.hello?.version ?? 'TLS 1.2', cipherSuite: result.hello?.cipherSuite, probedVersions: ['TLS 1.2'], timeMs: handshakeMs },
    status: statusOf(leaf, hostnameMatch, now, platformTrust),
    hostnameMatch,
    daysRemaining: daysUntil(leaf.notAfter, now.getTime()),
    platformTrust,
    chain: chain.map((c, i) => ({ position: i === 0 ? 'leaf' : i === chain.length - 1 && c.selfSigned ? 'root' : 'intermediate', ...c, issuedByNext: i < chainLinks.length ? chainLinks[i] : null })),
    limitations: 'Certificate signatures are not verified by this tool. Only TLS 1.2 is probed. Revocation (OCSP/CRL) is not checked.',
  };
}
