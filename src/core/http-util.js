// Runtime-agnostic helpers (Workers + Node + browsers). No Node-only APIs.
import { AppError } from './error-handler.js';

/** Read a response body as text, aborting once `max` bytes are exceeded. */
export async function readLimitedText(response, max) {
  const declared = Number(response.headers.get('content-length'));
  if (declared > max) {
    await response.body?.cancel().catch(() => {});
    throw new AppError('UPSTREAM_TOO_LARGE', 'The upstream response exceeded the size limit.', 502);
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      throw new AppError('UPSTREAM_TOO_LARGE', 'The upstream response exceeded the size limit.', 502);
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder().decode(buf);
}

export async function readLimitedJson(response, max) {
  const text = await readLimitedText(response, max);
  try {
    return JSON.parse(text);
  } catch {
    throw new AppError('UPSTREAM_INVALID', 'The upstream service returned invalid JSON.', 502);
  }
}

/** AbortSignal that fires on timeout or when the optional parent signal aborts. */
export function timeoutSignal(ms, parent) {
  const signals = [AbortSignal.timeout(ms)];
  if (parent) signals.push(parent);
  return AbortSignal.any(signals);
}
