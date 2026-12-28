// Browser client for the /api routes. Always returns parsed JSON or throws AppError.
import { AppError } from './error-handler.js';

export async function apiGet(path, params = {}, { signal } = {}) {
  const url = new URL(path, window.location.origin);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, v);
  }
  let res;
  try {
    res = await fetch(url, { signal, headers: { accept: 'application/json' } });
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    throw new AppError('NETWORK', 'Could not reach the Checker Tools API. Check your connection and try again.', 0);
  }
  let body;
  try {
    body = await res.json();
  } catch {
    throw new AppError('BAD_RESPONSE', `The API returned an unexpected response (HTTP ${res.status}).`, res.status);
  }
  if (!res.ok || !body.ok) {
    const e = body?.error || {};
    throw new AppError(e.code || 'ERROR', e.message || `The request failed (HTTP ${res.status}).`, res.status, e.details);
  }
  return body;
}
