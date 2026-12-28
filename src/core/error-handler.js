// Error model shared by server and client.

export class AppError extends Error {
  /**
   * @param {string} code machine readable code, e.g. INVALID_INPUT
   * @param {string} message user facing message
   * @param {number} [status] HTTP status to return from an API
   * @param {object} [details] extra safe-to-expose context
   */
  constructor(code, message, status = 400, details = undefined) {
    super(message);
    this.name = 'AppError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export function errorBody(err) {
  if (err instanceof AppError) {
    return { ok: false, error: { code: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) } };
  }
  return { ok: false, error: { code: 'INTERNAL', message: 'Unexpected server error.' } };
}

/**
 * Map a low-level fetch/socket failure to a stable category. The runtime does
 * not give structured errors, so this is pattern based and falls back to
 * UNKNOWN rather than guessing.
 * @returns {{category: 'TIMEOUT'|'TLS'|'DNS'|'CONNECTION'|'UNKNOWN', message: string}}
 */
export function classifyNetworkError(err) {
  const chain = [];
  for (let e = err, i = 0; e && i < 5; e = e.cause, i++) {
    chain.push(`${e.name || ''} ${e.code || ''} ${e.message || ''}`);
  }
  const text = chain.join(' | ');
  if (/abort|timeout|timed out|ETIMEDOUT|UND_ERR_CONNECT_TIMEOUT/i.test(text)) {
    return { category: 'TIMEOUT', message: 'The server did not respond before the timeout.' };
  }
  if (/cert|ssl|tls|handshake|SELF_SIGNED|UNABLE_TO_VERIFY|HOSTNAME_MISMATCH|ERR_TLS/i.test(text)) {
    return { category: 'TLS', message: 'TLS negotiation or certificate validation failed.' };
  }
  if (/ENOTFOUND|EAI_AGAIN|getaddrinfo|dns|could not resolve|no such host/i.test(text)) {
    return { category: 'DNS', message: 'The hostname could not be resolved.' };
  }
  if (/ECONNREFUSED|ECONNRESET|EHOSTUNREACH|ENETUNREACH|connection (refused|reset|lost|closed)|network connection|fetch failed|socket/i.test(text)) {
    return { category: 'CONNECTION', message: 'A connection to the server could not be established or was dropped.' };
  }
  return { category: 'UNKNOWN', message: 'The request failed for an unclassified reason.' };
}
