import { connect } from 'cloudflare:sockets';
import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { normalizeHostname } from '../../src/core/validators.js';
import { inspectCertificate } from '../../src/services/tls-service.js';

// GET /api/ssl?host=example.com&port=443
export const onRequest = createEndpoint(async ({ params, url }) => {
  const v = normalizeHostname(params.get('host') ?? '', { allowIp: true });
  if (!v.ok) throw new AppError('INVALID_INPUT', v.error, 400);
  if (v.value === url.hostname) throw new AppError('URL_BLOCKED', 'Blocked: this service will not inspect itself.', 400);
  const port = Number(params.get('port') || 443);
  if (!Number.isInteger(port)) throw new AppError('INVALID_INPUT', 'Port must be a number.', 400);
  return inspectCertificate({ host: v.value, port, connect });
}, endpointOptions('ssl'));
