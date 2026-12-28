import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { DEFAULT_PROVIDER, DOH_PROVIDERS } from '../../src/core/constants.js';
import { normalizeHostname } from '../../src/core/validators.js';
import { inspectNameservers } from '../../src/services/nameserver-service.js';

// GET /api/nameservers?name=example.com&provider=cloudflare
export const onRequest = createEndpoint(async ({ params, signal }) => {
  const v = normalizeHostname(params.get('name') ?? '');
  if (!v.ok) throw new AppError('INVALID_INPUT', v.error, 400);
  const provider = params.get('provider') || DEFAULT_PROVIDER;
  if (!(provider in DOH_PROVIDERS)) throw new AppError('INVALID_PROVIDER', 'Unknown resolver.', 400);
  return inspectNameservers(v.value, { provider, signal });
}, endpointOptions('nameservers'));
