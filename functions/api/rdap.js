import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { normalizeDomain } from '../../src/core/validators.js';
import { lookupDomain } from '../../src/services/rdap-service.js';

// GET /api/rdap?name=example.com
export const onRequest = createEndpoint(async ({ params, signal }) => {
  const v = normalizeDomain(params.get('name') ?? '');
  if (!v.ok) throw new AppError('INVALID_INPUT', v.error, 400);
  return lookupDomain(v.value, { signal });
}, endpointOptions('rdap'));
