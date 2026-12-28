import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { normalizeHostname } from '../../src/core/validators.js';
import { propagate } from '../../src/services/dns-service.js';

// GET /api/propagation?name=example.com&type=A
export const onRequest = createEndpoint(async ({ params }) => {
  const v = normalizeHostname(params.get('name') ?? '');
  if (!v.ok) throw new AppError('INVALID_INPUT', v.error, 400);
  const out = await propagate({ name: v.value, type: (params.get('type') || 'A').toUpperCase() });
  return { ...out, disclaimer: 'These are answers from independent public DNS resolvers queried from Cloudflare\'s network. They show resolver agreement and cache state, not geographic propagation.' };
}, endpointOptions('propagation'));
