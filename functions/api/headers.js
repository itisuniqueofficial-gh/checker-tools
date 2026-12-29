import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { traceHttp } from '../../src/services/http-service.js';
import { SELF_HOSTS } from '../../src/server/context.js';

// GET /api/headers?url=https://example.com&method=GET|HEAD
export const onRequest = createEndpoint(async ({ params, url, signal }) => {
  const method = (params.get('method') || 'GET').toUpperCase();
  return traceHttp(params.get('url') ?? '', { method, selfHost: [...SELF_HOSTS, url.hostname], signal });
}, endpointOptions('headers'));
