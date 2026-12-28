import { createEndpoint } from '../../src/core/response.js';
import { traceHttp } from '../../src/services/http-service.js';

// GET /api/headers?url=https://example.com&method=GET|HEAD
export const onRequest = createEndpoint(async ({ params, url, signal }) => {
  const method = (params.get('method') || 'GET').toUpperCase();
  return traceHttp(params.get('url') ?? '', { method, selfHost: url.hostname, signal });
}, { name: 'headers', limit: 20 });
