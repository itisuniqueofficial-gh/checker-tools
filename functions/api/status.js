import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { traceHttp } from '../../src/services/http-service.js';
import { SELF_HOSTS } from '../../src/server/context.js';

// GET /api/status?url=https://example.com   (same engine as /api/headers, HEAD-first would hide errors, so GET)
export const onRequest = createEndpoint(async ({ params, url, signal }) => {
  const r = await traceHttp(params.get('url') ?? '', { method: 'GET', selfHost: [...SELF_HOSTS, url.hostname], signal });
  // Status checks do not need the full header list.
  const { headers, ...rest } = r;
  return { ...rest, headerCount: headers.length };
}, endpointOptions('status'));
