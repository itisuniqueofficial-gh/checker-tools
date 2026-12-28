import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { DEFAULT_PROVIDER, DOH_PROVIDERS } from '../../src/core/constants.js';
import { normalizeHostname } from '../../src/core/validators.js';
import { followCnameChain, resolveAddresses } from '../../src/services/dns-service.js';

// GET /api/cname?name=www.example.com&provider=cloudflare
export const onRequest = createEndpoint(async ({ params }) => {
  const v = normalizeHostname(params.get('name') ?? '');
  if (!v.ok) throw new AppError('INVALID_INPUT', v.error, 400);
  const provider = params.get('provider') || DEFAULT_PROVIDER;
  if (!(provider in DOH_PROVIDERS)) throw new AppError('INVALID_PROVIDER', 'Unknown resolver.', 400);
  const { chain, loop, truncated, final, last } = await followCnameChain(v.value, { provider });
  const addr = await resolveAddresses(final, { provider });
  const failed = [last, addr.a, addr.aaaa].find((r) => r && ['ERROR', 'TIMEOUT', 'SERVFAIL', 'REFUSED'].includes(r.status));
  return {
    name: v.value, provider, resolver: last.resolver, chain, loop, truncated, final,
    finalStatus: addr.a.status,
    addresses: [...addr.a.answers, ...addr.aaaa.answers].filter((r) => r.type === 'A' || r.type === 'AAAA').map((r) => ({ type: r.type, ip: r.value, ttl: r.ttl })),
    error: failed ? `${failed.resolver}: ${failed.error || failed.status}` : undefined,
  };
}, endpointOptions('cname'));
