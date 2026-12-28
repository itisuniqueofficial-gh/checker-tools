import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { DNS_TYPES, DNS_TYPE_LIST, DEFAULT_PROVIDER, DOH_PROVIDERS, LIMITS } from '../../src/core/constants.js';
import { normalizeHostname, ipVersion } from '../../src/core/validators.js';
import { lookupDns, reverseName } from '../../src/services/dns-service.js';

// GET /api/dns?name=example.com&type=A,MX&provider=cloudflare
export const onRequest = createEndpoint(async ({ params }) => {
  const rawName = params.get('name') ?? '';
  const provider = params.get('provider') || DEFAULT_PROVIDER;
  if (!(provider in DOH_PROVIDERS)) throw new AppError('INVALID_PROVIDER', `Unknown resolver. Use one of: ${Object.keys(DOH_PROVIDERS).join(', ')}.`, 400);
  const typeParam = (params.get('type') || 'A').toUpperCase();
  const types = typeParam === 'ALL' ? DNS_TYPE_LIST : [...new Set(typeParam.split(',').map((t) => t.trim()).filter(Boolean))];
  if (!types.length || types.length > LIMITS.maxTypesPerRequest) throw new AppError('INVALID_TYPE', 'Select between 1 and 14 record types.', 400);
  const bad = types.find((t) => !(t in DNS_TYPES));
  if (bad) throw new AppError('INVALID_TYPE', `Unsupported record type "${bad}".`, 400);

  let name;
  if (ipVersion(rawName.trim())) {
    if (types.some((t) => t !== 'PTR')) throw new AppError('INVALID_INPUT', 'An IP address can only be used with the PTR record type.', 400);
    name = reverseName(rawName.trim());
  } else {
    const v = normalizeHostname(rawName);
    if (!v.ok) throw new AppError('INVALID_INPUT', v.error, 400);
    name = v.value;
  }
  const out = await lookupDns({ name, types, provider });
  return { query: { name, input: rawName.trim(), types, provider }, ...out };
}, endpointOptions('dns'));
