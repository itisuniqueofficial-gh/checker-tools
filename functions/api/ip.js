import { createEndpoint } from '../../src/core/response.js';
import { endpointOptions } from '../../src/core/api-spec.js';
import { AppError } from '../../src/core/error-handler.js';
import { ipVersion } from '../../src/core/validators.js';
import { lookupIp } from '../../src/services/ip-service.js';

// GET /api/ip?ip=8.8.8.8   (omit `ip` to inspect the caller's own address)
export const onRequest = createEndpoint(async ({ params, request, signal }) => {
  let ip = (params.get('ip') || '').trim();
  let self = false;
  if (!ip) {
    ip = request.headers.get('cf-connecting-ip') || '';
    self = true;
    if (!ip) throw new AppError('NO_CLIENT_IP', 'Your address is not available in this environment. Enter an IP address.', 400);
  }
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  if (!ipVersion(ip)) throw new AppError('INVALID_INPUT', 'Enter a valid IPv4 or IPv6 address.', 400);
  const out = await lookupIp(ip.toLowerCase(), { cf: self ? request.cf : undefined, signal });
  return { ...out, self };
}, endpointOptions('ip'));
