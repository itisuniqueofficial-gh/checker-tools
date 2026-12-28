import { connect } from 'cloudflare:sockets';
import { onCheckRequest } from '../../../src/server/check-endpoint.js';

// GET /api/check/<tool-id>?...   One route for every generic server-side tool; see src/catalog and AGENTS.md.
// `connect` is passed in because only Functions may import cloudflare:sockets (src/ must stay runtime-agnostic).
export const onRequest = (context) => onCheckRequest(Object.assign(context, { connect }));
