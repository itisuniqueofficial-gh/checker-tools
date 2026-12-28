// The single Pages Function behind GET /api/check/<id>. Validation, rate limits, caching, the subrequest budget and the
// response envelope are identical for every tool; only the handler differs.
import { createEndpoint, rateLimit } from '../core/response.js';
import { AppError } from '../core/error-handler.js';
import { Deduper } from '../core/cache.js';
import { validateFields } from '../core/field-validation.js';
import { toolById } from '../catalog/index.js';
import { createContext } from './context.js';
import { HANDLERS } from './index.js';

const CHECK_TIMEOUT_MS = 25000;
const GLOBAL_PER_MINUTE = 90;
const deduper = new Deduper();
const CRAWLER_UAS = new Set(['googlebot', 'googlebotMobile', 'bingbot']);
export const CRAWLER_UA_NOTE = 'The crawler user agent was sent from Cloudflare\'s network, not from the crawler\'s own addresses. Sites that verify crawlers by IP or reverse DNS can answer the real crawler differently.';

function resolveOptions(context) {
  const id = context.params?.id;
  const tool = toolById(String(id));
  if (!tool || tool.mode !== 'server' || !HANDLERS[tool.id]) throw new AppError('UNKNOWN_TOOL', `There is no checker called "${String(id).slice(0, 60)}".`, 404);
  return { name: `check:${tool.id}`, limit: tool.limit, cacheSeconds: tool.cacheSeconds };
}

export const onCheckRequest = createEndpoint(async ({ params, request, env, signal, context }) => {
  const tool = toolById(context.params.id);
  const client = request.headers.get('cf-connecting-ip') || 'unknown';
  const global = rateLimit(`check-all:${client}`, { limit: GLOBAL_PER_MINUTE });
  if (!global.allowed) throw new AppError('RATE_LIMITED', `Rate limit exceeded. Retry in ${global.retryAfter}s.`, 429, { retryAfter: global.retryAfter });

  const parsed = validateFields(tool.fields, (name) => params.get(name));
  if (!parsed.ok) throw new AppError('INVALID_INPUT', parsed.error, 400, { field: parsed.field });

  const key = `${tool.id}|${JSON.stringify(parsed.values)}`;
  return deduper.run(key, async () => {
    const started = Date.now();
    const deadline = AbortSignal.any([AbortSignal.timeout(CHECK_TIMEOUT_MS), ...(signal ? [signal] : [])]);
    const ctx = createContext({ request, env, signal: deadline, values: parsed.values, connect: context.connect });
    const timeout = new Promise((_, reject) => deadline.addEventListener('abort', () => reject(new AppError('CHECK_TIMEOUT', `The check did not finish within ${CHECK_TIMEOUT_MS / 1000} seconds.`, 504)), { once: true }));
    const report = await Promise.race([HANDLERS[tool.id](parsed.values, ctx), timeout]);
    // A crawler user agent changes only the header: the request still comes from Cloudflare's network, not the crawler's.
    if (CRAWLER_UAS.has(parsed.values.ua) && !(report.notes || []).some((n) => /come from Cloudflare|from Cloudflare's network/.test(n))) report.notes = [...(report.notes || []), CRAWLER_UA_NOTE];
    return {
      tool: tool.id,
      ...report,
      checkedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      ...(ctx.cf?.colo ? { vantage: `Cloudflare ${ctx.cf.colo}` } : {}),
      subrequests: ctx.budget.used,
    };
  });
}, resolveOptions);
