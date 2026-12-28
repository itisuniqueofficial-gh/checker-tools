// Runs a registered checker handler in Node against live services, the same way the Pages Function does (validation included).
import { validateFields } from '../../src/core/field-validation.js';
import { toolById } from '../../src/catalog/index.js';
import { HANDLERS } from '../../src/server/index.js';
import { createContext } from '../../src/server/context.js';
import { nodeConnect } from './node-socket.js';

export async function runCheck(id, input = {}, { env = {}, baseFetch, connect = nodeConnect } = {}) {
  const tool = toolById(id);
  const parsed = validateFields(tool.fields, (name) => input[name]);
  if (!parsed.ok) throw new Error(`Invalid input for ${id}: ${parsed.error}`);
  const ctx = createContext({ request: new Request('https://checker.itisuniqueofficial.com/api/check/x'), env, values: parsed.values, connect, signal: AbortSignal.timeout(25000), ...(baseFetch ? { baseFetch } : {}) });
  const report = await HANDLERS[id](parsed.values, ctx);
  return { report, ctx };
}
