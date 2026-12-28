import { codeSection, finding, kvSection, makeReport, tableSection } from '../core/report.js';
import { compileRegex } from '../engines/regex-run.js';

export const TIMEOUT_MS = 1500;

/** Runs the matcher in a module Worker and terminates it when it takes longer than `timeoutMs`. */
function workerRunner(payload, { signal, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./regex-worker.js', import.meta.url), { type: 'module' });
    const done = (fn, v) => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); worker.terminate(); fn(v); };
    const timer = setTimeout(() => done(resolve, { timedOut: true }), timeoutMs);
    const onAbort = () => done(reject, new DOMException('Cancelled', 'AbortError'));
    signal?.addEventListener('abort', onAbort);
    worker.onmessage = (e) => done(resolve, e.data);
    worker.onerror = (e) => done(resolve, { ok: false, error: e.message || 'The worker failed to start. The page may block workers.' });
    worker.postMessage(payload);
  });
}

const show = (s) => (s === null ? '(did not participate)' : JSON.stringify(s));

/** @param {{pattern:string, flags?:string, text?:string, replacement?:string}} values  @param {{signal?:AbortSignal, runner?:Function, timeoutMs?:number}} [o] */
export default async function run({ pattern, flags = 'g', text = '', replacement = '' }, { signal, runner, timeoutMs = TIMEOUT_MS } = {}) {
  const c = compileRegex(pattern, flags.trim());
  if (!c.ok) return makeReport({ status: 'fail', headline: `Invalid regular expression: ${c.error}`, findings: [finding('high', c.error, { remediation: 'This tool uses JavaScript (ECMAScript) regex syntax, which differs from PCRE, Python and others.' })] });
  const exec = runner ?? (typeof Worker === 'undefined' ? null : workerRunner);
  if (!exec) return makeReport({ status: 'fail', headline: 'Web Workers are not available in this browser, so the pattern cannot be run safely.', findings: [finding('high', 'Web Workers are not available', { remediation: 'A worker is needed to stop runaway patterns. Use a current browser.' })] });
  const res = await exec({ pattern, flags: flags.trim(), text, replacement: replacement === '' ? null : replacement, maxMatches: 1000 }, { signal, timeoutMs });
  if (res.timedOut) {
    return makeReport({
      status: 'fail', headline: `Stopped: the pattern ran for more than ${(timeoutMs / 1000).toFixed(1)} seconds.`,
      findings: [finding('high', 'Probable catastrophic backtracking', { evidence: `The matcher did not finish within ${timeoutMs} ms and was terminated.`, remediation: 'Nested quantifiers such as (a+)+ or (.*)* take exponential time on some inputs. Make alternatives mutually exclusive, use possessive-style lookahead tricks, or shorten the text.' })],
    });
  }
  if (!res.ok) return makeReport({ status: 'fail', headline: `The pattern could not be run: ${res.error}`, findings: [finding('high', res.error)] });
  const r = res.result;
  if (!r.ok) return makeReport({ status: 'fail', headline: `Invalid regular expression: ${r.error}`, findings: [finding('high', r.error)] });
  const n = r.matches.length;
  const rows = r.matches.map((m, i) => ({
    n: i + 1, index: m.index, length: m.match.length, match: show(m.match),
    groups: [...m.groups.map((g) => `${g.index}: ${show(g.value)}`), ...(m.named ? Object.entries(m.named).map(([k, v]) => `${k}: ${show(v ?? null)}`) : [])].join('\n'),
  }));
  const findings = [];
  if (r.truncated) findings.push(finding('low', 'Only the first 1,000 matches are listed'));
  if (!flags.includes('g') && n === 1) findings.push(finding('info', 'Without the g flag only the first match is found', { remediation: 'Add g to find every match.' }));
  const sections = [];
  if (n) sections.push(tableSection('Matches', [{ key: 'n', label: '#', num: true }, { key: 'index', label: 'Index', num: true }, { key: 'length', label: 'Length', num: true }, { key: 'match', label: 'Match', mono: true }, { key: 'groups', label: 'Groups', mono: true }], rows));
  if (r.replaced !== null) sections.push(codeSection('Replacement preview', r.replaced));
  sections.push(kvSection('Pattern', [['Pattern', pattern, 'mono'], ['Flags', flags || '(none)', 'mono'], ['Text length', `${text.length} characters`], ['Named groups', r.groupNames.join(', ')]]));
  return makeReport({
    status: findings.some((f) => f.severity === 'low') ? 'warn' : 'info', headline: n ? `${n}${r.truncated ? '+' : ''} match${n === 1 ? '' : 'es'} found.` : 'No matches.',
    findings, sections,
    notes: [`The pattern runs in a background worker and is stopped after ${(timeoutMs / 1000).toFixed(1)} seconds. JavaScript regex syntax and semantics apply; other languages may behave differently.`],
  });
}
