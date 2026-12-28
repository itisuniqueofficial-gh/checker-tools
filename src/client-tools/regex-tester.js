import { codeSection, finding, kvSection, makeReport, tableSection } from '../core/report.js';
import { compileRegex } from '../engines/regex-run.js';

export const TIMEOUT_MS = 1500;
/** How long the worker file may take to load before the run is reported as a start-up failure (not as backtracking). */
export const STARTUP_MS = 10000;

/**
 * Runs the matcher in a module Worker and terminates it when it takes longer than `timeoutMs`. The worker announces
 * { ready: true } once its script has loaded; only then is the payload sent and the timer started, so a slow first
 * download of the worker script is never mistaken for catastrophic backtracking.
 */
export function workerRunner(payload, { signal, timeoutMs, startupMs = STARTUP_MS }, WorkerImpl = globalThis.Worker) {
  return new Promise((resolve, reject) => {
    const worker = new WorkerImpl(new URL('./regex-worker.js', import.meta.url), { type: 'module' });
    let timer = setTimeout(() => done(resolve, { ok: false, error: 'The worker did not start in time. The page may block workers or the network is slow.' }), startupMs);
    const done = (fn, v) => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); worker.terminate(); fn(v); };
    const onAbort = () => done(reject, new DOMException('Cancelled', 'AbortError'));
    signal?.addEventListener('abort', onAbort);
    worker.onmessage = (e) => {
      if (e.data?.ready) {
        clearTimeout(timer);
        timer = setTimeout(() => done(resolve, { timedOut: true }), timeoutMs);
        worker.postMessage(payload);
        return;
      }
      done(resolve, e.data);
    };
    worker.onerror = (e) => done(resolve, { ok: false, error: e.message || 'The worker failed to start. The page may block workers.' });
  });
}

const show = (s, length) => {
  if (s === null || s === undefined) return '(did not participate)';
  return length > s.length ? `${JSON.stringify(s)}… (${length.toLocaleString('en-US')} characters, shown cut at ${s.length})` : JSON.stringify(s);
};
// The browser's own message already starts with this text.
const bare = (msg) => String(msg).replace(/^Invalid regular expression:\s*/, '');

/** @param {{pattern:string, flags?:string, text?:string, replacement?:string}} values  @param {{signal?:AbortSignal, runner?:Function, timeoutMs?:number}} [o] */
export default async function run({ pattern, flags = '', text = '', replacement = '' }, { signal, runner, timeoutMs = TIMEOUT_MS } = {}) {
  const c = compileRegex(pattern, flags.trim());
  if (!c.ok) return makeReport({ status: 'fail', headline: `Invalid regular expression: ${bare(c.error)}`, findings: [finding('high', bare(c.error), { remediation: 'This tool uses JavaScript (ECMAScript) regex syntax, which differs from PCRE, Python and others.' })] });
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
  if (!r.ok) return makeReport({ status: 'fail', headline: `Invalid regular expression: ${bare(r.error)}`, findings: [finding('high', bare(r.error))] });
  const n = r.matches.length;
  const rows = r.matches.map((m, i) => ({
    n: i + 1, index: m.index, length: m.length ?? m.match.length, match: show(m.match, m.length ?? m.match.length),
    groups: [...m.groups.map((g) => `${g.index}: ${show(g.value, g.length)}`), ...(m.named ? Object.entries(m.named).map(([k, v]) => `${k}: ${show(v ?? null)}`) : [])].join('\n'),
  }));
  const findings = [];
  if (r.truncated) findings.push(finding('low', r.truncatedBy === 'size' ? `Only the first ${n.toLocaleString('en-US')} matches are listed: the listed text reached its size limit` : 'Only the first 1,000 matches are listed', { remediation: 'Make the pattern more specific or shorten the text. Matches and groups longer than 300 characters are shown cut; their full length is given.' }));
  if (r.replacedTruncated) findings.push(finding('low', 'The replacement preview is truncated', { evidence: 'It covers only the matches that were listed (at most 1,000) and at most 1,000,000 characters; the text after the last replaced match is not shown.', remediation: 'Narrow the pattern or shorten the text to see the whole result.' }));
  if (!flags.includes('g') && n === 1) findings.push(finding('info', 'Without the g flag only the first match is found', { remediation: 'Add g to find every match.' }));
  const sections = [];
  if (n) sections.push(tableSection('Matches', [{ key: 'n', label: '#', num: true }, { key: 'index', label: 'Index', num: true }, { key: 'length', label: 'Length', num: true }, { key: 'match', label: 'Match', mono: true }, { key: 'groups', label: 'Groups', mono: true }], rows));
  if (r.replaced !== null) sections.push(codeSection(r.replacedTruncated ? 'Replacement preview (truncated)' : 'Replacement preview', r.replaced));
  sections.push(kvSection('Pattern', [['Pattern', pattern, 'mono'], ['Flags', flags || '(none)', 'mono'], ['Text length', `${text.length} characters`], ['Named groups', r.groupNames.join(', ')]]));
  return makeReport({
    status: findings.some((f) => f.severity === 'low') ? 'warn' : 'info', headline: n ? `${n}${r.truncated ? '+' : ''} match${n === 1 ? '' : 'es'} found.` : 'No matches.',
    findings, sections,
    notes: [`The pattern runs in a background worker and is stopped after ${(timeoutMs / 1000).toFixed(1)} seconds. JavaScript regex syntax and semantics apply; other languages may behave differently.`],
  });
}
