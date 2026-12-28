// Turns a located syntax problem into the finding shape every validator tool reports, so wording and fields stay consistent.
import { finding } from '../core/report.js';
import { lineExcerpt } from './source-pos.js';

/** Severity 'high' = invalid (the document fails); 'medium'/'low' = valid but questionable. */
export function located(severity, text, { message, line, column, hint, id }) {
  return finding(severity, `Line ${line}, column ${column}: ${message}`, { evidence: lineExcerpt(text, line, column), remediation: hint, id });
}

/** Cap a long diagnostics list so one broken file cannot produce thousands of findings. */
export function capFindings(list, max = 100) {
  if (list.length <= max) return { findings: list, omitted: 0 };
  return { findings: list.slice(0, max), omitted: list.length - max };
}
