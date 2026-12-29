import { kvSection, makeReport, tableSection } from '../core/report.js';
import { checkHtml } from '../engines/html-check.js';
import { capFindings, located } from '../engines/diagnostics.js';

const SEVERITY = { error: 'high', warning: 'medium', info: 'info' };

export default function run({ html }) {
  const { issues, stats } = checkHtml(html);
  const errors = issues.filter((x) => x.severity === 'error').length;
  const warnings = issues.filter((x) => x.severity === 'warning').length;
  // Cap before building findings: located() cuts a source excerpt per finding, which is wasted work for the ones never shown.
  const capped = capFindings(issues);
  const findings = capped.findings.map((x) => located(SEVERITY[x.severity], html, { message: x.message, line: x.line, column: x.column, id: x.rule }));
  const omitted = capped.omitted;
  const rules = new Map();
  for (const x of issues) { const r = rules.get(x.rule) ?? { rule: x.rule, severity: x.severity, count: 0 }; r.count++; rules.set(x.rule, r); }
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  return makeReport({
    status: errors ? 'fail' : warnings ? 'warn' : 'pass',
    headline: errors || warnings ? `${plural(errors, 'error')} and ${plural(warnings, 'warning')} found in ${plural(stats.elements, 'element')}.` : `No structural problems found in ${plural(stats.elements, 'element')}.`,
    findings,
    sections: [
      kvSection('Document', [['Elements', stats.elements], ['Maximum nesting depth', stats.maxDepth], ['Doctype', stats.doctype ?? ''], ['lang', stats.lang ?? ''], ['Title', stats.title ? String(stats.title).trim().slice(0, 120) : ''], ['Images', stats.images], ['Links', stats.links], ['Forms', stats.forms], ['Scripts', stats.scripts], ['Comments', stats.comments]]),
      ...(rules.size ? [tableSection('Issues by rule', [{ key: 'rule', label: 'Rule', mono: true }, { key: 'severity', label: 'Severity' }, { key: 'count', label: 'Count', num: true }], [...rules.values()].sort((a, b) => b.count - a.count))] : []),
    ],
    notes: [
      'This is an HTML structure checker. It finds unclosed and mis-nested tags, invalid parent/child combinations, duplicate ids and attributes, obsolete elements and missing document essentials. It does not validate against the full HTML Living Standard (content models, attribute value syntax, ARIA and so on).',
      ...(stats.elements && !stats.isDocument ? ['Treated as an HTML fragment: document-level checks (doctype, lang, title, charset) were skipped.'] : []),
      ...(omitted ? [`${omitted} more issue${omitted === 1 ? '' : 's'} not shown; fix the first ones and check again.`] : []),
    ],
  });
}
