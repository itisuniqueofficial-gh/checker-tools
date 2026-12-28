// The one result format every checker tool returns (server tools and client tools alike), plus text/CSV exporters.
// A report is plain JSON so it can cross the API boundary unchanged and be rendered by src/components/report-view.js.
//
//   { status, headline, target, findings[], sections[], providers[], unavailable[], notes[] }
//
// status: 'pass' | 'warn' | 'fail' | 'info'   (info = purely descriptive, nothing was judged)
// Cells in a table row may be a primitive or { text, kind: 'ok' | 'warn' | 'err' | 'unknown' }.

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_RANK = Object.fromEntries(SEVERITY_ORDER.map((s, i) => [s, SEVERITY_ORDER.length - i]));

/** A finding states what was detected, the evidence for it, and what to do about it. */
export function finding(severity, title, { evidence, remediation, id } = {}) {
  if (!(severity in SEVERITY_RANK)) throw new Error(`Unknown severity "${severity}"`);
  return { severity, title, ...(evidence ? { evidence } : {}), ...(remediation ? { remediation } : {}), ...(id ? { id } : {}) };
}

export const cell = (text, kind) => ({ text: String(text), kind });

export const kvSection = (title, rows) => ({ type: 'kv', title, rows: rows.filter((r) => r && r[1] !== undefined && r[1] !== null && r[1] !== '') });
export const tableSection = (title, columns, rows, extra = {}) => ({ type: 'table', title, columns, rows, ...extra });
export const listSection = (title, items) => ({ type: 'list', title, items });
export const textSection = (title, text) => ({ type: 'text', title, text });
export const codeSection = (title, text) => ({ type: 'code', title, text });

/** status derived from findings: any critical/high fails, any medium/low warns, otherwise passes. */
export function statusFromFindings(findings) {
  if (findings.some((f) => f.severity === 'critical' || f.severity === 'high')) return 'fail';
  if (findings.some((f) => f.severity === 'medium' || f.severity === 'low')) return 'warn';
  return 'pass';
}

/**
 * @param {object} p
 * @param {string} p.headline one sentence stating the outcome, with numbers
 * @param {'pass'|'warn'|'fail'|'info'} [p.status] defaults to statusFromFindings when there are findings
 * @param {{what:string, reason:string}[]} [p.unavailable] things that could not be determined (never presented as negative results)
 * @param {{name:string, url?:string, status?:string, note?:string}[]} [p.providers] third parties that supplied data
 */
export function makeReport({ headline, status, target, findings = [], sections = [], providers = [], unavailable = [], notes = [] }) {
  const sorted = [...findings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  return { status: status ?? (findings.length ? statusFromFindings(findings) : 'info'), headline, ...(target ? { target } : {}), findings: sorted, sections, providers, unavailable, notes };
}

const cellText = (c) => (c && typeof c === 'object' && 'text' in c ? c.text : c === null || c === undefined ? '' : String(c));

/** Plain-text rendering used by the Copy button. */
export function reportToText(r) {
  const out = [];
  out.push(`${r.headline || ''}${r.status ? ` [${r.status.toUpperCase()}]` : ''}`.trim());
  if (r.target) out.push(`Target: ${r.target}`);
  if (r.checkedAt) out.push(`Checked: ${r.checkedAt}`);
  for (const f of r.findings || []) {
    out.push('', `[${f.severity.toUpperCase()}] ${f.title}`);
    if (f.evidence) out.push(`  Evidence: ${f.evidence}`);
    if (f.remediation) out.push(`  Fix: ${f.remediation}`);
  }
  for (const s of r.sections || []) {
    out.push('', `## ${s.title}`);
    if (s.type === 'kv') for (const [k, v] of s.rows) out.push(`${k}: ${cellText(v)}`);
    else if (s.type === 'table') {
      out.push(s.columns.map((c) => c.label).join('\t'));
      for (const row of s.rows) out.push(s.columns.map((c) => cellText(row[c.key])).join('\t'));
    } else if (s.type === 'list') for (const i of s.items) out.push(`- ${i}`);
    else if (s.type === 'text' || s.type === 'code') out.push(s.text);
    else if (s.type === 'serp') out.push(`${s.title_text}\n${s.url}\n${s.description}`);
  }
  for (const u of r.unavailable || []) out.push('', `Not determined: ${u.what} (${u.reason})`);
  for (const p of r.providers || []) out.push(`Source: ${p.name}${p.url ? ` (${p.url})` : ''}${p.note ? `: ${p.note}` : ''}`);
  for (const n of r.notes || []) out.push(`Note: ${n}`);
  return out.join('\n');
}

const csvEscape = (v) => {
  const s = cellText(v);
  // Neutralise spreadsheet formula injection in exported data.
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
};

/** CSV of the first table section (or null when there is none). */
export function reportToCsv(r, index = 0) {
  const tables = (r.sections || []).filter((s) => s.type === 'table');
  const t = tables[index];
  if (!t) return null;
  return [t.columns.map((c) => csvEscape(c.label)).join(','), ...t.rows.map((row) => t.columns.map((c) => csvEscape(row[c.key])).join(','))].join('\r\n');
}
