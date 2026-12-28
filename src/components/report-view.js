// Renders the shared report format (src/core/report.js) as DOM. One renderer for every checker tool.
import { h, icon } from '../core/dom.js';
import { badge, block, kvList, resultsTable } from './results-table.js';
import { copyText } from './notifications.js';

const STATUS = {
  pass: { label: 'Pass', kind: 'ok', alert: 'success', icon: 'circle-check' },
  warn: { label: 'Needs attention', kind: 'warn', alert: 'warning', icon: 'triangle-exclamation' },
  fail: { label: 'Problems found', kind: 'err', alert: 'danger', icon: 'circle-xmark' },
  info: { label: 'Result', kind: '', alert: 'info', icon: 'circle-info' },
};
const SEVERITY_KIND = { critical: 'err', high: 'err', medium: 'warn', low: 'warn', info: '' };

const cellNode = (c) => (c && typeof c === 'object' && 'text' in c ? (c.kind ? badge(c.text, c.kind) : String(c.text)) : c ?? '-');
const cellString = (c) => (c && typeof c === 'object' && 'text' in c ? c.text : c);

function findingsBlock(findings) {
  const items = findings.map((f) => h('li', { class: 'finding' },
    h('div', { class: 'finding-head' }, badge(f.severity.charAt(0).toUpperCase() + f.severity.slice(1), SEVERITY_KIND[f.severity]), h('strong', {}, f.title)),
    f.evidence ? h('p', { class: 'finding-line' }, h('span', { class: 'finding-label' }, 'Evidence: '), h('span', { class: 'cell-code' }, f.evidence)) : null,
    f.remediation ? h('p', { class: 'finding-line' }, h('span', { class: 'finding-label' }, 'Recommended fix: '), f.remediation) : null));
  return block(`Findings (${findings.length})`, h('ul', { class: 'finding-list' }, items));
}

function sectionBody(s) {
  switch (s.type) {
    case 'kv': return kvList(s.rows.map(([k, v, mono]) => [k, cellNode(v), mono]));
    case 'table': {
      if (!s.rows.length) return h('p', {}, s.empty || 'Nothing to show.');
      const columns = s.columns.map((c) => ({ ...c, render: (row) => cellNode(row[c.key]) }));
      return resultsTable(columns, s.rows);
    }
    case 'list': return s.items.length ? h('ul', { class: 'plain-list' }, s.items.map((i) => h('li', {}, cellString(i)))) : h('p', {}, 'Nothing to show.');
    case 'text': return h('p', {}, s.text);
    case 'code': return h('pre', { class: 'code-block', tabindex: '0' }, h('code', {}, s.text));
    case 'serp': return h('div', { class: 'serp' },
      h('p', { class: 'serp-url' }, s.url),
      h('p', { class: 'serp-title' }, s.title_text),
      h('p', { class: 'serp-desc' }, s.description),
      s.note ? h('p', { class: 'hint' }, s.note) : null);
    case 'social': return h('div', { class: 'social-card' },
      s.image ? h('p', { class: 'hint' }, `Image: ${s.image}`) : h('p', { class: 'hint' }, 'No image declared.'),
      h('p', { class: 'social-title' }, s.title_text || 'No title'),
      h('p', {}, s.description || 'No description'),
      h('p', { class: 'hint' }, s.site || ''));
    default: return null;
  }
}

/** @param {object} report a report returned by /api/check/<id> or a client tool */
export function renderReport(report) {
  const st = STATUS[report.status] || STATUS.info;
  const nodes = [];
  nodes.push(h('div', { class: `alert alert-${st.alert}` }, icon(st.icon), h('span', {}, h('strong', {}, `${st.label}: `), report.headline)));
  const meta = [report.target ? `Target: ${report.target}` : null, report.checkedAt ? `Checked ${new Date(report.checkedAt).toUTCString()}` : null,
    report.vantage ? `from ${report.vantage}` : null, report.durationMs != null ? `${report.durationMs} ms` : null].filter(Boolean).join(' · ');
  if (meta) nodes.push(h('p', { class: 'result-meta' }, meta));
  if (report.findings?.length) nodes.push(findingsBlock(report.findings));
  for (const s of report.sections || []) {
    // code output (JSON, formatted XML, hashes, policies) gets its own copy button that copies exactly that text
    const copy = s.type === 'code' ? h('button', { type: 'button', class: 'btn', 'aria-label': `Copy ${s.title}`, onclick: () => copyText(s.text, `${s.title} copied`) }, icon('copy'), h('span', {}, 'Copy')) : null;
    nodes.push(block(s.title, sectionBody(s), copy));
  }
  if (report.unavailable?.length) {
    nodes.push(block('Could not be determined', h('ul', { class: 'plain-list' }, report.unavailable.map((u) => h('li', {}, h('strong', {}, `${u.what}: `), u.reason)))));
  }
  if (report.providers?.length) {
    nodes.push(block('Data sources', h('ul', { class: 'plain-list' }, report.providers.map((p) => h('li', {}, h('strong', {}, p.name), p.status ? ` (${p.status})` : '', p.note ? `: ${p.note}` : '')))));
  }
  for (const n of report.notes || []) nodes.push(h('p', { class: 'result-meta' }, n));
  return h('div', { class: 'report' }, nodes);
}
