import { h } from '../core/dom.js';

const BADGE = { ok: 'badge-success', warn: 'badge-warning', err: 'badge-danger' };

/**
 * Accessible data table. Explicit roles keep table semantics when CSS turns the
 * rows into stacked blocks on narrow containers.
 * @param {{key:string,label:string,mono?:boolean,num?:boolean,nowrap?:boolean,render?:(row:object)=>Node|string}[]} columns
 * @param {object[]} rows
 */
// Very large tables (a sitemap can list thousands of URLs) render their first rows at once and the rest in batches
// between frames, so the page stays responsive. The data, and therefore Copy and CSV export, are complete from the start.
const FIRST_ROWS = 200;
const BATCH_ROWS = 500;

export function resultsTable(columns, rows, { caption } = {}) {
  const head = h('tr', { role: 'row' }, columns.map((c) => h('th', { scope: 'col', role: 'columnheader' }, c.label)));
  const rowNode = (row) => h('tr', { role: 'row' }, columns.map((c) => {
    const v = c.render ? c.render(row) : row[c.key];
    const cls = [c.mono ? 'cell-code' : '', c.num ? 'cell-num' : '', c.nowrap ? 'cell-nowrap' : ''].filter(Boolean).join(' ');
    return h('td', { role: 'cell', 'data-label': c.label, class: cls || null }, v ?? '-');
  }));
  const tbody = h('tbody', { role: 'rowgroup' }, rows.slice(0, FIRST_ROWS).map(rowNode));
  let next = FIRST_ROWS;
  const more = () => {
    // stop once the table has been replaced (a new run or Clear)
    if (next >= rows.length || (next > FIRST_ROWS && !tbody.isConnected)) return;
    const frag = document.createDocumentFragment();
    for (const row of rows.slice(next, next + BATCH_ROWS)) frag.append(rowNode(row));
    tbody.append(frag);
    next += BATCH_ROWS;
    if (next < rows.length) setTimeout(more, 0);
  };
  if (rows.length > FIRST_ROWS) setTimeout(more, 0);
  return h('div', { class: 'table-wrap' }, h('table', { class: 'data-table', role: 'table' }, caption ? h('caption', {}, caption) : null, h('thead', { role: 'rowgroup' }, head), tbody));
}

/** kind: '' | 'ok' | 'warn' | 'err' */
export const badge = (text, kind = '') => h('span', { class: `badge ${BADGE[kind] || ''}`.trim() }, text);

/** pairs: [label, value, 'mono'?]. Empty values are skipped. 'mono' sets technical values in the monospace face. */
export function kvList(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v, mono]) => h('div', { class: 'kv-row' }, h('dt', {}, k), h('dd', { class: mono ? 'cell-code' : null }, v))));
}

export function block(title, body, right) {
  return h('section', { class: 'result-block' }, h('div', { class: 'result-head' }, h('h2', {}, title), right || null), h('div', { class: 'result-body' }, body));
}
