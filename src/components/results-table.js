import { h } from '../core/dom.js';

/**
 * Accessible data table. Explicit roles keep table semantics when CSS turns the
 * rows into stacked blocks on narrow screens.
 * @param {{key:string,label:string,mono?:boolean,num?:boolean,render?:(row:object)=>Node|string}[]} columns
 * @param {object[]} rows
 */
export function resultsTable(columns, rows, { caption } = {}) {
  const head = h('tr', { role: 'row' }, columns.map((c) => h('th', { scope: 'col', role: 'columnheader' }, c.label)));
  const body = rows.map((row) => h('tr', { role: 'row' }, columns.map((c) => {
    const v = c.render ? c.render(row) : row[c.key];
    return h('td', { role: 'cell', 'data-label': c.label, class: [c.mono ? 'mono' : '', c.num ? 'num' : ''].join(' ').trim() }, v ?? '-');
  })));
  return h('div', { class: 'table-wrap' }, h('table', { class: 'stack', role: 'table' }, caption ? h('caption', {}, caption) : null, h('thead', { role: 'rowgroup' }, head), h('tbody', { role: 'rowgroup' }, body)));
}

export const badge = (text, kind = '') => h('span', { class: `badge ${kind}`.trim() }, text);

export function kvList(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => h('div', { class: 'kv-row' }, h('dt', {}, k), h('dd', {}, v))));
}

export function block(title, body, right) {
  return h('section', { class: 'result-block' }, h('div', { class: 'result-head' }, h('h2', {}, title), right || null), h('div', { class: 'result-body' }, body));
}
