import { h, icon } from '../core/dom.js';

export const loadingState = (text = 'Running live query…') => h('div', { class: 'state', role: 'status' }, h('span', { class: 'loading-bar', 'aria-hidden': 'true' }), h('p', {}, text));
export const emptyState = (text) => h('div', { class: 'state state-empty' }, icon('circle-info'), h('p', {}, text));
export const errorState = (title, message, code) => h('div', { class: 'alert alert-danger', role: 'alert' }, icon('triangle-exclamation'), h('div', {}, h('strong', { class: 'alert-title' }, title), h('p', {}, message), code ? h('p', { class: 'result-meta' }, `Error code: ${code}`) : null));
