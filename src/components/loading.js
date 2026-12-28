import { h } from '../core/dom.js';

export const loadingState = (text = 'Running live query…') => h('div', { class: 'state', role: 'status' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), h('p', {}, text));
export const emptyState = (text) => h('div', { class: 'state state-empty' }, h('i', { class: 'fa-regular fa-circle', 'aria-hidden': 'true' }), h('p', {}, text));
export const errorState = (title, message, code) => h('div', { class: 'state error', role: 'alert' }, h('i', { class: 'fa-solid fa-triangle-exclamation', 'aria-hidden': 'true' }), h('div', {}, h('strong', {}, title), h('p', {}, message), code ? h('p', { class: 'meta' }, `Code: ${code}`) : null));
