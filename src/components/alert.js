import { h, icon } from '../core/dom.js';

const ICONS = { info: 'circle-info', warning: 'triangle-exclamation', danger: 'triangle-exclamation' };

/** Shared alert box. kind: 'info' | 'warning' | 'danger'. Children are text or nodes. */
export const alert = (kind, ...children) => h('p', { class: `alert alert-${kind}` }, icon(ICONS[kind]), h('span', {}, ...children));
