import { h } from '../core/dom.js';

export function notify(message, kind = 'info', ms = 3500) {
  const region = document.getElementById('toasts');
  if (!region) return;
  const toast = h('div', { class: `toast ${kind === 'error' ? 'error' : ''}` }, message);
  region.append(toast);
  setTimeout(() => toast.remove(), ms);
}

export async function copyText(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    notify(label);
  } catch {
    notify('Copy is not available in this browser context.', 'error');
  }
}
