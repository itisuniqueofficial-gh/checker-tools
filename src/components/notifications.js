import { h } from '../core/dom.js';

/** Speak a short message through the page's polite live region. */
export function announce(message) {
  const region = document.getElementById('announcer');
  if (!region) return;
  region.textContent = '';
  // Re-set on the next frame so repeated identical messages are announced again.
  requestAnimationFrame(() => { region.textContent = message; });
}

/** Visual toast (hidden from assistive tech) plus a live-region announcement. */
export function notify(message, kind = 'info', ms = 3500) {
  const region = document.getElementById('toasts');
  if (region) {
    const toast = h('div', { class: kind === 'error' ? 'toast toast-error' : 'toast' }, message);
    region.append(toast);
    setTimeout(() => toast.remove(), ms);
  }
  announce(message);
}

export async function copyText(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    notify(label);
  } catch {
    notify('Copy is not available in this browser context.', 'error');
  }
}
