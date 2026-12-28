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

/** Older browsers and non-secure contexts have no async Clipboard API; a temporary textarea and execCommand still work there. */
function legacyCopy(text) {
  const area = h('textarea', { readonly: true, class: 'sr-only', 'aria-hidden': 'true', tabindex: '-1' });
  area.value = text;
  document.body.append(area);
  area.select();
  let ok;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  area.remove();
  return ok;
}

export async function copyText(text, label = 'Copied to clipboard') {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('no clipboard API');
    await navigator.clipboard.writeText(text);
    notify(label);
  } catch {
    if (legacyCopy(text)) notify(label);
    else notify('Copy failed: this browser blocked clipboard access. Select the text and copy it manually.', 'error');
  }
}
