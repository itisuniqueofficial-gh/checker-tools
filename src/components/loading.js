import { h, icon } from '../core/dom.js';

export const loadingState = (text = 'Running live query…') => h('div', { class: 'state', role: 'status' }, h('span', { class: 'loading-bar', 'aria-hidden': 'true' }), h('p', {}, text));
/** Shown above any result that came from the edge cache instead of a live query (see markCached in core/response.js). */
export const cacheNotice = (data) => (data?.cache?.hit ? h('p', { class: 'alert alert-info' }, icon('circle-info'), h('span', {}, `Cached result: generated ${data.cache.ageSeconds ?? 'an unknown number of'} seconds ago (results of this tool may be reused for up to ${data.cache.maxAgeSeconds} seconds). Run it again later for a fresh query.`)) : null);

export const emptyState = (text) => h('div', { class: 'state state-empty' }, icon('circle-info'), h('p', {}, text));

/** What the user can do next, derived from the error code and HTTP status. The message itself (what happened, why) comes from the API. */
export function nextStep(code, status) {
  if (code === 'NETWORK') return 'Check your internet connection, then run the check again.';
  if (status === 429 || /RATE_LIMITED$/.test(code || '')) return 'Wait about a minute, then run the check again.';
  if (code === 'PROVIDER_NOT_CONFIGURED') return 'This data source is not available on this site. Try a related tool from the list below.';
  if (code === 'URL_BLOCKED') return 'Enter a public website address. Private, local and internal addresses cannot be checked.';
  if (code === 'HOST_NOT_FOUND' || code === 'UNSUPPORTED_TLD') return 'Check the spelling of the domain, or try a related tool.';
  if (status === 400 || code === 'INVALID_INPUT' || code === 'INVALID_TYPE') return 'Correct the value in the form above and run the check again.';
  if (code === 'BAD_RESPONSE' || status >= 500) return 'The service or the target did not answer correctly. Try again in a few minutes.';
  return 'Try again. If it keeps failing, the target or an upstream service may be unavailable.';
}

export const errorState = (title, message, code, status) => h('div', { class: 'alert alert-danger', role: 'alert' }, icon('triangle-exclamation'),
  h('div', {},
    h('strong', { class: 'alert-title' }, title),
    h('p', {}, message),
    h('p', { class: 'alert-next' }, h('strong', {}, 'What to do: '), nextStep(code, status)),
    code ? h('p', { class: 'result-meta' }, `Error code: ${code}`) : null));
