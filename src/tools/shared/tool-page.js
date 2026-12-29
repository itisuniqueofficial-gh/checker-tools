// Shared controller for every tool page: validation, submit, loading,
// cancellation, result/empty/error states, clear and copy.
import { apiGet } from '../../core/api-client.js';
import { AppError } from '../../core/error-handler.js';
import { h, icon } from '../../core/dom.js';
import { cacheNotice, emptyState, errorState, loadingState } from '../../components/loading.js';
import { announce, copyText } from '../../components/notifications.js';
import '../../components/navigation.js';

function readValues(form) {
  const values = {};
  for (const el of form.elements) {
    if (!el.name || el.disabled) continue;
    if (el.type === 'checkbox') {
      (values[el.name] ||= []);
      if (el.checked) values[el.name].push(el.value);
    } else {
      values[el.name] = el.value.trim();
    }
  }
  return values;
}

/**
 * @param {{
 *  validate: (values:object)=>string|null,
 *  request: (values:object)=>{path:string, params:object},
 *  render: (data:object, values:object)=>Node,
 *  toText: (data:object)=>string,
 *  emptyText?: string,
 *  loadingText?: string,
 * }} cfg
 */
export function mountTool(cfg) {
  const form = document.getElementById('tool-form');
  const results = document.getElementById('results');
  const submit = document.getElementById('submit-btn');
  const cancel = document.getElementById('cancel-btn');
  const formError = document.getElementById('form-error');
  const initialEmpty = results.firstElementChild;
  let controller = null;

  const setState = (state, ...nodes) => {
    results.dataset.state = state;
    results.replaceChildren(...nodes.filter(Boolean)); // replaceChildren would print "null" for an absent node
  };
  const showFormError = (msg) => {
    formError.textContent = msg || '';
    formError.hidden = !msg;
    for (const el of form.querySelectorAll('[aria-invalid]')) el.removeAttribute('aria-invalid');
    if (!msg) return;
    // Point assistive tech at the field that failed validation.
    const field = /record type/i.test(msg) ? form.querySelector('input[type=checkbox]') : form.querySelector('input[type=text], input[type=url], input[type=number]');
    field?.setAttribute('aria-invalid', 'true');
    field?.focus();
  };
  const busy = (on) => {
    submit.disabled = on;
    submit.setAttribute('aria-busy', String(on));
    cancel.hidden = !on;
  };

  async function run() {
    if (controller) return; // duplicate submission guard
    const values = readValues(form);
    const problem = cfg.validate(values);
    showFormError(problem);
    if (problem) return;
    const current = new AbortController();
    controller = current;
    busy(true);
    setState('loading', loadingState(cfg.loadingText));
    try {
      const { path, params } = cfg.request(values);
      const data = await apiGet(path, params, { signal: current.signal });
      // Cancel or Clear took over while the request was in flight.
      if (current !== controller) return;
      const text = cfg.toText(data);
      const tools = h('div', { class: 'result-tools' },
        h('button', { type: 'button', class: 'btn', onclick: () => copyText(text, 'Results copied') }, icon('copy'), h('span', {}, 'Copy results')),
        h('button', { type: 'button', class: 'btn', onclick: () => copyText(JSON.stringify(data, null, 2), 'JSON copied') }, icon('code'), h('span', {}, 'Copy JSON')));
      setState('result', tools, cacheNotice(data), cfg.render(data, values));
      const share = new URLSearchParams();
      for (const [k, v] of Object.entries(values)) if (typeof v === 'string' && v) share.set(k, v);
      history.replaceState(null, '', `${window.location.pathname}?${share}`);
      results.setAttribute('tabindex', '-1');
      results.focus({ preventScroll: false });
      announce(`Results ready: ${results.querySelectorAll('.result-block').length} section(s) shown below.`);
    } catch (err) {
      if (current !== controller) return;
      if (err?.name === 'AbortError') {
        setState('empty', emptyState('Request cancelled.'));
      } else if (err instanceof AppError) {
        setState('error', errorState(err.status === 429 ? 'Rate limit reached' : 'The check could not be completed', err.message, err.code, err.status));
      } else {
        console.error(err);
        setState('error', errorState('Unexpected error', 'Something went wrong while showing the result.'));
      }
    } finally {
      if (controller === current) {
        controller = null;
        busy(false);
      }
    }
  }

  /** Stop the running request and release the form at once, so a late response can never overwrite later state. */
  function stop(message) {
    if (!controller) return false;
    controller.abort();
    controller = null;
    busy(false);
    if (message) setState('empty', emptyState(message));
    return true;
  }

  form.addEventListener('input', () => form.querySelectorAll('[aria-invalid]').forEach((el) => el.removeAttribute('aria-invalid')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    run();
  });
  cancel.addEventListener('click', () => { if (stop('Request cancelled.')) announce('Request cancelled.'); });
  form.addEventListener('reset', () => {
    stop();
    showFormError('');
    setState('empty', initialEmpty.cloneNode(true));
    announce('Form cleared.');
    history.replaceState(null, '', window.location.pathname);
    // let the browser restore defaults first, then focus
    setTimeout(() => form.querySelector('input:not([type=checkbox])')?.focus(), 0);
  });
  for (const [attr, checked] of [['data-check-all', true], ['data-check-none', false]]) {
    form.querySelectorAll(`[${attr}]`).forEach((btn) => btn.addEventListener('click', () => {
      form.querySelectorAll(`input[name="${btn.getAttribute(attr)}"]`).forEach((c) => { c.checked = checked; });
    }));
  }

  // Shareable links: ?name=example.com prefills and runs the check.
  const q = new URLSearchParams(window.location.search);
  let prefilled = false;
  for (const el of form.elements) {
    if (!el.name || el.type === 'checkbox' || !q.has(el.name)) continue;
    el.value = q.get(el.name);
    prefilled = true;
  }
  if (prefilled) {
    queueMicrotask(run);
  }
  return { run };
}
