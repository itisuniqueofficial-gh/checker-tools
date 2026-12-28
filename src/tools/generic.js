// Page controller for every catalog tool (server and client mode). Reads the tool definition from the page markup,
// validates with the same rules as the server, runs the check and renders the shared report.
import { apiGet } from '../core/api-client.js';
import { AppError } from '../core/error-handler.js';
import { validateFields } from '../core/field-validation.js';
import { reportToCsv, reportToText } from '../core/report.js';
import { h, icon } from '../core/dom.js';
import { renderReport } from '../components/report-view.js';
import { cacheNotice, emptyState, errorState, loadingState } from '../components/loading.js';
import { announce, copyText } from '../components/notifications.js';
import '../components/navigation.js';

const main = document.getElementById('main');
const toolId = main.dataset.tool;
const mode = main.dataset.mode;
const form = document.getElementById('tool-form');
const results = document.getElementById('results');
const submit = document.getElementById('submit-btn');
const cancel = document.getElementById('cancel-btn');
const formError = document.getElementById('form-error');
const initialEmpty = results.firstElementChild;
let controller = null;

/** Field descriptors rebuilt from the DOM so browser validation uses the same kinds as the server. */
function fieldsFromForm() {
  return [...form.elements].filter((el) => el.name).map((el) => ({
    name: el.name,
    label: form.querySelector(`label[for="${el.id}"]`)?.textContent || el.closest('label')?.textContent || el.name,
    type: el.type === 'checkbox' ? 'checkbox' : el.tagName === 'SELECT' ? 'select' : el.tagName === 'TEXTAREA' ? 'textarea' : el.type,
    kind: el.dataset.kind,
    required: el.required,
    options: el.tagName === 'SELECT' ? [...el.options].map((o) => o.value) : undefined,
    min: el.min !== '' && el.type === 'number' ? Number(el.min) : undefined,
    max: el.max !== '' && el.type === 'number' ? Number(el.max) : undefined,
  }));
}

function rawValue(name) {
  const el = form.elements[name];
  if (!el) return undefined;
  return el.type === 'checkbox' ? (el.checked ? 'true' : '') : el.value;
}

const setState = (state, ...nodes) => { results.dataset.state = state; results.replaceChildren(...nodes.filter(Boolean)); };
function showFormError(msg, field) {
  formError.textContent = msg || '';
  formError.hidden = !msg;
  for (const el of form.querySelectorAll('[aria-invalid]')) el.removeAttribute('aria-invalid');
  if (!msg) return;
  const el = (field && form.elements[field]) || form.querySelector('input,textarea,select');
  el?.setAttribute('aria-invalid', 'true');
  el?.focus();
}
const busy = (on) => { submit.disabled = on; submit.setAttribute('aria-busy', String(on)); cancel.hidden = !on; };

let clientRunner = null;
async function loadClientRunner() {
  if (!clientRunner) clientRunner = (await import(`../client-tools/${toolId}.js`)).default;
  return clientRunner;
}

async function run() {
  if (controller) return;
  const parsed = validateFields(fieldsFromForm(), rawValue);
  if (!parsed.ok) { showFormError(parsed.error, parsed.field); return; }
  showFormError('');
  const current = new AbortController();
  controller = current;
  busy(true);
  setState('loading', loadingState(mode === 'client' ? 'Working in your browser…' : 'Running live checks from Cloudflare…'));
  try {
    let report;
    if (mode === 'client') {
      report = await (await loadClientRunner())(parsed.values, { signal: current.signal });
    } else {
      const { ok, ...rest } = await apiGet(`/api/check/${toolId}`, Object.fromEntries(Object.entries(parsed.values).map(([k, v]) => [k, v === true ? 'true' : v])), { signal: current.signal });
      void ok;
      report = rest;
    }
    // Cancel, Clear or a newer run took over while this one was in flight (client runners may ignore the signal).
    if (current !== controller) return;
    const text = reportToText(report);
    const csv = reportToCsv(report);
    const download = csv ? h('button', { type: 'button', class: 'btn', onclick: () => saveCsv(csv) }, icon('download'), h('span', {}, 'Download CSV')) : null;
    const tools = h('div', { class: 'result-tools' },
      h('button', { type: 'button', class: 'btn', onclick: () => copyText(text, 'Results copied') }, icon('copy'), h('span', {}, 'Copy results')),
      h('button', { type: 'button', class: 'btn', onclick: () => copyText(JSON.stringify(report, null, 2), 'JSON copied') }, icon('code'), h('span', {}, 'Copy JSON')),
      download);
    setState('result', tools, cacheNotice(report), renderReport(report));
    if (mode !== 'client' || parsed.values.__share !== false) {
      const share = new URLSearchParams();
      // Client tools may hold private data (tokens, source code): never put it in the URL.
      if (mode !== 'client') for (const [k, v] of Object.entries(parsed.values)) if (v !== '' && v !== undefined) share.set(k, String(v)); // false is kept: an absent checkbox means its default
      history.replaceState(null, '', `${window.location.pathname}${share.size ? `?${share}` : ''}`);
    }
    results.setAttribute('tabindex', '-1');
    results.focus();
    announce(`${report.headline}`);
  } catch (err) {
    if (current !== controller) return;
    if (err?.name === 'AbortError') setState('empty', emptyState('Request cancelled.'));
    else if (err instanceof AppError) setState('error', errorState(err.status === 429 ? 'Rate limit reached' : 'The check could not be completed', err.message, err.code, err.status));
    else { console.error(err); setState('error', errorState('Unexpected error', 'Something went wrong while running or showing the result.')); }
  } finally {
    if (controller === current) {
      controller = null;
      busy(false);
    }
  }
}

/** Stop the running check and release the form at once, so a slow or unresponsive check can never overwrite later state. */
function stop(message) {
  if (!controller) return false;
  controller.abort();
  controller = null;
  busy(false);
  if (message) setState('empty', emptyState(message));
  return true;
}

function saveCsv(csv) {
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  const a = h('a', { href: url, download: `${toolId}.csv` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

form.addEventListener('input', () => form.querySelectorAll('[aria-invalid]').forEach((el) => el.removeAttribute('aria-invalid')));
form.addEventListener('submit', (e) => { e.preventDefault(); run(); });
cancel.addEventListener('click', () => { if (stop('Request cancelled.')) announce('Request cancelled.'); });
form.addEventListener('reset', () => {
  stop();
  showFormError('');
  setState('empty', initialEmpty.cloneNode(true));
  announce('Form cleared.');
  history.replaceState(null, '', window.location.pathname);
  setTimeout(() => form.querySelector('input:not([type=checkbox]),textarea')?.focus(), 0);
});

const exampleBtn = document.getElementById('example-btn');
if (exampleBtn && form.dataset.example) {
  const example = JSON.parse(form.dataset.example);
  exampleBtn.addEventListener('click', () => {
    for (const [name, value] of Object.entries(example)) {
      const el = form.elements[name];
      if (!el) continue;
      if (el.type === 'checkbox') el.checked = Boolean(value); else el.value = value;
    }
    form.querySelector('input,textarea')?.focus();
    announce('Example values filled in.');
  });
}

// Shareable links (server tools only): ?url=example.com prefills and runs the check.
if (mode !== 'client') {
  const q = new URLSearchParams(window.location.search);
  let prefilled = false;
  for (const el of form.elements) {
    if (!el.name || !q.has(el.name)) continue;
    if (el.type === 'checkbox') el.checked = q.get(el.name) === 'true'; else el.value = q.get(el.name);
    prefilled = true;
  }
  if (prefilled) queueMicrotask(run);
}
