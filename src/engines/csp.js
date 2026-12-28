// Content-Security-Policy parsing and evaluation for ANY site (src/core/security-headers.js lints this project's own policy).
import { finding } from '../core/report.js';

const KNOWN = new Set(['default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'style-src', 'style-src-elem', 'style-src-attr', 'img-src', 'font-src', 'connect-src', 'media-src', 'object-src', 'frame-src', 'child-src', 'worker-src', 'manifest-src', 'prefetch-src', 'base-uri', 'form-action', 'frame-ancestors', 'sandbox', 'report-uri', 'report-to', 'upgrade-insecure-requests', 'block-all-mixed-content', 'require-trusted-types-for', 'trusted-types', 'plugin-types', 'referrer', 'navigate-to', 'fenced-frame-src']);
const DEPRECATED = { 'block-all-mixed-content': 'Superseded by upgrade-insecure-requests; browsers now auto-upgrade or block mixed content.', 'plugin-types': 'Plugins are gone; use object-src \'none\'.', referrer: 'Use the Referrer-Policy header.', 'prefetch-src': 'Removed from the specification.', 'navigate-to': 'Removed from the specification.' };
const RISKY_HOSTS = ['ajax.googleapis.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'unpkg.com', 'www.google.com', 'accounts.google.com', '*.googleapis.com', '*.cloudfront.net', '*.amazonaws.com', '*.herokuapp.com', '*.appspot.com', '*.firebaseapp.com', '*.azurewebsites.net', 'github.io', '*.github.io', 'raw.githubusercontent.com', '*.blogspot.com'];

export function parseCsp(text) {
  const directives = new Map();
  const duplicates = [];
  for (const part of String(text).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    if (directives.has(name)) { duplicates.push(name); continue; } // browsers ignore repeated directives
    directives.set(name, tokens.slice(1));
  }
  return { directives, duplicates };
}

const lower = (arr) => (arr || []).map((s) => s.toLowerCase());
const has = (arr, v) => lower(arr).includes(v);

/** Source list effective for fetching scripts: script-src, falling back to default-src. */
export const effective = (d, name, fallback = 'default-src') => d.get(name) ?? d.get(fallback);

export function analyzeCsp(text, { reportOnly = false, source = 'Content-Security-Policy header' } = {}) {
  const { directives: d, duplicates } = parseCsp(text);
  const findings = [];
  const add = (...a) => findings.push(finding(...a));
  const tag = reportOnly ? ' (report-only: not enforced)' : '';
  const scripts = effective(d, 'script-src');
  const sl = lower(scripts);
  const hasNonceOrHash = sl.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
  const strictDynamic = sl.includes("'strict-dynamic'");

  if (reportOnly) add('medium', 'Policy is report-only', { evidence: `${source} reports violations but blocks nothing.`, remediation: 'Once reports are clean, enforce the policy with the Content-Security-Policy header.' });
  if (!scripts) add('high', `No script restriction${tag}`, { evidence: 'Neither script-src nor default-src is set, so scripts can load from anywhere.', remediation: "Set a script-src (or default-src) with 'self' and nonces or hashes." });
  else {
    if (sl.includes("'unsafe-inline'")) add(hasNonceOrHash ? 'info' : 'high', hasNonceOrHash ? "'unsafe-inline' is present but ignored" : `'unsafe-inline' allows inline scripts${tag}`, { evidence: `script-src: ${scripts.join(' ')}`, remediation: hasNonceOrHash ? "Modern browsers ignore 'unsafe-inline' when a nonce or hash is present; it only serves old browsers." : "Remove 'unsafe-inline' and use nonces or hashes for the inline scripts you need. Inline script is the main way XSS runs." });
    if (sl.includes("'unsafe-eval'")) add('medium', `'unsafe-eval' allows string-to-code execution${tag}`, { evidence: `script-src: ${scripts.join(' ')}`, remediation: "Remove 'unsafe-eval' and avoid eval(), new Function() and string timers." });
    if (sl.includes('*')) add('high', `Wildcard source in script-src${tag}`, { evidence: `script-src: ${scripts.join(' ')}`, remediation: 'List only the hosts you trust; "*" allows scripts from any origin.' });
    for (const scheme of ['https:', 'http:', 'data:', 'blob:', 'filesystem:']) {
      if (sl.includes(scheme) && !(strictDynamic && hasNonceOrHash)) add(scheme === 'https:' ? 'medium' : 'high', `Scheme source ${scheme} in script-src${tag}`, { evidence: `script-src: ${scripts.join(' ')}`, remediation: `Allow specific hosts instead of the whole ${scheme} scheme.` });
    }
    const insecure = sl.filter((s) => s.startsWith('http://'));
    if (insecure.length) add('medium', `Insecure http:// source in script-src${tag}`, { evidence: insecure.join(' '), remediation: 'Load scripts over https:// only.' });
    const risky = (scripts || []).filter((s) => RISKY_HOSTS.some((h) => s.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '') === h));
    if (risky.length && !(strictDynamic && hasNonceOrHash)) add('medium', `Script host(s) known to enable CSP bypasses${tag}`, { evidence: risky.join(' '), remediation: 'These hosts serve JSONP endpoints or user-controlled files that can bypass an allow-list policy. Prefer nonces/hashes with \'strict-dynamic\'.' });
    if (!hasNonceOrHash && !sl.includes("'self'") && !sl.includes("'none'") && sl.length) add('low', 'script-src has no self, nonce or hash', { evidence: `script-src: ${scripts.join(' ')}`, remediation: 'Verify that every needed script is covered.' });
  }
  const styles = lower(effective(d, 'style-src'));
  if (styles.includes("'unsafe-inline'") && !styles.some((x) => /^'(nonce-|sha(256|384|512)-)/.test(x))) add('low', `'unsafe-inline' in style-src${tag}`, { evidence: `style-src: ${effective(d, 'style-src').join(' ')}`, remediation: 'Inline styles allow CSS-based data exfiltration and UI redress. Move styles to files or use nonces/hashes when practical.' });
  const obj = effective(d, 'object-src');
  if (!obj || !has(obj, "'none'")) add('medium', `object-src is not 'none'${tag}`, { evidence: obj ? `object-src: ${obj.join(' ')}` : 'No object-src or default-src.', remediation: "Set object-src 'none' to disable plugins." });
  if (!d.has('base-uri')) add('medium', `base-uri is not restricted${tag}`, { evidence: 'Without base-uri, an injected <base> tag can redirect relative script URLs.', remediation: "Add base-uri 'self' (or 'none')." });
  if (!d.has('frame-ancestors')) add('low', `No frame-ancestors${tag}`, { evidence: 'The page can be framed by any site unless X-Frame-Options is set.', remediation: "Add frame-ancestors 'self' (or 'none') to prevent clickjacking." });
  else if (has(d.get('frame-ancestors'), '*')) add('medium', `frame-ancestors allows any site${tag}`, { evidence: `frame-ancestors: ${d.get('frame-ancestors').join(' ')}`, remediation: 'Restrict framing to the origins that need it.' });
  if (!d.has('form-action')) add('info', 'No form-action', { evidence: 'form-action does not fall back to default-src.', remediation: "Add form-action 'self' to stop injected forms posting to other sites." });
  if (!d.has('upgrade-insecure-requests') && !d.has('block-all-mixed-content')) add('info', 'No upgrade-insecure-requests', { evidence: 'Not set.', remediation: 'Add upgrade-insecure-requests so leftover http:// subresources are upgraded.' });
  if (!d.has('report-uri') && !d.has('report-to')) add('info', 'No violation reporting', { evidence: 'No report-uri or report-to.', remediation: 'Add reporting to learn about violations (optional).' });
  for (const [name] of d) {
    if (DEPRECATED[name]) add('info', `Deprecated directive: ${name}`, { evidence: name, remediation: DEPRECATED[name] });
    else if (!KNOWN.has(name)) add('low', `Unknown directive: ${name}`, { evidence: name, remediation: 'Browsers ignore unknown directives. Check for typos.' });
  }
  for (const n of new Set(duplicates)) add('low', `Directive repeated: ${n}`, { evidence: n, remediation: 'Only the first occurrence is used.' });
  for (const [name, list] of d) if (/^(script|style|img|font|connect|media|frame|child|worker|manifest)-src$/.test(name) && list.length === 0) add('info', `${name} is empty`, { evidence: `${name};`, remediation: "An empty source list blocks everything; use 'none' to say so explicitly." });
  return { directives: d, findings, hasNonceOrHash, nonces: sl.filter((s) => s.startsWith("'nonce-")) };
}
