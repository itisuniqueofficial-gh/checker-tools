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
  const scriptsElem = d.get('script-src-elem'); // overrides script-src for <script> elements
  const sl = lower(scripts);
  const hasNonceOrHash = [...sl, ...lower(scriptsElem)].some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));

  if (reportOnly) add('medium', 'Policy is report-only', { evidence: `${source} reports violations but blocks nothing.`, remediation: 'Once reports are clean, enforce the policy with the Content-Security-Policy header.' });
  if (!scripts && !scriptsElem) add('high', `No script restriction${tag}`, { evidence: 'Neither script-src nor default-src is set, so scripts can load from anywhere.', remediation: "Set a script-src (or default-src) with 'self' and nonces or hashes." });
  // The same weakness checks run for script-src (or its default-src fallback) and for script-src-elem, which takes over for <script> elements.
  const checkScripts = (name, list) => {
    const w = name === 'script-src' ? '' : ` in ${name}`; // titles for plain script-src stay as they always were
    const l = lower(list);
    const hasNH = l.some((x) => /^'(nonce-|sha(256|384|512)-)/.test(x));
    const sd = l.includes("'strict-dynamic'");
    if (l.includes("'unsafe-inline'")) add(hasNH ? 'info' : 'high', hasNH ? `'unsafe-inline' is present${w} but ignored` : `'unsafe-inline'${w} allows inline scripts${tag}`, { evidence: `${name}: ${list.join(' ')}`, remediation: hasNH ? "Modern browsers ignore 'unsafe-inline' when a nonce or hash is present; it only serves old browsers." : "Remove 'unsafe-inline' and use nonces or hashes for the inline scripts you need. Inline script is the main way XSS runs." });
    if (l.includes("'unsafe-eval'")) add('medium', `'unsafe-eval'${w} allows string-to-code execution${tag}`, { evidence: `${name}: ${list.join(' ')}`, remediation: "Remove 'unsafe-eval' and avoid eval(), new Function() and string timers." });
    if (l.includes('*')) add('high', `Wildcard source in ${name}${tag}`, { evidence: `${name}: ${list.join(' ')}`, remediation: 'List only the hosts you trust; "*" allows scripts from any origin.' });
    for (const scheme of ['https:', 'http:', 'data:', 'blob:', 'filesystem:']) {
      if (l.includes(scheme) && !(sd && hasNH)) add(scheme === 'https:' ? 'medium' : 'high', `Scheme source ${scheme} in ${name}${tag}`, { evidence: `${name}: ${list.join(' ')}`, remediation: `Allow specific hosts instead of the whole ${scheme} scheme.` });
    }
    const insecure = l.filter((x) => x.startsWith('http://'));
    if (insecure.length) add('medium', `Insecure http:// source in ${name}${tag}`, { evidence: insecure.join(' '), remediation: 'Load scripts over https:// only.' });
    const risky = list.filter((x) => RISKY_HOSTS.some((h) => x.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '') === h));
    if (risky.length && !(sd && hasNH)) add('medium', `Script host(s)${w} known to enable CSP bypasses${tag}`, { evidence: risky.join(' '), remediation: 'These hosts serve JSONP endpoints or user-controlled files that can bypass an allow-list policy. Prefer nonces/hashes with \'strict-dynamic\'.' });
    if (!hasNH && !l.includes("'self'") && !l.includes("'none'") && l.length) add('low', `${name} has no self, nonce or hash`, { evidence: `${name}: ${list.join(' ')}`, remediation: 'Verify that every needed script is covered.' });
  };
  if (scripts) checkScripts('script-src', scripts);
  if (scriptsElem) checkScripts('script-src-elem', scriptsElem);
  const attr = d.get('script-src-attr');
  if (attr && lower(attr).includes("'unsafe-inline'")) add('medium', `'unsafe-inline' in script-src-attr allows inline event handlers${tag}`, { evidence: `script-src-attr: ${attr.join(' ')}`, remediation: "Remove 'unsafe-inline' from script-src-attr (use 'none') and attach handlers with addEventListener." });
  for (const name of ['style-src', 'style-src-elem']) {
    const list = name === 'style-src' ? effective(d, 'style-src') : d.get('style-src-elem');
    const styles = lower(list);
    if (styles.includes("'unsafe-inline'") && !styles.some((x) => /^'(nonce-|sha(256|384|512)-)/.test(x))) add('low', `'unsafe-inline' in ${name}${tag}`, { evidence: `${name}: ${list.join(' ')}`, remediation: 'Inline styles allow CSS-based data exfiltration and UI redress. Move styles to files or use nonces/hashes when practical.' });
  }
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
  return { directives: d, findings, hasNonceOrHash, // Nonce values are case-sensitive, so they are taken from the original tokens, not the lower-cased copies.
    nonces: [...(scripts || []), ...(scriptsElem || [])].filter((s) => s.toLowerCase().startsWith("'nonce-")) };
}
