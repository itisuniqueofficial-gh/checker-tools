import { codeSection, finding, kvSection, makeReport, tableSection } from '../core/report.js';
import { evidenceAt } from '../engines/source-pos.js';

const OPS = {
  encodeURIComponent: { fn: encodeURIComponent, label: 'encodeURIComponent', help: 'Escapes everything except letters, digits and - _ . ! ~ * \' ( ). Use it for one query value or path segment.' },
  encodeURI: { fn: encodeURI, label: 'encodeURI', help: 'Escapes a whole URL but keeps its structure characters ; , / ? : @ & = + $ #. Use it for a complete URL.' },
  decodeURIComponent: { fn: decodeURIComponent, label: 'decodeURIComponent', help: 'Decodes every %XX sequence.' },
  decodeURI: { fn: decodeURI, label: 'decodeURI', help: 'Decodes %XX sequences except those that stand for reserved characters such as %2F, %3F and %23.' },
};

// Only these schemes have a default port in the URL Standard; javascript:, data:, mailto: and the like have none.
const DEFAULT_PORT_SCHEMES = new Set(['http:', 'https:', 'ftp:', 'ws:', 'wss:']);

/** Offset of the first malformed percent escape: a "%" without two hex digits, or a run of escapes that is not valid UTF-8. */
function findBadEscape(text) {
  const lone = /%(?![0-9A-Fa-f]{2})/.exec(text);
  let run = null;
  for (const m of text.matchAll(/(?:%[0-9A-Fa-f]{2})+/g)) {
    try { decodeURIComponent(m[0]); } catch { run = { at: m.index, reason: `The escapes "${m[0].slice(0, 30)}${m[0].length > 30 ? '…' : ''}" are not a valid UTF-8 byte sequence.` }; break; }
  }
  // Report whichever comes first in the text; checking the lone "%" first used to hide an earlier invalid run.
  if (lone && (!run || lone.index < run.at)) return { at: lone.index, reason: 'A "%" must be followed by two hexadecimal digits.' };
  return run;
}

export default function run({ text, operation = 'encodeURIComponent' }) {
  const op = OPS[operation];
  const findings = [];
  const sections = [];
  let output;
  try { output = op.fn(text); } catch {
    const bad = operation.startsWith('decode') ? findBadEscape(text) : null;
    return makeReport({
      status: 'fail', headline: bad ? `Malformed percent-encoding: ${bad.reason}` : 'The text contains an unpaired surrogate character, which cannot be encoded.',
      findings: [bad ? finding('high', bad.reason, { evidence: evidenceAt(text, bad.at), remediation: 'Fix or remove the broken escape. A literal percent sign is written %25.' }) : finding('high', 'Unpaired surrogate (half of an emoji or other astral character)', { remediation: 'Remove or complete the broken character.' })],
    });
  }
  sections.push(codeSection(`${op.label} result`, output));
  sections.push(kvSection('Details', [['Operation', op.label], ['What it does', op.help], ['Input length', `${text.length} characters`], ['Output length', `${output.length} characters`]]));
  // URL view of the input as written.
  const candidate = text.trim();
  let url = null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(candidate)) { try { url = new URL(candidate); } catch { url = null; } }
  if (url) {
    sections.push(kvSection('URL parts', [['Protocol', url.protocol, 'mono'], ['Username', url.username ? '(present, hidden)' : ''], ['Host', url.hostname, 'mono'], ['Port', url.port || (DEFAULT_PORT_SCHEMES.has(url.protocol) ? `(default for ${url.protocol.replace(':', '')})` : ''), 'mono'], ['Path', url.pathname, 'mono'], ['Query', url.search, 'mono'], ['Fragment', url.hash, 'mono'], ['Origin', url.origin === 'null' ? '' : url.origin, 'mono']]));
    const params = [...url.searchParams].map(([name, value], i) => ({ n: i + 1, name, value }));
    if (params.length) sections.push(tableSection('Query parameters', [{ key: 'n', label: '#', num: true }, { key: 'name', label: 'Name', mono: true }, { key: 'value', label: 'Value (decoded)', mono: true }], params));
    if (url.search.includes('+')) findings.push(finding('info', 'The query contains "+"', { evidence: 'In query strings "+" means a space (form encoding), so it is decoded as a space in the table above. In a path it is a literal plus.' }));
    if (url.username || url.password) findings.push(finding('medium', 'The URL contains a username or password', { remediation: 'Credentials in URLs leak through logs and history. Use headers or a token instead.' }));
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    findings.push(finding('medium', 'The text looks like a URL but cannot be parsed', { remediation: 'Check the host name and the characters after the scheme.' }));
  }
  return makeReport({ status: findings.some((f) => f.severity === 'medium') ? 'warn' : 'pass', headline: `${op.label}: ${text.length} → ${output.length} characters.`, findings, sections, notes: ['URLs are parsed with the browser\'s URL class (WHATWG URL Standard).'] });
}
