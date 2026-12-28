import { codeSection, finding, kvSection, makeReport } from '../core/report.js';
import { loadVendor } from '../core/vendor.js';
import { located } from '../engines/diagnostics.js';

const MAX_JSON_CHARS = 2_000_000;

class ConvertError extends Error {}

/**
 * JSON text for a parsed YAML value. Written by hand because YAML aliases can expand a small file into an enormous tree
 * ("billion laughs"); this stops at a size budget instead of exhausting memory, and detects recursive aliases.
 */
function toJson(value, indent, notes) {
  let size = 0;
  const path = new Set();
  const emit = (s) => { size += s.length; if (size > MAX_JSON_CHARS) throw new ConvertError(`The JSON output would exceed ${MAX_JSON_CHARS.toLocaleString('en-US')} characters (aliases can expand a small file a lot).`); return s; };
  const pad = (n) => (indent ? `\n${' '.repeat(indent * n)}` : '');
  const walk = (v, level) => {
    if (v === null || v === undefined) return 'null';
    if (typeof v === 'string' || typeof v === 'boolean') return emit(JSON.stringify(v));
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) { notes.add(`${v} has no JSON representation and was written as null.`); return 'null'; }
      return emit(JSON.stringify(v));
    }
    if (typeof v === 'bigint') { notes.add('Integers beyond 2^53 were written as strings to keep every digit.'); return emit(JSON.stringify(v.toString())); }
    if (v instanceof Date) return emit(JSON.stringify(v.toISOString()));
    if (typeof v === 'object') {
      if (path.has(v)) throw new ConvertError('The document contains a recursive alias (a node that contains itself), which JSON cannot express.');
      path.add(v);
      let out;
      if (Array.isArray(v)) out = v.length ? `[${v.map((x) => `${emit(pad(level + 1))}${walk(x, level + 1)}`).join(',')}${pad(level)}]` : '[]';
      else {
        const entries = v instanceof Map ? [...v.entries()] : Object.entries(v);
        out = entries.length ? `{${entries.map(([k, x]) => `${emit(pad(level + 1))}${emit(JSON.stringify(String(k)))}${indent ? ': ' : ':'}${walk(x, level + 1)}`).join(',')}${pad(level)}}` : '{}';
      }
      path.delete(v);
      return out;
    }
    notes.add(`A value of type ${typeof v} was written as null.`);
    return 'null';
  };
  return walk(value, 0);
}

const typeOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'sequence' : v instanceof Date ? 'timestamp' : typeof v === 'object' ? 'mapping' : typeof v);

export default async function run({ yaml: text, convert = true }) {
  const lib = await loadVendor('js-yaml');
  const docs = [];
  try {
    // The default schema only builds plain data; it has no !!js/function or other code-executing tags.
    lib.loadAll(text, (d) => docs.push(d));
  } catch (e) {
    if (e?.name !== 'YAMLException' && e?.constructor?.name !== 'YAMLException') throw e;
    const line = e.mark ? e.mark.line + 1 : null;
    const column = e.mark ? e.mark.column + 1 : null;
    const reason = e.reason || e.message.split('\n')[0];
    const hint = /duplicated mapping key/i.test(reason) ? 'Each key may appear once per mapping. Remove or rename the duplicate (JSON-style last-one-wins is not applied).'
      : /tab/i.test(reason) ? 'YAML indentation must use spaces, never tabs.'
        : /unknown .*tag/i.test(reason) ? 'Only the standard YAML tags are supported here. Custom and language-specific tags (such as !!js/function) are not loaded, on purpose.'
          : /deficient indentation|bad indentation/i.test(reason) ? 'Check that sibling keys and list items are indented by the same amount.' : undefined;
    const f = line ? located('high', text, { message: reason, line, column, hint }) : finding('high', reason, { remediation: hint });
    return makeReport({
      status: 'fail', headline: `Invalid YAML: ${reason}${line ? ` (line ${line}, column ${column})` : ''}.`, findings: [f],
      notes: ['Only the first error is reported; fix it and check again to find the next one.', 'For a stream with several documents (separated by ---), the line number counts from the start of the whole text.'],
    });
  }
  const n = docs.length;
  const sections = [kvSection('Structure', [
    ['Documents', n],
    ...docs.slice(0, 20).map((d, i) => [`Document ${i + 1}`, `${typeOf(d)}${d && typeof d === 'object' && !(d instanceof Date) ? `, ${Array.isArray(d) ? d.length : Object.keys(d).length} top-level ${Array.isArray(d) ? 'items' : 'keys'}` : ''}`]),
  ])];
  const findings = [];
  const notes = ['Duplicate mapping keys are reported as errors, as the YAML specification requires keys to be unique.', 'Parsed with the standard (core) schema: no custom or code-executing tags are loaded.'];
  if (n === 0) findings.push(finding('info', 'The stream contains no documents', { evidence: 'The input is empty or only comments.' }));
  if (n > 1) findings.push(finding('info', `The input holds ${n} YAML documents separated by "---"`, { remediation: 'The JSON conversion below is an array with one entry per document.' }));
  if (convert && n > 0) {
    const conversionNotes = new Set();
    try {
      const value = n === 1 ? docs[0] : docs;
      sections.push(codeSection('Converted to JSON', toJson(value, 2, conversionNotes)));
      notes.push(...conversionNotes);
    } catch (e) {
      if (!(e instanceof ConvertError)) throw e;
      findings.push(finding('medium', 'The YAML is valid but could not be converted to JSON', { evidence: e.message }));
    }
  }
  return makeReport({
    status: findings.some((f) => f.severity === 'medium') ? 'warn' : 'pass',
    headline: `Valid YAML: ${n} document${n === 1 ? '' : 's'}.`, findings, sections, notes,
  });
}
