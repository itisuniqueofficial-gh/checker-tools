import { codeSection, finding, kvSection, makeReport } from '../core/report.js';
import { loadVendor } from '../core/vendor.js';
import { located } from '../engines/diagnostics.js';

const MAX_JSON_CHARS = 2_000_000;

/**
 * The core schema with an integer tag that keeps every digit. js-yaml's own integer tag returns a JavaScript number, which
 * silently rounds anything beyond 2^53 (12345678901234567890 became 12345678901234567000). Here such values become BigInt.
 */
function exactIntegerSchema(lib) {
  const base = lib.intCoreTag;
  const exact = lib.defineScalarTag('tag:yaml.org,2002:int', {
    implicit: true,
    implicitFirstChars: base.implicitFirstChars,
    checkPattern: base.checkPattern,
    identify: base.identify,
    represent: base.represent,
    resolve: (source, isExplicit) => {
      const r = base.resolve(source, isExplicit);
      if (typeof r !== 'number' || Number.isSafeInteger(r)) return r;
      // BigInt() accepts 0x, 0o and 0b prefixes but not a leading sign, so the sign is handled here.
      const negative = source.startsWith('-');
      const digits = source.replace(/^[+-]/, '');
      return negative ? -BigInt(digits) : BigInt(digits);
    },
  });
  // Later tags win in a schema, so adding the tag replaces the built-in integer tag.
  return lib.CORE_SCHEMA.withTags(exact);
}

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
    if (typeof v === 'bigint') { notes.add('Integers beyond 2^53 are written in full, with every digit. JSON allows that, but JavaScript\'s JSON.parse would round them to the nearest double; use a parser that supports big integers.'); return emit(v.toString()); }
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

const typeOf = (v) => (v === null ? 'null' : typeof v === 'bigint' ? 'integer' : Array.isArray(v) ? 'sequence' : v instanceof Date ? 'timestamp' : typeof v === 'object' ? 'mapping' : typeof v);

export default async function run({ yaml: text, convert = true }) {
  const lib = await loadVendor('js-yaml');
  const docs = [];
  try {
    // The default schema only builds plain data; it has no !!js/function or other code-executing tags.
    lib.loadAll(text, (d) => docs.push(d), { schema: exactIntegerSchema(lib) });
  } catch (e) {
    if (e?.name !== 'YAMLException' && e?.constructor?.name !== 'YAMLException') throw e;
    const line = e.mark ? e.mark.line + 1 : null;
    const column = e.mark ? e.mark.column + 1 : null;
    const reason = e.reason || e.message.split('\n')[0];
    const hint = /duplicated mapping key/i.test(reason) ? 'Each key may appear once per mapping. Remove or rename the duplicate (JSON-style last-one-wins is not applied).'
      : /tab/i.test(reason) ? 'YAML indentation must use spaces, never tabs.'
        : /yaml\.org,2002:(?:binary|set|omap|pairs|timestamp)/i.test(reason) ? 'The !!binary, !!set, !!omap, !!pairs and !!timestamp tags are YAML 1.1 types. They are valid YAML, but they are not part of the core schema this tool loads, so documents that use them are reported as invalid here.'
          : /unknown .*tag.*(?:js|python|ruby|java)/i.test(reason) ? 'Language-specific tags (such as !!js/function or !!python/object) are not loaded, on purpose: they can execute code in other tools.'
            : /unknown .*tag/i.test(reason) ? 'Custom tags are not loaded here. Remove the tag, or use a parser that knows it.'
              : /complex keys/i.test(reason) ? 'A key that is itself a list or mapping (the "? [a, b]" form) is valid YAML but cannot be an object key in the data this tool builds. Use a plain text key.'
                : /maxDepth/i.test(reason) ? 'Collections nested more than 100 levels deep are refused, to protect the page.'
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
