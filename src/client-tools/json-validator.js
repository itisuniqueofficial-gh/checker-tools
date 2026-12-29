import { codeSection, finding, kvSection, makeReport } from '../core/report.js';
import { parseJson, stringifyNode, jsonStats } from '../engines/json-check.js';
import { capFindings, located } from '../engines/diagnostics.js';
import { lineStarts, positionIn } from '../engines/source-pos.js';
import { utf8Encode } from '../engines/base64.js';

const kb = (n) => (n < 1024 ? `${n} bytes` : `${(n / 1024).toFixed(1)} KB (${n.toLocaleString('en-US')} bytes)`);

export default function run({ json, output = 'pretty', sortKeys = false }) {
  const r = parseJson(json);
  if (!r.ok) {
    const e = r.error;
    return makeReport({
      status: 'fail', headline: `Invalid JSON: ${e.message} (line ${e.line}, column ${e.column}).`,
      findings: [located('high', json, { message: e.message, line: e.line, column: e.column, hint: e.hint })],
      notes: ['Only the first error is reported, like JSON.parse. Fix it and check again to find the next one.'],
    });
  }
  const findings = [];
  if (r.bom) findings.push(finding('medium', 'The text starts with a byte order mark (BOM, U+FEFF)', { evidence: 'Line 1, column 1', remediation: 'RFC 8259 says parsers may ignore a BOM, but JSON.parse and many parsers reject it. Save the file as UTF-8 without BOM.' }));
  // Only the first 100 duplicates become findings (a file can hold tens of thousands); all of them are counted.
  const starts = r.duplicates.length ? lineStarts(json) : null;
  const dupes = capFindings(r.duplicates);
  for (const d of dupes.findings) {
    const { line, column } = positionIn(starts, json.length, d.at);
    findings.push(finding('medium', `Duplicate key "${d.key}" (line ${line}, column ${column})`, { evidence: 'The same name appears twice in one object. JSON.parse keeps the last value; other parsers may keep the first or reject it.', remediation: 'Remove or rename one of the duplicates.' }));
  }
  if (dupes.omitted) findings.push(finding('medium', `${dupes.omitted.toLocaleString('en-US')} more duplicate key${dupes.omitted === 1 ? '' : 's'} not listed`, { remediation: 'Fix the ones shown and check again.' }));
  const stats = jsonStats(r.root);
  const bytes = utf8Encode(json).length;
  const pretty = stringifyNode(r.root, { indent: 2, sortKeys });
  const min = stringifyNode(r.root, { indent: 0, sortKeys });
  const out = output === 'minify' ? min : pretty;
  const plural = (n, w) => `${n.toLocaleString('en-US')} ${w}${n === 1 ? '' : 's'}`;
  return makeReport({
    status: findings.length ? 'warn' : 'pass',
    headline: `Valid JSON: ${stats.rootType} with ${plural(stats.keys, 'key')}, depth ${stats.depth}, ${kb(bytes)}.${findings.length ? ` ${plural(findings.length, 'warning')}.` : ''}`,
    findings,
    sections: [
      codeSection(output === 'minify' ? 'Minified JSON' : `Formatted JSON (2 spaces${sortKeys ? ', keys sorted' : ''})`, out),
      kvSection('Statistics', [
        ['Root type', stats.rootType], ['Maximum depth', stats.depth], ['Objects', stats.objects], ['Arrays', stats.arrays], ['Keys (total / unique)', `${stats.keys} / ${stats.uniqueKeys}`],
        ['Strings', stats.strings], ['Numbers', stats.numbers], ['Booleans', stats.booleans], ['Nulls', stats.nulls],
        ['Input size', kb(bytes)], ['Formatted size', kb(utf8Encode(pretty).length)], ['Minified size', kb(utf8Encode(min).length)],
      ]),
    ],
    notes: ['Numbers and strings are reproduced exactly as written (1.0 stays 1.0 and long integers keep every digit).'],
  });
}
