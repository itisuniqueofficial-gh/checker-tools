import { codeSection, finding, kvSection, makeReport, tableSection, cell } from '../core/report.js';
import { ALGORITHMS, digest, toBase64, toHex } from '../engines/hash.js';
import { utf8Encode } from '../engines/base64.js';

export default async function run({ text, expected = '', uppercase = false }) {
  const bytes = utf8Encode(text);
  const rows = [];
  for (const id of Object.keys(ALGORITHMS)) {
    const a = ALGORITHMS[id];
    const d = await digest(id, bytes);
    const hex = uppercase ? toHex(d).toUpperCase() : toHex(d);
    rows.push({ id, algorithm: a.label, bits: a.bits, hex, base64: toBase64(d), status: cell(a.secure ? 'Current' : 'Legacy', a.secure ? 'ok' : 'warn') });
  }
  const findings = [];
  let status = 'info';
  const want = expected.trim().replace(/\s+/g, '');
  if (want) {
    const norm = want.toLowerCase();
    const hit = rows.find((r) => r.hex.toLowerCase() === norm || r.base64 === want);
    if (hit) { status = 'pass'; findings.push(finding('info', `The expected hash matches ${hit.algorithm}`, { evidence: want })); }
    else {
      status = 'fail';
      const len = /^[0-9a-f]+$/i.test(want) ? `${want.length * 4} bits` : 'unknown format';
      findings.push(finding('high', 'The expected hash does not match any computed hash', { evidence: `Expected (${len}): ${want}`, remediation: 'Check the text byte for byte, including trailing newlines and line endings (the text is hashed as UTF-8 exactly as entered).' }));
    }
  }
  return makeReport({
    status, headline: want ? (status === 'pass' ? 'Hash matches.' : 'Hash does not match.') : `Hashed ${bytes.length.toLocaleString('en-US')} byte${bytes.length === 1 ? '' : 's'} of UTF-8 text with ${rows.length} algorithms.`,
    findings,
    sections: [
      kvSection('Hex digests', rows.map((r) => [r.algorithm, r.hex, 'mono'])),
      tableSection('Algorithms', [{ key: 'algorithm', label: 'Algorithm' }, { key: 'bits', label: 'Bits', num: true }, { key: 'status', label: 'Status' }, { key: 'base64', label: 'Base64', mono: true }], rows),
      codeSection('Notes', Object.values(ALGORITHMS).map((a) => `${a.label}: ${a.note}`).join('\n')),
      kvSection('Input', [['Characters', [...text].length], ['Bytes (UTF-8)', bytes.length]]),
    ],
    notes: ['Hashing runs in your browser. The text is hashed as UTF-8 exactly as entered, including line breaks. MD5 and SHA-1 are legacy algorithms: not secure for passwords or signatures.'],
  });
}
