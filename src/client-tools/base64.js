import { finding, kvSection, makeReport, codeSection } from '../core/report.js';
import { base64ToBytes, bytesToBase64, utf8Decode, utf8Encode } from '../engines/base64.js';
import { evidenceAt } from '../engines/source-pos.js';

const hex = (bytes) => [...bytes.slice(0, 256)].map((b) => b.toString(16).padStart(2, '0')).join(' ') + (bytes.length > 256 ? ' …' : '');

export default function run({ text, direction = 'encode', variant = 'standard', padding = true }) {
  const urlSafe = variant === 'url';
  if (direction === 'encode') {
    let bytes;
    try { bytes = new TextEncoder().encode(text); } catch { bytes = utf8Encode(text); }
    const out = bytesToBase64(bytes, { urlSafe, padding });
    const lone = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(text);
    return makeReport({
      status: lone ? 'warn' : 'pass', headline: `Encoded ${bytes.length.toLocaleString('en-US')} byte${bytes.length === 1 ? '' : 's'} of UTF-8 text as ${urlSafe ? 'Base64URL' : 'Base64'} (${out.length.toLocaleString('en-US')} characters).`,
      findings: lone ? [finding('medium', 'The text contains an unpaired surrogate character', { evidence: 'It cannot be represented in UTF-8 and was encoded as U+FFFD (the replacement character).' })] : [],
      sections: [codeSection(urlSafe ? 'Base64URL' : 'Base64', out), kvSection('Details', [['Input characters', [...text].length], ['Input bytes (UTF-8)', bytes.length], ['Output characters', out.length], ['Alphabet', urlSafe ? 'URL-safe (- and _)' : 'Standard (+ and /)'], ['Padding', padding ? 'Yes (=)' : 'No']])],
    });
  }
  // Decoding. Accept a data: URI prefix because that is how Base64 usually appears in HTML and CSS.
  let input = text;
  const notes = [];
  const dataUri = /^\s*data:([^,;]*)((?:;[^,;]*)*?);base64,/i.exec(input);
  if (dataUri) { input = input.slice(dataUri[0].length); notes.push(`Removed the data URI prefix (media type ${dataUri[1] || 'text/plain'}).`); }
  const r = base64ToBytes(input, { alphabet: variant });
  if (!r.ok) {
    const at = r.index + (dataUri ? dataUri[0].length : 0);
    return makeReport({ status: 'fail', headline: `Invalid ${urlSafe ? 'Base64URL' : 'Base64'}: ${r.error}`, findings: [finding('high', r.error, { evidence: evidenceAt(text, at), remediation: /alphabet/.test(r.error) ? 'Change the alphabet setting to match the data.' : undefined })] });
  }
  const findings = [];
  if (!r.padded && input.replace(/\s/g, '').length % 4 !== 0) findings.push(finding('info', 'Padding ("=") is missing', { evidence: 'Base64URL and many JSON formats omit it. The data was decoded anyway.' }));
  if (!r.canonical) findings.push(finding('low', 'The last character has non-zero unused bits', { evidence: 'A canonical encoder never produces this; the data may have been edited or truncated by hand.' }));
  const decoded = utf8Decode(r.bytes);
  const sections = [];
  if (decoded === null) {
    findings.push(finding('medium', 'The decoded bytes are not valid UTF-8 text', { evidence: 'This is normal for binary data such as images or encrypted values. The bytes are shown in hexadecimal instead.' }));
    sections.push(codeSection('Decoded bytes (hex)', hex(r.bytes)));
  } else sections.push(codeSection('Decoded text (UTF-8)', decoded));
  sections.push(kvSection('Details', [['Decoded bytes', r.bytes.length], ['Decoded characters', decoded === null ? '' : [...decoded].length], ['Alphabet detected', r.alphabet === 'ambiguous' ? 'Standard or URL-safe (no distinguishing characters)' : r.alphabet === 'url' ? 'URL-safe' : 'Standard'], ['Padding present', r.padded ? 'Yes' : 'No']]));
  return makeReport({ status: findings.some((f) => f.severity === 'medium' || f.severity === 'low') ? 'warn' : 'pass', headline: `Decoded ${r.bytes.length.toLocaleString('en-US')} byte${r.bytes.length === 1 ? '' : 's'}${decoded === null ? ' of binary data' : ' of UTF-8 text'}.`, findings, sections, notes });
}
