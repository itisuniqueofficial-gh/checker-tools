import { codeSection, finding, kvSection, makeReport, tableSection } from '../core/report.js';
import { parseXml } from '../engines/xml.js';
import { formatXml, minifyXml } from '../engines/xml-format.js';
import { located } from '../engines/diagnostics.js';
import { positionOf } from '../engines/source-pos.js';

function statistics(root) {
  const byName = new Map();
  let elements = 0; let attributes = 0; let depth = 0; let textChars = 0;
  const namespaces = new Set();
  const stack = [[root, 1]];
  while (stack.length) {
    const [el, d] = stack.pop();
    elements++;
    depth = Math.max(depth, d);
    textChars += el.text.trim().length;
    const row = byName.get(el.name) ?? { name: el.name, count: 0, attributes: 0 };
    row.count++;
    for (const a of Object.keys(el.attrs)) { attributes++; row.attributes++; if (a === 'xmlns' || a.startsWith('xmlns:')) namespaces.add(`${a === 'xmlns' ? '(default)' : a.slice(6)} = ${el.attrs[a]}`); }
    byName.set(el.name, row);
    for (const c of el.children) stack.push([c, d + 1]);
  }
  return { elements, attributes, depth, textChars, namespaces: [...namespaces], byName: [...byName.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)) };
}

export default function run({ xml, output = 'pretty' }) {
  const r = parseXml(xml);
  if (!r.ok) {
    const e = r.error;
    return makeReport({
      status: 'fail', headline: `Not well-formed XML: ${e.message} (line ${e.line}, column ${e.column}).`,
      findings: [located('high', xml, { message: e.message, line: e.line, column: e.column })],
      notes: ['Only the first error is reported; fix it and check again to find the next one.'],
    });
  }
  const s = statistics(r.root);
  const findings = [];
  if (xml.charCodeAt(0) === 0xfeff) findings.push(finding('low', 'The text starts with a byte order mark (BOM)', { remediation: 'Most XML parsers accept a UTF-8 BOM, but some reject it. Save as UTF-8 without BOM if you hit problems.' }));
  const decl = /^\s*<\?xml\s+([^?]*)\?>/.exec(xml.replace(/^\uFEFF/, ''));
  if (!decl && /\S/.test(xml)) findings.push(finding('info', 'No XML declaration', { evidence: 'The document does not start with <?xml version="1.0" encoding="UTF-8"?>.', remediation: 'The declaration is optional; XML 1.0 and UTF-8 are assumed without it.' }));
  if (/<!DOCTYPE/i.test(xml)) findings.push(finding('info', 'A DOCTYPE declaration is present', { evidence: 'It is accepted but not interpreted, and nothing external is fetched.' }));
  const text = output === 'minify' ? minifyXml(xml) : formatXml(xml);
  const { line } = positionOf(xml, xml.length);
  return makeReport({
    status: findings.some((f) => f.severity === 'low') ? 'warn' : 'pass',
    headline: `Well-formed XML: root <${r.root.name}>, ${s.elements.toLocaleString('en-US')} element${s.elements === 1 ? '' : 's'}, ${s.attributes.toLocaleString('en-US')} attribute${s.attributes === 1 ? '' : 's'}, depth ${s.depth}.`,
    findings,
    sections: [
      codeSection(output === 'minify' ? 'Minified XML' : 'Formatted XML (2 spaces)', text),
      kvSection('Statistics', [['Root element', r.root.name], ['Elements', s.elements], ['Attributes', s.attributes], ['Maximum depth', s.depth], ['Distinct element names', s.byName.length], ['Text characters (trimmed)', s.textChars], ['Lines', line], ['XML declaration', decl ? decl[1].trim() : ''], ['Namespaces declared', s.namespaces.join('; ')]]),
      tableSection('Elements', [{ key: 'name', label: 'Element' }, { key: 'count', label: 'Count', num: true }, { key: 'attributes', label: 'Attributes', num: true }], s.byName.slice(0, 30)),
    ],
    notes: ['Checks well-formedness only. The document is not validated against a DTD or XSD schema, and namespaces are not resolved.', ...(s.byName.length > 30 ? [`Only the 30 most frequent of ${s.byName.length} element names are listed.`] : [])],
  });
}
