import { codeSection, finding, kvSection, makeReport, tableSection } from '../core/report.js';
import { countLoneSurrogates, decodeHtmlEntities, encodeHtmlEntities } from '../engines/entities.js';

const cp = (n) => `U+${n.toString(16).toUpperCase().padStart(4, '0')}`;

export default function run({ text, mode = 'encode', scope = 'non-ascii', numeric = 'decimal' }) {
  if (mode === 'encode') {
    const lone = countLoneSurrogates(text);
    const out = encodeHtmlEntities(text, { scope, numeric });
    const refs = [];
    decodeHtmlEntities(out, (r) => refs.push(r));
    const counts = new Map();
    for (const r of refs) { const k = r.entity; counts.set(k, (counts.get(k) ?? 0) + 1); }
    const rows = [...counts].map(([entity, count]) => { const r = refs.find((x) => x.entity === entity); return { entity, char: r.char === ' ' ? '(space)' : r.char, code: cp(r.codePoint), count }; });
    return makeReport({
      status: lone ? 'warn' : 'pass',
      findings: lone ? [finding('medium', `${lone} unpaired surrogate${lone === 1 ? '' : 's'} replaced with U+FFFD`, { evidence: 'The text contains half of an emoji or other character outside the Basic Multilingual Plane (for example from a cut-off paste). It has no valid entity.', remediation: 'Complete or remove the broken character.' })] : [],
      headline: `Encoded ${[...text].length.toLocaleString('en-US')} character${[...text].length === 1 ? '' : 's'}: ${refs.length} replaced.`,
      sections: [codeSection('Encoded text', out), ...(rows.length ? [tableSection('Entities written', [{ key: 'entity', label: 'Entity', mono: true }, { key: 'char', label: 'Character', mono: true }, { key: 'code', label: 'Code point', mono: true }, { key: 'count', label: 'Count', num: true }], rows)] : [])],
      notes: ['Named references use the HTML 4 set; any other character is written as a numeric reference, which every HTML parser understands.'],
    });
  }
  const refs = [];
  const out = decodeHtmlEntities(text, (r) => refs.push(r));
  const bad = refs.filter((r) => !r.valid);
  const findings = bad.length ? [finding('medium', `${bad.length} reference${bad.length === 1 ? '' : 's'} could not be decoded and ${bad.length === 1 ? 'was' : 'were'} left unchanged`, { evidence: [...new Set(bad.map((b) => b.entity))].slice(0, 10).join(' '), remediation: 'Unknown names are outside the HTML 4 set this tool knows (HTML5 has about 2,000 more); numeric references must name a valid, non-surrogate code point.' })] : [];
  const missingSemi = [...text.matchAll(/&(?:[A-Za-z][A-Za-z0-9]*|#\d+|#[xX][0-9a-fA-F]+)(?![A-Za-z0-9;])/g)].length;
  if (missingSemi) findings.push(finding('info', `${missingSemi} possible reference${missingSemi === 1 ? ' has' : 's have'} no closing ";"`, { evidence: 'Browsers decode a few legacy names without the semicolon; this tool only decodes complete references.' }));
  const counts = new Map();
  for (const r of refs) { const k = r.entity; const v = counts.get(k) ?? { entity: k, char: r.valid ? (r.char === '\u00a0' ? '(no-break space)' : r.char) : '(not decoded)', code: r.valid ? cp(r.codePoint) : '', kind: r.kind, count: 0 }; v.count++; counts.set(k, v); }
  return makeReport({
    status: bad.length ? 'warn' : 'pass', headline: `Decoded ${refs.length - bad.length} of ${refs.length} reference${refs.length === 1 ? '' : 's'}.`, findings,
    sections: [codeSection('Decoded text', out), ...(counts.size ? [tableSection('Entities found', [{ key: 'entity', label: 'Entity', mono: true }, { key: 'char', label: 'Character', mono: true }, { key: 'code', label: 'Code point', mono: true }, { key: 'kind', label: 'Type' }, { key: 'count', label: 'Count', num: true }], [...counts.values()])] : [kvSection('Result', [['Entities found', 'None']])])],
  });
}
