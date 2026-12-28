import { codeSection, finding, kvSection, makeReport } from '../core/report.js';
import { createUuidV7Generator, parseUuid, uuidV4 } from '../engines/uuid.js';

export default function run({ version = 'v4', count = 5, uppercase = false, hyphens = true, parse = '' }, { random, now } = {}) {
  if (parse.trim()) {
    const r = parseUuid(parse);
    if (!r.ok) return makeReport({ status: 'fail', headline: r.error, findings: [finding('high', r.error, { evidence: parse.trim().slice(0, 80) })] });
    const findings = [];
    if (r.nil) findings.push(finding('info', 'This is the nil UUID (all zeros)'));
    if (r.max) findings.push(finding('info', 'This is the max UUID (all ones)'));
    if (r.version === null && !r.nil && !r.max) findings.push(finding('low', 'The variant is not RFC 9562', { evidence: `Variant: ${r.variant}. The version digit has no defined meaning for this variant.` }));
    return makeReport({
      status: findings.some((f) => f.severity === 'low') ? 'warn' : 'pass', headline: r.nil ? 'Valid nil UUID.' : r.max ? 'Valid max UUID.' : `Valid UUID${r.version ? ` version ${r.version} (${r.versionName})` : ''}.`, findings,
      sections: [kvSection('Parsed UUID', [['Canonical form', r.canonical, 'mono'], ['Version', r.version === null ? '' : `${r.version}: ${r.versionName}`], ['Variant', r.variant], ['Embedded timestamp (UTC)', r.timestampMs === null ? '' : new Date(r.timestampMs).toISOString(), 'mono']])],
      notes: r.version === 4 ? ['Version 4 UUIDs carry 122 random bits and no other information.'] : [],
    });
  }
  const n = Math.min(100, Math.max(1, Number(count) || 1));
  const make = version === 'v7' ? createUuidV7Generator({ now, random }) : () => uuidV4(random);
  const list = Array.from({ length: n }, () => {
    let u = make();
    if (!hyphens) u = u.replace(/-/g, '');
    return uppercase ? u.toUpperCase() : u;
  });
  return makeReport({
    status: 'info', headline: `Generated ${n} version ${version === 'v7' ? '7' : '4'} UUID${n === 1 ? '' : 's'}.`,
    sections: [codeSection('UUIDs', list.join('\n')), kvSection('Details', [['Version', version === 'v7' ? '7 (48-bit Unix millisecond timestamp, then random bits, sorts by creation time)' : '4 (122 random bits)'], ['Count', n], ['Random source', 'crypto.getRandomValues (the browser\'s cryptographically secure generator)']])],
    notes: version === 'v7' ? ['Version 7 UUIDs reveal when they were created. Use version 4 where that matters.'] : [],
  });
}
