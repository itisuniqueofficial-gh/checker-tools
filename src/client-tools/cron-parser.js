import { cell, finding, kvSection, makeReport, tableSection } from '../core/report.js';
import { describeCron, describeField, neverMatches, nextRuns, parseCron } from '../engines/cron.js';
import { formatInZone, isValidZone, relativeTime } from '../engines/time.js';

export default function run({ expression, count = 10, zone = 'UTC' }, { now = Date.now() } = {}) {
  const c = parseCron(expression);
  if (!c.ok) return makeReport({ status: 'fail', headline: `Invalid cron expression: ${c.error}`, findings: [finding('high', c.error, { evidence: expression.trim(), remediation: 'Standard cron has five fields: minute (0-59), hour (0-23), day of month (1-31), month (1-12 or JAN-DEC) and day of week (0-7 or SUN-SAT, 0 and 7 are Sunday). A sixth leading field adds seconds.' })] });
  if (!isValidZone(zone)) return makeReport({ status: 'fail', headline: `Unknown time zone "${zone}".`, findings: [finding('high', `Unknown time zone "${zone}"`)] });
  const n = Math.min(50, Math.max(1, Number(count) || 10));
  const findings = [];
  if (c.reboot) findings.push(finding('info', '@reboot has no schedule', { evidence: 'It runs once when the cron daemon starts, so there are no future run times to list.' }));
  const impossible = neverMatches(c);
  if (impossible) findings.push(finding('high', 'This expression never matches a real date', { evidence: 'The chosen day-of-month does not exist in any of the chosen months (for example 30 February).', remediation: 'Change the day or the month.' }));
  if (!c.reboot && !c.domStar && !c.dowStar) findings.push(finding('info', 'Day-of-month and day-of-week are both restricted: the job runs when EITHER matches', { evidence: `"${c.fields.find((f) => f.key === 'dom').raw}" and "${c.fields.find((f) => f.key === 'dow').raw}"`, remediation: 'This is standard cron (Vixie) behaviour and surprises many people. To require both (for example "the 13th, only if a Friday"), run daily and test the weekday inside the script.' }));
  const runs = c.reboot || impossible ? [] : nextRuns(c, { fromMs: now, count: n, zone });
  if (!c.reboot && !impossible && runs.length < n) findings.push(finding('medium', runs.length ? `Only ${runs.length} run${runs.length === 1 ? '' : 's'} found within the next 30 years` : 'No run found within the next 30 years', { evidence: 'The search stops after 30 years.' }));
  const sections = [
    kvSection('Summary', [['Expression', c.normalized, 'mono'], ['In words', describeCron(c)], ['Format', c.macro ? `Macro ${c.macro}` : c.hasSeconds ? '6 fields (with seconds)' : '5 fields (standard)'], ['Time zone', zone]]),
  ];
  if (!c.reboot) sections.push(tableSection('Field by field', [{ key: 'field', label: 'Field' }, { key: 'raw', label: 'Value', mono: true }, { key: 'meaning', label: 'Meaning' }], c.fields.map((f) => ({ field: f.label, raw: f.implicit ? '(0)' : f.raw, meaning: describeField(f) }))));
  if (runs.length) sections.push(tableSection(`Next ${runs.length} run${runs.length === 1 ? '' : 's'}`, [{ key: 'n', label: '#', num: true }, { key: 'local', label: `Time in ${zone}`, mono: true }, { key: 'utc', label: 'UTC', mono: true }, { key: 'rel', label: 'From now' }], runs.map((ms, i) => ({ n: i + 1, local: formatInZone(ms, zone), utc: new Date(ms).toISOString(), rel: cell(relativeTime(ms, now)) }))));
  return makeReport({
    status: findings.some((f) => f.severity === 'high') ? 'fail' : findings.some((f) => f.severity === 'medium') ? 'warn' : 'pass',
    headline: c.reboot ? 'Valid @reboot entry (runs once at startup).' : impossible ? 'Valid syntax, but the expression never runs.' : `Valid cron expression: ${describeCron(c)}`,
    findings, sections,
    notes: [
      'Standard Vixie-cron semantics. Quartz extensions (L, W, #, ?) are not supported.',
      ...(zone !== 'UTC' ? [`Daylight saving: a wall-clock time that does not exist (spring forward) is skipped, and one that occurs twice (fall back) is listed once, at its first occurrence. Real cron daemons differ in how they handle these hours.`] : []),
      'Run times are computed from this device\'s clock.',
    ],
  });
}
