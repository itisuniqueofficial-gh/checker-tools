import { finding, kvSection, makeReport } from '../core/report.js';
import { civilInZone, dayOfYear, formatInZone, formatRfc2822, isLeapYear, isoWeek, isValidZone, parseInstant, relativeTime } from '../engines/time.js';

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

export default function run({ input = '', zone = 'UTC', unit = 'auto' }, { now = Date.now(), localZone } = {}) {
  if (!isValidZone(zone)) return makeReport({ status: 'fail', headline: `Unknown time zone "${zone}".`, findings: [finding('high', `Unknown time zone "${zone}"`)] });
  const r = parseInstant(input, { unit, zone, nowMs: now });
  if (!r.ok) return makeReport({ status: 'fail', headline: r.error, findings: [finding('high', 'The input could not be read as a date or timestamp', { evidence: input.trim().slice(0, 120), remediation: r.error })] });
  const ms = r.ms;
  const date = new Date(ms);
  const browser = localZone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC';
  const inZone = civilInZone(zone, ms);
  const utc = civilInZone('UTC', ms);
  const week = isoWeek(inZone.year, inZone.month, inZone.day);
  const iso = date.toISOString();
  return makeReport({
    status: 'info',
    headline: `${iso} (${relativeTime(ms, now)}), read as ${r.kind}.`,
    findings: r.notes.map((n) => finding('info', n)),
    sections: [
      kvSection('Converted', [
        ['UTC (ISO 8601)', iso, 'mono'], [`In ${zone}`, formatInZone(ms, zone), 'mono'], [`Browser time zone (${browser})`, formatInZone(ms, browser), 'mono'], ['RFC 2822 (UTC)', formatRfc2822(ms), 'mono'], ['Relative to now', relativeTime(ms, now)],
      ]),
      kvSection('Unix timestamp', [['Seconds', Math.floor(ms / 1000), 'mono'], ['Milliseconds', ms, 'mono'], ['Microseconds', `${BigInt(ms) * 1000n}`, 'mono'], ['Nanoseconds', `${BigInt(ms) * 1000000n}`, 'mono']]),
      kvSection(`Calendar (${zone})`, [
        ['Weekday', WEEKDAYS[inZone.weekday]], ['Day of year', `${dayOfYear(inZone.year, inZone.month, inZone.day)} of ${isLeapYear(inZone.year) ? 366 : 365}`], ['ISO week', `${week.weekYear}-W${String(week.week).padStart(2, '0')}`], ['Leap year', isLeapYear(inZone.year) ? 'Yes' : 'No'],
        ['UTC offset', `${inZone.offsetMinutes >= 0 ? '+' : '-'}${String(Math.trunc(Math.abs(inZone.offsetMinutes) / 60)).padStart(2, '0')}:${String(Math.abs(inZone.offsetMinutes) % 60).padStart(2, '0')}`], ['UTC calendar date', `${utc.year}-${String(utc.month).padStart(2, '0')}-${String(utc.day).padStart(2, '0')}`],
      ]),
    ],
    notes: ['Unix timestamps count seconds since 1970-01-01T00:00:00Z and ignore leap seconds. Precision is one millisecond.', 'Time zone rules come from your browser\'s copy of the IANA time zone database.'],
  });
}
