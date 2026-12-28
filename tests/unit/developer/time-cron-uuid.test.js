import test from 'node:test';
import assert from 'node:assert/strict';
import { civilInZone, zonedToUtc, parseInstant, isoWeek, dayOfYear, humanDuration, relativeTime, formatInZone, formatRfc2822, COMMON_ZONES, isValidZone } from '../../../src/engines/time.js';
import { parseCron, nextRuns, describeCron, describeField, neverMatches } from '../../../src/engines/cron.js';
import { uuidV4, createUuidV7Generator, parseUuid } from '../../../src/engines/uuid.js';
import runTimestamp from '../../../src/client-tools/timestamp-converter.js';
import runCron from '../../../src/client-tools/cron-parser.js';
import runUuid from '../../../src/client-tools/uuid-generator.js';

const iso = (ms) => new Date(ms).toISOString();
const kv = (r, title) => Object.fromEntries(r.sections.find((s) => s.title === title).rows);
const NOW = Date.UTC(2024, 0, 31, 10, 7, 30);

test('every curated time zone is valid', () => {
  assert.ok(COMMON_ZONES.length >= 40);
  for (const z of COMMON_ZONES) assert.ok(isValidZone(z), z);
  assert.equal(isValidZone('Mars/Olympus'), false);
});

test('timestamp parsing: unit detection by length', () => {
  const at = (s, o = {}) => parseInstant(s, { nowMs: 0, ...o });
  assert.equal(at('1700000000').ms, 1700000000000);
  assert.equal(at('1700000000123').ms, 1700000000123);
  assert.equal(at('1700000000123456').ms, 1700000000123);
  assert.equal(at('1700000000123456789').ms, 1700000000123);
  assert.equal(at('1700000000.5').ms, 1700000000500);
  assert.equal(at('-1').ms, -1000);
  assert.equal(at('1700000000', { unit: 'ms' }).ms, 1700000000);
  assert.match(at('1700000000').notes[0], /seconds from the 10 digits/);
  assert.equal(at('99999999999999999999999').ok, false);
  assert.equal(at('9'.repeat(14), { unit: 's' }).ok, false, 'beyond the Date range');
  assert.equal(at('').ms, 0, 'empty means now');
});

test('timestamp parsing: ISO 8601 and RFC 2822', () => {
  const at = (s, o = {}) => parseInstant(s, { nowMs: 0, ...o });
  assert.equal(iso(at('2024-03-10T12:30:00Z').ms), '2024-03-10T12:30:00.000Z');
  assert.equal(iso(at('2024-03-10T12:30:00+02:00').ms), '2024-03-10T10:30:00.000Z');
  assert.equal(iso(at('2024-03-10 12:30:00.250-0530').ms), '2024-03-10T18:00:00.250Z');
  assert.equal(iso(at('2024-03-10').ms), '2024-03-10T00:00:00.000Z');
  assert.equal(iso(at('2024-03-10T12:30:00', { zone: 'Asia/Tokyo' }).ms), '2024-03-10T03:30:00.000Z');
  assert.match(at('2024-03-10T12:30:00', { zone: 'Asia/Tokyo' }).notes[0], /read as local time in Asia\/Tokyo/);
  assert.equal(at('2024-02-30T00:00:00Z').error, 'Day 30 does not exist in Feb 2024.');
  assert.equal(at('2024-13-01').error, 'The month must be 01 to 12.');
  assert.equal(at('2024-03-10T24:00:00Z').error, 'The hour must be 00 to 23.');
  assert.equal(at('Tue, 15 Nov 1994 08:12:31 GMT').ms / 1000, 784887151);
  assert.equal(at('15 Nov 1994 03:12:31 -0500').ms / 1000, 784887151);
  assert.equal(at('Tue, 15 Nov 1994 03:12:31 EST').ms / 1000, 784887151);
  assert.match(at('Mon, 15 Nov 1994 08:12:31 GMT').notes.join(' '), /weekday "Mon" does not match/);
  assert.match(at('yesterday').error, /Not recognised/);
});

test('time zone conversion across daylight saving changes', () => {
  assert.deepEqual(zonedToUtc({ year: 2024, month: 3, day: 10, hour: 2, minute: 30 }, 'America/New_York'), { ms: Date.UTC(2024, 2, 10, 7, 30), gap: true, ambiguous: false });
  assert.deepEqual(zonedToUtc({ year: 2024, month: 11, day: 3, hour: 1, minute: 30 }, 'America/New_York'), { ms: Date.UTC(2024, 10, 3, 5, 30), gap: false, ambiguous: true });
  assert.deepEqual(zonedToUtc({ year: 2024, month: 7, day: 1, hour: 12 }, 'Europe/London'), { ms: Date.UTC(2024, 6, 1, 11), gap: false, ambiguous: false });
  assert.equal(civilInZone('Asia/Kolkata', Date.UTC(2024, 0, 1)).offsetMinutes, 330);
  assert.equal(civilInZone('Asia/Kathmandu', Date.UTC(2024, 0, 1)).offsetMinutes, 345);
  assert.equal(formatInZone(Date.UTC(2024, 2, 10, 12), 'Asia/Kolkata'), '2024-03-10 17:30:00 +05:30 (GMT+5:30)');
  assert.equal(formatInZone(Date.UTC(2024, 6, 4, 16), 'America/New_York'), '2024-07-04 12:00:00 -04:00 (EDT)');
  assert.equal(formatRfc2822(784887151000), 'Tue, 15 Nov 1994 08:12:31 +0000');
});

test('calendar helpers: ISO week, day of year, durations', () => {
  assert.deepEqual(isoWeek(2024, 12, 30), { week: 1, weekYear: 2025 });
  assert.deepEqual(isoWeek(2021, 1, 3), { week: 53, weekYear: 2020 });
  assert.deepEqual(isoWeek(2024, 1, 1), { week: 1, weekYear: 2024 });
  assert.deepEqual(isoWeek(2015, 12, 31), { week: 53, weekYear: 2015 });
  assert.equal(dayOfYear(2024, 12, 31), 366);
  assert.equal(dayOfYear(2023, 3, 1), 60);
  assert.equal(humanDuration(3 * 86400 + 5 * 3600 + 7), '3 days 5 hours');
  assert.equal(relativeTime(NOW - 90000, NOW), '1 minute 30 seconds ago');
  assert.equal(relativeTime(NOW + 3600000, NOW), 'in 1 hour');
  assert.equal(relativeTime(NOW, NOW), 'now');
});

test('timestamp tool: full conversion for a fixed instant and clock', () => {
  const r = runTimestamp({ input: '1700000000', zone: 'Asia/Tokyo', unit: 'auto' }, { now: NOW, localZone: 'Europe/Paris' });
  assert.match(r.headline, /^2023-11-14T22:13:20\.000Z \(.*ago\), read as Unix seconds\.$/);
  const c = kv(r, 'Converted');
  assert.equal(c['UTC (ISO 8601)'], '2023-11-14T22:13:20.000Z');
  assert.equal(c['In Asia/Tokyo'], '2023-11-15 07:13:20 +09:00 (GMT+9)');
  assert.equal(c['Browser time zone (Europe/Paris)'], '2023-11-14 23:13:20 +01:00 (GMT+1)');
  assert.equal(c['RFC 2822 (UTC)'], 'Tue, 14 Nov 2023 22:13:20 +0000');
  const u = kv(r, 'Unix timestamp');
  assert.deepEqual([u.Seconds, u.Milliseconds, u.Microseconds, u.Nanoseconds], [1700000000, 1700000000000, '1700000000000000', '1700000000000000000']);
  const cal = kv(r, 'Calendar (Asia/Tokyo)');
  assert.equal(cal.Weekday, 'Wednesday');
  assert.equal(cal['Day of year'], '319 of 365');
  assert.equal(cal['ISO week'], '2023-W46');
  assert.equal(cal['UTC offset'], '+09:00');
  const blank = runTimestamp({ input: '', zone: 'UTC' }, { now: NOW });
  assert.match(blank.headline, /^2024-01-31T10:07:30\.000Z \(now\)/);
  assert.equal(runTimestamp({ input: 'nope' }, { now: NOW }).status, 'fail');
  assert.equal(runTimestamp({ input: '1', zone: 'Nope/Zone' }, { now: NOW }).status, 'fail');
});

test('cron parsing: valid forms', () => {
  const p = parseCron('*/15 0-6,22 1,15 jan-mar mon-fri');
  assert.equal(p.ok, true);
  const f = Object.fromEntries(p.fields.map((x) => [x.key, x.values]));
  assert.deepEqual(f.minute, [0, 15, 30, 45]);
  assert.deepEqual(f.hour, [0, 1, 2, 3, 4, 5, 6, 22]);
  assert.deepEqual(f.dom, [1, 15]);
  assert.deepEqual(f.month, [1, 2, 3]);
  assert.deepEqual(f.dow, [1, 2, 3, 4, 5]);
  assert.deepEqual(parseCron('0 0 * * 7').fields.find((x) => x.key === 'dow').values, [0], '7 is Sunday');
  assert.deepEqual(parseCron('5/20 * * * *').fields.find((x) => x.key === 'minute').values, [5, 25, 45]);
  assert.equal(parseCron('* * * * * *').hasSeconds, true);
  assert.equal(parseCron('@DAILY').normalized, '0 0 * * *');
  assert.equal(parseCron('@reboot').reboot, true);
  assert.equal(parseCron('  0   12  *  *  *  ').normalized, '0 12 * * *');
});

test('cron parsing: clear errors', () => {
  const err = (e) => parseCron(e).error;
  assert.equal(err(''), 'The expression is empty.');
  assert.match(err('* * * *'), /Expected 5 fields .* but found 4/);
  assert.match(err('* * * * * * *'), /found 7/);
  assert.equal(err('60 * * * *'), 'Minute 60 is out of range (0-59).');
  assert.equal(err('* 24 * * *'), 'Hour 24 is out of range (0-23).');
  assert.equal(err('* * 0 * *'), 'Day of month 0 is out of range (1-31).');
  assert.equal(err('* * * 13 *'), 'Month 13 is out of range (1-12).');
  assert.equal(err('* * * * 8'), 'Day of week 8 is out of range (0-7).');
  assert.match(err('5-1 * * * *'), /runs backwards/);
  assert.match(err('*/0 * * * *'), /step .* at least 1/);
  assert.match(err('1,,2 * * * *'), /empty item/);
  assert.match(err('foo * * * *'), /"foo" is not a valid minute value/);
  assert.match(err('* * * xyz *'), /not a valid month value \(use a number or a name such as FEB\)/);
  assert.match(err('0 0 L * *'), /Quartz/);
  assert.match(err('0 0 ? * *'), /Quartz/);
  assert.match(err('0 0 * * 5#2'), /Quartz/);
  assert.match(err('@sometimes'), /Unknown macro/);
  assert.match(err('1/2/3 * * * *'), /more than one "\/"/);
});

test('cron next runs: fixed start 2024-01-31T10:07:30Z', () => {
  const runs = (e, count, o = {}) => nextRuns(parseCron(e), { fromMs: NOW, count, ...o }).map(iso);
  assert.deepEqual(runs('*/15 * * * *', 4), ['2024-01-31T10:15:00.000Z', '2024-01-31T10:30:00.000Z', '2024-01-31T10:45:00.000Z', '2024-01-31T11:00:00.000Z']);
  assert.deepEqual(runs('0 9 * * 1-5', 4), ['2024-02-01T09:00:00.000Z', '2024-02-02T09:00:00.000Z', '2024-02-05T09:00:00.000Z', '2024-02-06T09:00:00.000Z']);
  assert.deepEqual(runs('0 0 29 2 *', 3), ['2024-02-29T00:00:00.000Z', '2028-02-29T00:00:00.000Z', '2032-02-29T00:00:00.000Z']);
  assert.deepEqual(runs('0 0 31 * *', 4), ['2024-03-31T00:00:00.000Z', '2024-05-31T00:00:00.000Z', '2024-07-31T00:00:00.000Z', '2024-08-31T00:00:00.000Z']);
  assert.deepEqual(runs('0 0 30 2 *', 3), [], 'February 30 never exists');
  assert.equal(neverMatches(parseCron('0 0 30 2 *')), true);
  assert.equal(neverMatches(parseCron('0 0 29 2 *')), false);
  assert.deepEqual(runs('* * * * * *', 2), ['2024-01-31T10:07:31.000Z', '2024-01-31T10:07:32.000Z']);
  assert.deepEqual(runs('30 10 * * *', 2), ['2024-01-31T10:30:00.000Z', '2024-02-01T10:30:00.000Z']);
  assert.deepEqual(runs('@weekly', 2), ['2024-02-04T00:00:00.000Z', '2024-02-11T00:00:00.000Z']);
  assert.deepEqual(runs('@reboot', 3), []);
  assert.deepEqual(runs('7 10 * * *', 1), ['2024-02-01T10:07:00.000Z'], 'a run exactly at the start moment is not repeated');
});

test('cron day-of-month and day-of-week use OR when both are restricted, AND-like when one is *', () => {
  const runs = (e, n) => nextRuns(parseCron(e), { fromMs: NOW, count: n }).map((ms) => iso(ms).slice(0, 10));
  // the 13th OR any Friday
  assert.deepEqual(runs('0 0 13 * 5', 6), ['2024-02-02', '2024-02-09', '2024-02-13', '2024-02-16', '2024-02-23', '2024-03-01']);
  // a day-of-month field that starts with * does not switch to OR: days 1, 11, 21, 31 that are also Mondays
  assert.deepEqual(runs('0 0 */10 * mon', 3), ['2024-03-11', '2024-04-01', '2024-07-01']);
  assert.deepEqual(runs('0 0 1 jan-mar mon', 4), ['2024-02-01', '2024-02-05', '2024-02-12', '2024-02-19']);
});

test('cron next runs respect time zones and daylight saving', () => {
  const ny = (e, from, n) => nextRuns(parseCron(e), { fromMs: from, count: n, zone: 'America/New_York' }).map(iso);
  // 02:30 does not exist on 2024-03-10: that day is skipped
  assert.deepEqual(ny('30 2 * * *', Date.UTC(2024, 2, 8, 12), 3), ['2024-03-09T07:30:00.000Z', '2024-03-11T06:30:00.000Z', '2024-03-12T06:30:00.000Z']);
  // 01:30 happens twice on 2024-11-03: listed once, at the first occurrence
  assert.deepEqual(ny('30 1 * * *', Date.UTC(2024, 10, 1, 12), 4), ['2024-11-02T05:30:00.000Z', '2024-11-03T05:30:00.000Z', '2024-11-04T06:30:00.000Z', '2024-11-05T06:30:00.000Z']);
  assert.deepEqual(nextRuns(parseCron('0 9 * * *'), { fromMs: NOW, count: 2, zone: 'Asia/Kolkata' }).map(iso), ['2024-02-01T03:30:00.000Z', '2024-02-02T03:30:00.000Z']);
  const monotonic = nextRuns(parseCron('*/30 * * * *'), { fromMs: Date.UTC(2024, 10, 3, 3), count: 12, zone: 'America/New_York' });
  for (let i = 1; i < monotonic.length; i++) assert.ok(monotonic[i] > monotonic[i - 1]);
});

test('cron descriptions in words', () => {
  const d = (e) => describeCron(parseCron(e));
  assert.equal(d('*/15 * * * *'), 'Every 15th minute.');
  assert.equal(d('* * * * *'), 'Every minute.');
  assert.equal(d('0 9 * * 1-5'), 'At 09:00 on every day of the week from Monday through Friday.');
  assert.equal(d('0 0 29 2 *'), 'At 00:00 on the 29th in February.');
  assert.equal(d('30 4 1,15 * *'), 'At 04:30 on the 1st and 15th.');
  assert.equal(d('0 */2 * * *'), 'At minute 0 past every 2nd hour.');
  assert.equal(d('@hourly'), 'At minute 0 of every hour.');
  assert.equal(d('0 0 1 jan-mar mon'), 'At 00:00 on the 1st or on Monday in every month from January through March.');
  assert.equal(describeField(parseCron('5,10 * * * *').fields.find((x) => x.key === 'minute')), 'minutes 5 and 10');
});

test('cron tool report', () => {
  const r = runCron({ expression: '0 9 * * 1-5', count: 3, zone: 'Europe/Paris' }, { now: NOW });
  assert.equal(r.status, 'pass');
  assert.match(r.headline, /^Valid cron expression: At 09:00/);
  const table = r.sections.find((s) => /^Next 3 runs/.test(s.title));
  assert.deepEqual(table.rows.map((x) => x.utc), ['2024-02-01T08:00:00.000Z', '2024-02-02T08:00:00.000Z', '2024-02-05T08:00:00.000Z']);
  assert.equal(table.rows[0].local, '2024-02-01 09:00:00 +01:00 (GMT+1)');
  assert.equal(runCron({ expression: '61 * * * *' }, { now: NOW }).status, 'fail');
  const never = runCron({ expression: '0 0 31 2 *' }, { now: NOW });
  assert.equal(never.status, 'fail');
  assert.match(never.headline, /never runs/);
  const both = runCron({ expression: '0 0 13 * 5' }, { now: NOW });
  assert.ok(both.findings.some((f) => /EITHER matches/.test(f.title)));
  assert.equal(runCron({ expression: '@reboot' }, { now: NOW }).sections.length, 1);
  assert.equal(runCron({ expression: '* * * * *', count: 500 }, { now: NOW }).sections.at(-1).rows.length, 50, 'capped at 50');
  assert.equal(runCron({ expression: '* * * * *' }, { now: NOW }).sections.at(-1).rows.length, 10, 'default is 10');
});

test('UUID v4: layout, version and variant bits', () => {
  assert.equal(uuidV4(() => new Uint8Array(16)), '00000000-0000-4000-8000-000000000000');
  assert.equal(uuidV4(() => new Uint8Array(16).fill(255)), 'ffffffff-ffff-4fff-bfff-ffffffffffff');
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const u = uuidV4();
    assert.match(u, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    seen.add(u);
  }
  assert.equal(seen.size, 200);
});

test('UUID v7: timestamp, version bits and ordering within one millisecond', () => {
  const ms = Date.UTC(2024, 3, 2, 12, 0, 0);
  const zeros = (n) => new Uint8Array(n);
  const gen = createUuidV7Generator({ now: () => ms, random: zeros });
  const first = gen();
  assert.equal(first, `${ms.toString(16).padStart(12, '0').replace(/^(.{8})(.{4})$/, '$1-$2')}-7000-8000-000000000000`);
  assert.equal(gen(), first.slice(0, -1) + '1', 'same millisecond: the random part counts up');
  const real = createUuidV7Generator();
  const list = Array.from({ length: 500 }, () => real());
  assert.deepEqual([...list].sort(), list, 'sorted order equals creation order');
  assert.equal(new Set(list).size, 500);
  for (const u of list) assert.match(u, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.ok(Math.abs(parseUuid(list[0]).timestampMs - Date.now()) < 5000);
  // a clock that goes backwards must not break ordering
  let t = 1000;
  const back = createUuidV7Generator({ now: () => t, random: zeros });
  const a = back(); t = 500; const b = back();
  assert.ok(b > a);
});

test('UUID parsing with RFC 9562 example values', () => {
  const v1 = parseUuid('C232AB00-9414-11EC-B3C8-9F6BDECED846');
  assert.equal(v1.version, 1);
  assert.equal(iso(v1.timestampMs), '2022-02-22T19:22:22.000Z');
  assert.equal(v1.canonical, 'c232ab00-9414-11ec-b3c8-9f6bdeced846');
  const v6 = parseUuid('1EC9414C-232A-6B00-B3C8-9F6BDECED846');
  assert.equal(v6.version, 6);
  assert.equal(iso(v6.timestampMs), '2022-02-22T19:22:22.000Z');
  const v7 = parseUuid('017F22E2-79B0-7CC3-98C4-DC0C0C07398F');
  assert.equal(v7.version, 7);
  assert.equal(iso(v7.timestampMs), '2022-02-22T19:22:22.000Z');
  assert.equal(parseUuid('urn:uuid:550e8400-e29b-41d4-a716-446655440000').version, 4);
  assert.equal(parseUuid('{550E8400E29B41D4A716446655440000}').canonical, '550e8400-e29b-41d4-a716-446655440000');
  assert.equal(parseUuid('00000000-0000-0000-0000-000000000000').nil, true);
  assert.equal(parseUuid('ffffffff-ffff-ffff-ffff-ffffffffffff').max, true);
  assert.match(parseUuid('550e8400-e29b-41d4-c716-446655440000').variant, /Microsoft/);
  assert.equal(parseUuid('550e8400-e29b-41d4-c716-446655440000').version, null);
  assert.equal(parseUuid('not-a-uuid').ok, false);
  assert.equal(parseUuid('550e8400-e29b-41d4-a716-44665544000').ok, false);
});

test('UUID tool: options and parsing', () => {
  const r = runUuid({ version: 'v4', count: 3, uppercase: true, hyphens: false });
  const lines = r.sections[0].text.split('\n');
  assert.equal(lines.length, 3);
  for (const l of lines) assert.match(l, /^[0-9A-F]{12}4[0-9A-F]{3}[89AB][0-9A-F]{15}$/);
  const v7 = runUuid({ version: 'v7', count: 2, hyphens: true }, { now: () => Date.UTC(2024, 0, 1), random: (n) => new Uint8Array(n) });
  assert.equal(v7.sections[0].text, '018cc251-f400-7000-8000-000000000000\n018cc251-f400-7000-8000-000000000001');
  assert.equal(runUuid({ count: 1000, hyphens: true }).sections[0].text.split('\n').length, 100, 'capped at 100');
  const parsed = runUuid({ parse: '017F22E2-79B0-7CC3-98C4-DC0C0C07398F' });
  assert.match(parsed.headline, /version 7/);
  assert.equal(kv(parsed, 'Parsed UUID')['Embedded timestamp (UTC)'], '2022-02-22T19:22:22.000Z');
  assert.equal(runUuid({ parse: 'xyz' }).status, 'fail');
});
