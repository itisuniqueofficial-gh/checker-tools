// Time helpers shared by the Timestamp Converter, the cron parser and the JWT decoder. Everything works on UTC
// milliseconds since the epoch; time zones come from Intl (the IANA database shipped with the runtime).

export const COMMON_ZONES = [
  'UTC', 'Africa/Cairo', 'Africa/Johannesburg', 'Africa/Lagos', 'Africa/Nairobi',
  'America/Anchorage', 'America/Argentina/Buenos_Aires', 'America/Bogota', 'America/Chicago', 'America/Denver', 'America/Halifax', 'America/Los_Angeles', 'America/Mexico_City', 'America/New_York', 'America/Phoenix', 'America/Sao_Paulo', 'America/Toronto', 'America/Vancouver',
  'Asia/Bangkok', 'Asia/Dhaka', 'Asia/Dubai', 'Asia/Hong_Kong', 'Asia/Jakarta', 'Asia/Karachi', 'Asia/Kathmandu', 'Asia/Kolkata', 'Asia/Manila', 'Asia/Seoul', 'Asia/Shanghai', 'Asia/Singapore', 'Asia/Tehran', 'Asia/Tokyo',
  'Atlantic/Reykjavik', 'Australia/Adelaide', 'Australia/Brisbane', 'Australia/Perth', 'Australia/Sydney',
  'Europe/Amsterdam', 'Europe/Berlin', 'Europe/Istanbul', 'Europe/Lisbon', 'Europe/London', 'Europe/Madrid', 'Europe/Moscow', 'Europe/Paris', 'Europe/Rome', 'Europe/Zurich',
  'Pacific/Auckland', 'Pacific/Honolulu',
];

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
export const MAX_MS = 8.64e15; // the range of a JavaScript Date

const formatters = new Map();
function partsFormatter(zone) {
  let f = formatters.get(zone);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', { timeZone: zone, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', era: 'short' });
    formatters.set(zone, f);
  }
  return f;
}

export function isValidZone(zone) {
  try { partsFormatter(zone); return true; } catch { return false; }
}

/** Milliseconds for a calendar date and time read as UTC (also correct for years 0..99). */
export function utcMs(year, month, day, hour = 0, minute = 0, second = 0, ms = 0) {
  const d = new Date(0);
  d.setUTCFullYear(year, month - 1, day);
  d.setUTCHours(hour, minute, second, ms);
  return d.getTime();
}

/** Calendar fields of a UTC instant as seen in `zone`, plus the zone's UTC offset in minutes at that instant. */
export function civilInZone(zone, ms) {
  const t = Math.floor(ms / 1000) * 1000;
  const p = Object.fromEntries(partsFormatter(zone).formatToParts(new Date(t)).map((x) => [x.type, x.value]));
  // Intl writes the era as 'BC' (or 'B' in some locales); years there count 1 BC = year 0.
  const year = /^B/i.test(p.era) ? 1 - Number(p.year) : Number(p.year);
  const fields = { year, month: Number(p.month), day: Number(p.day), hour: Number(p.hour), minute: Number(p.minute), second: Number(p.second) };
  // Whole seconds: before standardised time many zones used local mean time with second-level offsets (New York was -4:56:02 in 1850).
  const offsetSeconds = Math.round((utcMs(fields.year, fields.month, fields.day, fields.hour, fields.minute, fields.second) - t) / 1000);
  const offsetMinutes = Math.round(offsetSeconds / 60);
  return { ...fields, ms: ((ms % 1000) + 1000) % 1000, offsetMinutes, offsetSeconds, weekday: new Date(utcMs(fields.year, fields.month, fields.day)).getUTCDay() };
}

/**
 * The UTC instant for a wall-clock time in `zone`.
 * A time inside a spring-forward gap does not exist: it is moved forward by the length of the gap (`gap: true`).
 * A time that occurs twice (autumn overlap) resolves to the first occurrence (`ambiguous: true`).
 */
export function zonedToUtc(fields, zone) {
  const wall = utcMs(fields.year, fields.month, fields.day, fields.hour ?? 0, fields.minute ?? 0, fields.second ?? 0, fields.ms ?? 0);
  if (zone === 'UTC') return { ms: wall, gap: false, ambiguous: false };
  const offsets = new Set([civilInZone(zone, wall - 86400000).offsetSeconds, civilInZone(zone, wall + 86400000).offsetSeconds]);
  const valid = [];
  for (const o of offsets) { const t = wall - o * 1000; if (civilInZone(zone, t).offsetSeconds === o) valid.push(t); }
  if (valid.length === 0) {
    // In a gap: interpret with the offset in force before the jump.
    const before = civilInZone(zone, wall - 86400000).offsetSeconds;
    return { ms: wall - before * 1000, gap: true, ambiguous: false };
  }
  valid.sort((a, b) => a - b);
  return { ms: valid[0], gap: false, ambiguous: valid.length > 1 };
}

const pad = (n, w = 2) => String(Math.abs(n)).padStart(w, '0');
export const formatOffset = (minutes) => `${minutes < 0 ? '-' : '+'}${pad(Math.trunc(Math.abs(minutes) / 60))}:${pad(Math.abs(minutes) % 60)}`;

/** "+05:30", or "-04:56:02" when the offset has a seconds part (local mean time before the 1880s). */
export function formatOffsetSeconds(seconds) {
  const a = Math.abs(seconds);
  const base = `${seconds < 0 ? '-' : '+'}${pad(Math.trunc(a / 3600))}:${pad(Math.trunc(a / 60) % 60)}`;
  return a % 60 ? `${base}:${pad(a % 60)}` : base;
}

/** "2024-03-10 03:30:00 -04:00 (EDT)" */
export function formatInZone(ms, zone) {
  const c = civilInZone(zone, ms);
  let abbr = '';
  try { abbr = new Intl.DateTimeFormat('en-US', { timeZone: zone, timeZoneName: 'short' }).formatToParts(new Date(ms)).find((x) => x.type === 'timeZoneName')?.value ?? ''; } catch { /* abbreviation is optional */ }
  const year = c.year >= 0 && c.year <= 9999 ? pad(c.year, 4) : String(c.year);
  return `${year}-${pad(c.month)}-${pad(c.day)} ${pad(c.hour)}:${pad(c.minute)}:${pad(c.second)}${c.ms ? `.${pad(c.ms, 3)}` : ''} ${formatOffsetSeconds(c.offsetSeconds)}${abbr ? ` (${abbr})` : ''}`;
}

/** RFC 2822 date in UTC: "Tue, 15 Nov 1994 08:12:31 +0000". */
export function formatRfc2822(ms) {
  const d = new Date(ms);
  return `${DAYS[d.getUTCDay()]}, ${pad(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} ${pad(d.getUTCFullYear(), 4)} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`;
}

export const isLeapYear = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
export const dayOfYear = (y, m, d) => Math.round((utcMs(y, m, d) - utcMs(y, 1, 1)) / 86400000) + 1;

/** ISO 8601 week number and week-year (weeks start on Monday; week 1 contains the first Thursday). */
export function isoWeek(y, m, d) {
  const date = new Date(utcMs(y, m, d));
  const dow = (date.getUTCDay() + 6) % 7; // Monday = 0
  date.setUTCDate(date.getUTCDate() - dow + 3); // the Thursday of this week
  const weekYear = date.getUTCFullYear();
  const week = Math.floor((dayOfYear(weekYear, date.getUTCMonth() + 1, date.getUTCDate()) - 1) / 7) + 1;
  return { week, weekYear };
}

const UNITS = [['year', 31557600], ['month', 2629800], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
/** "3 days 4 hours" for a number of seconds (the two largest non-zero units). */
export function humanDuration(totalSeconds) {
  let rest = Math.floor(Math.abs(totalSeconds));
  if (rest < 1) return '0 seconds';
  const parts = [];
  for (const [name, size] of UNITS) {
    const n = Math.floor(rest / size);
    if (n > 0) { parts.push(`${n} ${name}${n === 1 ? '' : 's'}`); rest -= n * size; }
    if (parts.length === 2) break;
  }
  return parts.join(' ');
}

/** "in 3 hours 2 minutes" / "5 days 1 hour ago" / "now". */
export function relativeTime(ms, nowMs) {
  const diff = Math.round((ms - nowMs) / 1000);
  if (Math.abs(diff) < 1) return 'now';
  return diff > 0 ? `in ${humanDuration(diff)}` : `${humanDuration(diff)} ago`;
}

// ---------- parsing ----------

const ISO_RE = /^([+-]?\d{4,6})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?\s*(Z|z|[+-]\d{2}(?::?\d{2})?)?$/;
const RFC_RE = /^(?:([A-Za-z]{3}),\s*)?(\d{1,2})\s+([A-Za-z]{3})[a-z]*\s+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(UT|GMT|Z|[ECMP][SD]T|[+-]\d{4})?$/i;
const RFC_ZONES = { UT: 0, GMT: 0, Z: 0, EST: -300, EDT: -240, CST: -360, CDT: -300, MST: -420, MDT: -360, PST: -480, PDT: -420 };

// Arithmetic, not Date: Date returns NaN near the ends of its range, which made day validation pass by accident.
const daysIn = (y, m) => (m === 2 ? (isLeapYear(y) ? 29 : 28) : [4, 6, 9, 11].includes(m) ? 30 : 31);

/** Offset in minutes from "+05:30", "+0530" or "-08"; null when hours exceed 23 or minutes exceed 59. */
function parseOffset(text) {
  const digits = text.replace(':', '').slice(1);
  const hours = Number(digits.slice(0, 2));
  const minutes = Number(digits.slice(2, 4) || 0);
  if (hours > 23 || minutes > 59) return null;
  return (text.startsWith('-') ? -1 : 1) * (hours * 60 + minutes);
}

const OFFSET_ERROR = 'The UTC offset is not valid: hours must be 00 to 23 and minutes 00 to 59.';
const RANGE_ERROR = 'That instant is outside the range a date can represent (about ±275,000 years).';

function validateParts(y, mo, d, h, mi, s) {
  if (mo < 1 || mo > 12) return 'The month must be 01 to 12.';
  if (d < 1 || d > daysIn(y, mo)) return `Day ${d} does not exist in ${MONTHS[mo - 1]} ${y}.`;
  if (h > 23) return 'The hour must be 00 to 23.';
  if (mi > 59) return 'The minute must be 00 to 59.';
  if (s > 59) return 'The second must be 00 to 59 (leap seconds cannot be represented).';
  return null;
}

/**
 * Interpret user input as an instant.
 * @param {string} raw
 * @param {{unit?: 'auto'|'s'|'ms'|'us'|'ns', zone?: string, nowMs: number}} o
 * @returns {{ok:true, ms:number, kind:string, notes:string[]}|{ok:false, error:string}}
 */
export function parseInstant(raw, { unit = 'auto', zone = 'UTC', nowMs }) {
  const text = raw.trim();
  const notes = [];
  if (!text) return { ok: true, ms: nowMs, kind: 'the current time (input was empty)', notes };
  if (/^[+-]?\d+(?:\.\d+)?$/.test(text)) {
    const neg = text.startsWith('-');
    const [intPart, frac = ''] = text.replace(/^[+-]/, '').split('.');
    const digits = intPart.replace(/^0+(?=\d)/, '').length;
    let u = unit;
    if (u === 'auto') {
      u = digits <= 11 ? 's' : digits <= 14 ? 'ms' : digits <= 17 ? 'us' : 'ns';
      notes.push(`Detected as ${{ s: 'seconds', ms: 'milliseconds', us: 'microseconds', ns: 'nanoseconds' }[u]} from the ${digits} digit${digits === 1 ? '' : 's'}. Pick a unit to override.`);
    }
    if (digits > 20) return { ok: false, error: 'That number is too large to be a timestamp.' };
    const scale = { s: 1000n, ms: 1n, us: 0n, ns: 0n }[u];
    const value = BigInt(intPart);
    let ms;
    if (u === 's' || u === 'ms') {
      const fracMs = u === 's' ? BigInt(`${frac}000`.slice(0, 3)) : 0n;
      ms = value * scale + fracMs;
      if (u === 'ms' && frac) notes.push('The fractional part of a milliseconds value was dropped (the precision here is 1 ms).');
      if (u === 's' && frac.length > 3) notes.push('Fractional seconds beyond milliseconds were dropped.');
    } else {
      const div = u === 'us' ? 1000n : 1000000n;
      if (value % div !== 0n || frac) notes.push(`Sub-millisecond precision was dropped (the precision here is 1 ms).`);
      ms = value / div;
    }
    const n = Number(neg ? -ms : ms);
    if (Math.abs(n) > MAX_MS) return { ok: false, error: 'That instant is outside the range a date can represent (about ±275,000 years).' };
    return { ok: true, ms: n, kind: `Unix ${{ s: 'seconds', ms: 'milliseconds', us: 'microseconds', ns: 'nanoseconds' }[u]}`, notes };
  }
  const iso = ISO_RE.exec(text);
  if (iso) {
    const [, ys, mos, ds, hs, mis, ss, fr, zs] = iso;
    const y = Number(ys); const mo = Number(mos); const d = Number(ds);
    const h = Number(hs ?? 0); const mi = Number(mis ?? 0); const s = Number(ss ?? 0);
    const bad = validateParts(y, mo, d, h, mi, s);
    if (bad) return { ok: false, error: bad };
    const msPart = fr ? Number(`${fr}000`.slice(0, 3)) : 0;
    if (fr && fr.length > 3) notes.push('Fractional seconds beyond milliseconds were dropped.');
    let ms;
    if (zs) {
      const off = /^[Zz]$/.test(zs) ? 0 : parseOffset(zs);
      if (off === null) return { ok: false, error: OFFSET_ERROR };
      ms = utcMs(y, mo, d, h, mi, s, msPart) - off * 60000;
    } else if (hs === undefined) {
      // A date alone has no zone ambiguity worth guessing at: ISO 8601 date-only forms mean midnight UTC in JavaScript.
      ms = utcMs(y, mo, d);
      notes.push('A date without a time is read as 00:00 UTC.');
    } else {
      const z = zonedToUtc({ year: y, month: mo, day: d, hour: h, minute: mi, second: s, ms: msPart }, zone);
      ms = z.ms;
      notes.push(`No UTC offset was given, so the time is read as local time in ${zone}.`);
      if (z.gap) notes.push(`That local time does not exist in ${zone} (daylight-saving gap); it was moved forward.`);
      if (z.ambiguous) notes.push(`That local time occurs twice in ${zone} (daylight-saving overlap); the first occurrence was used.`);
    }
    if (!Number.isFinite(ms) || Math.abs(ms) > MAX_MS) return { ok: false, error: RANGE_ERROR };
    return { ok: true, ms, kind: 'ISO 8601', notes };
  }
  const rfc = RFC_RE.exec(text);
  if (rfc) {
    const [, wd, ds, mon, ys, hs, mis, ss, zs] = rfc;
    const mo = MONTHS.findIndex((m) => m.toLowerCase() === mon.toLowerCase()) + 1;
    if (!mo) return { ok: false, error: `"${mon}" is not a month name.` };
    let y = Number(ys);
    if (ys.length === 2) y += y < 50 ? 2000 : 1900; // RFC 2822 section 4.3
    else if (ys.length === 3) y += 1900;
    const bad = validateParts(y, mo, Number(ds), Number(hs), Number(mis), Number(ss ?? 0));
    if (bad) return { ok: false, error: bad };
    let off = 0;
    if (zs) {
      off = /^[+-]/.test(zs) ? parseOffset(zs) : RFC_ZONES[zs.toUpperCase()];
      if (off === null) return { ok: false, error: OFFSET_ERROR };
    } else notes.push('No time zone given, so UTC was assumed.');
    const ms = utcMs(y, mo, Number(ds), Number(hs), Number(mis), Number(ss ?? 0)) - off * 60000;
    if (!Number.isFinite(ms) || Math.abs(ms) > MAX_MS) return { ok: false, error: RANGE_ERROR };
    if (wd && DAYS[new Date(utcMs(y, mo, Number(ds))).getUTCDay()].toLowerCase() !== wd.toLowerCase()) notes.push(`The weekday "${wd}" does not match the date (it is a ${DAYS[new Date(utcMs(y, mo, Number(ds))).getUTCDay()]}).`);
    return { ok: true, ms, kind: 'RFC 2822', notes };
  }
  return { ok: false, error: 'Not recognised. Use a Unix timestamp (seconds, milliseconds, microseconds or nanoseconds), an ISO 8601 date such as 2024-03-10T12:30:00Z, or an RFC 2822 date such as Sun, 10 Mar 2024 12:30:00 GMT.' };
}
