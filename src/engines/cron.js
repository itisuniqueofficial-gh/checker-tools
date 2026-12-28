// A cron expression parser and scheduler for the standard 5-field format (minute hour day-of-month month day-of-week),
// optionally with a leading seconds field, plus the @hourly-style macros. Quartz extensions (L, W, #, ?) are not supported
// and are reported as such. Semantics follow Vixie cron, the reference implementation behind most crontabs.
import { civilInZone, utcMs, zonedToUtc } from './time.js';

const MONTH_NAMES = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
const DAY_NAMES = ['SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT'];
const MONTH_FULL = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const DAY_FULL = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

const FIELDS = {
  second: { label: 'Second', min: 0, max: 59 },
  minute: { label: 'Minute', min: 0, max: 59 },
  hour: { label: 'Hour', min: 0, max: 23 },
  dom: { label: 'Day of month', min: 1, max: 31 },
  month: { label: 'Month', min: 1, max: 12, names: MONTH_NAMES, nameBase: 1 },
  dow: { label: 'Day of week', min: 0, max: 7, names: DAY_NAMES, nameBase: 0 },
};

export const MACROS = {
  '@yearly': '0 0 1 1 *', '@annually': '0 0 1 1 *', '@monthly': '0 0 1 * *', '@weekly': '0 0 * * 0', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@hourly': '0 * * * *',
};

function parseValue(token, spec) {
  if (/^\d+$/.test(token)) return Number(token);
  if (spec.names) {
    const i = spec.names.indexOf(token.toUpperCase());
    if (i !== -1) return i + spec.nameBase;
  }
  return null;
}

/** Parse one field into a sorted array of values, or an error message. */
function parseField(raw, key) {
  const spec = FIELDS[key];
  if (raw === '') return { error: `${spec.label} field is empty.` };
  const values = new Set();
  for (const part of raw.split(',')) {
    if (part === '') return { error: `${spec.label} field "${raw}" has an empty item in its comma-separated list.` };
    const [range, stepText, extra] = part.split('/');
    if (/^(\?|L|L-\d+|LW|\d*L|\d+W|[\w]+#\d+)$/i.test(range) && parseValue(range, spec) === null) return { error: `"${range}" is a Quartz extension (? L W #), which standard cron does not support. Use plain numbers, ranges, lists and steps.` };
    if (extra !== undefined) return { error: `"${part}" has more than one "/".` };
    let step = 1;
    if (stepText !== undefined) {
      if (!/^\d+$/.test(stepText) || Number(stepText) < 1) return { error: `The step in "${part}" must be a whole number of at least 1.` };
      step = Number(stepText);
    }
    let lo; let hi;
    if (range === '*') { lo = spec.min; hi = key === 'dow' ? 6 : spec.max; }
    else if (range.includes('-')) {
      const [a, b, more] = range.split('-');
      if (more !== undefined || a === '' || b === '') return { error: `"${range}" is not a valid range.` };
      lo = parseValue(a, spec); hi = parseValue(b, spec);
      if (lo === null || hi === null) return { error: `"${lo === null ? a : b}" is not a valid ${spec.label.toLowerCase()} value.` };
      if (lo > hi) return { error: `The range "${range}" runs backwards (${lo} is greater than ${hi}). Cron does not wrap around; split it into two ranges such as "${lo}-${spec.max},${spec.min}-${hi}".` };
    } else {
      lo = parseValue(range, spec);
      if (lo === null) return { error: `"${range}" is not a valid ${spec.label.toLowerCase()} value${spec.names ? ` (use a number or a name such as ${spec.names[1]})` : ''}.` };
      hi = stepText !== undefined ? (key === 'dow' ? 6 : spec.max) : lo; // "5/15" means 5 through the maximum, every 15
    }
    if (lo < spec.min || hi > spec.max) return { error: `${spec.label} ${lo < spec.min ? lo : hi} is out of range (${spec.min}-${spec.max}).` };
    for (let v = lo; v <= hi; v += step) values.add(key === 'dow' && v === 7 ? 0 : v);
  }
  return { values: [...values].sort((a, b) => a - b) };
}

/**
 * @param {string} expression
 * @returns {{ok:true, reboot:boolean, macro:string|null, hasSeconds:boolean, fields:object[], domStar:boolean, dowStar:boolean, normalized:string}|{ok:false, error:string, field?:string}}
 */
export function parseCron(expression) {
  let text = expression.trim().replace(/\s+/g, ' ');
  if (!text) return { ok: false, error: 'The expression is empty.' };
  let macro = null;
  if (text.startsWith('@')) {
    const m = text.toLowerCase();
    if (m === '@reboot') return { ok: true, reboot: true, macro: '@reboot', hasSeconds: false, fields: [], domStar: true, dowStar: true, normalized: '@reboot' };
    if (!MACROS[m]) return { ok: false, error: `Unknown macro "${text}". Supported: @yearly, @annually, @monthly, @weekly, @daily, @midnight, @hourly, @reboot.` };
    macro = m;
    text = MACROS[m];
  }
  const parts = text.split(' ');
  if (parts.length !== 5 && parts.length !== 6) return { ok: false, error: `Expected 5 fields (minute hour day-of-month month day-of-week) or 6 with a leading seconds field, but found ${parts.length}.` };
  const hasSeconds = parts.length === 6;
  const keys = hasSeconds ? ['second', 'minute', 'hour', 'dom', 'month', 'dow'] : ['minute', 'hour', 'dom', 'month', 'dow'];
  const fields = [];
  for (let i = 0; i < keys.length; i++) {
    const r = parseField(parts[i], keys[i]);
    if (r.error) return { ok: false, error: r.error, field: keys[i] };
    fields.push({ key: keys[i], label: FIELDS[keys[i]].label, raw: parts[i], values: r.values, every: r.values.length === (keys[i] === 'dow' ? 7 : FIELDS[keys[i]].max - FIELDS[keys[i]].min + 1) });
  }
  const by = Object.fromEntries(fields.map((f) => [f.key, f]));
  if (!hasSeconds) fields.unshift({ key: 'second', label: 'Second', raw: '0', values: [0], every: false, implicit: true });
  // Vixie cron: a day field that starts with "*" is "unrestricted", which switches day matching from OR to AND.
  return { ok: true, reboot: false, macro, hasSeconds, fields, domStar: by.dom.raw.startsWith('*'), dowStar: by.dow.raw.startsWith('*'), normalized: parts.join(' ') };
}

const daysInMonth = (y, m) => new Date(utcMs(y, m + 1, 0)).getUTCDate();
const field = (c, key) => c.fields.find((f) => f.key === key);

function dayMatches(c, y, m, d) {
  const dom = field(c, 'dom').values.includes(d);
  const dow = field(c, 'dow').values.includes(new Date(utcMs(y, m, d)).getUTCDay());
  return !c.domStar && !c.dowStar ? dom || dow : dom && dow;
}

/** True when no date can ever match (for example 0 0 31 2 *). */
export function neverMatches(c) {
  if (c.reboot) return false;
  if (!c.domStar && c.dowStar === true) {
    const months = field(c, 'month').values;
    const doms = field(c, 'dom').values;
    return !months.some((m) => doms.some((d) => d <= (m === 2 ? 29 : [4, 6, 9, 11].includes(m) ? 30 : 31)));
  }
  return false;
}

/**
 * The UTC offset in seconds that applies to the whole wall-clock day starting at `wallMidnight`, or null when the zone
 * changes offset around that day (daylight-saving switch), in which case callers must convert each time individually.
 * Instants of that wall day lie within about 15 hours either side of it, so the offsets 16 hours before and 40 hours
 * after its midnight bracket it.
 */
function constantOffsetSeconds(zone, wallMidnight) {
  const before = civilInZone(zone, wallMidnight - 16 * 3600000).offsetSeconds;
  const after = civilInZone(zone, wallMidnight + 40 * 3600000).offsetSeconds;
  return before === after ? before : null;
}

/**
 * The next `count` run times strictly after `fromMs`, evaluated on the wall clock of `zone`.
 * DST: a wall-clock time that does not exist (spring-forward gap) is skipped; one that occurs twice (autumn overlap) runs once, at its first occurrence.
 * @returns {number[]} UTC milliseconds
 */
export function nextRuns(c, { fromMs, count = 10, zone = 'UTC', horizonYears = 30 }) {
  if (c.reboot || neverMatches(c)) return [];
  const out = [];
  const secs = field(c, 'second').values;
  const mins = field(c, 'minute').values;
  const hours = field(c, 'hour').values;
  const months = field(c, 'month').values;
  const start = civilInZone(zone, fromMs);
  // Begin one day early: around an offset change an instant after `fromMs` can fall on the previous wall-clock date.
  let y = start.year; let m = start.month; let d = start.day - 1;
  if (d < 1) { m--; if (m < 1) { m = 12; y--; } d = daysInMonth(y, m); }
  const endYear = start.year + horizonYears;
  let last = fromMs;
  while (out.length < count && y <= endYear) {
    if (months.includes(m) && dayMatches(c, y, m, d)) {
      const wallMidnight = utcMs(y, m, d);
      // Whole day with one UTC offset (no transition within reach, by far the usual case): convert with plain arithmetic.
      // Calling Intl for every candidate second made `* * * * * *` in a non-UTC zone freeze the page for seconds.
      const offset = zone === 'UTC' ? 0 : constantOffsetSeconds(zone, wallMidnight);
      for (const h of hours) for (const mi of mins) for (const s of secs) {
        let ms;
        if (offset !== null) ms = wallMidnight + ((h * 60 + mi) * 60 + s) * 1000 - offset * 1000;
        else {
          const z = zonedToUtc({ year: y, month: m, day: d, hour: h, minute: mi, second: s }, zone);
          if (z.gap) continue;
          ms = z.ms;
        }
        if (ms > last) { out.push(ms); last = ms; if (out.length >= count) return out; }
      }
    }
    d++;
    if (d > daysInMonth(y, m)) { d = 1; m++; if (m > 12) { m = 1; y++; } }
  }
  return out;
}

// ---------- plain-language description ----------
const ordinal = (n) => `${n}${[11, 12, 13].includes(n % 100) ? 'th' : { 1: 'st', 2: 'nd', 3: 'rd' }[n % 10] ?? 'th'}`;
const list = (items) => (items.length <= 2 ? items.join(' and ') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`);
const NOUN = { second: 'second', minute: 'minute', hour: 'hour', dom: 'day of the month', month: 'month', dow: 'day of the week' };

/** Meaning of one field in words (used in the per-field table and the summary). */
export function describeField(f) {
  if (f.implicit) return 'at second 0 (no seconds field was given)';
  const name = (v) => (f.key === 'month' ? MONTH_FULL[v - 1] : f.key === 'dow' ? DAY_FULL[v] : f.key === 'dom' ? ordinal(v) : String(v));
  const noun = NOUN[f.key];
  if (f.raw === '*') return `every ${noun}`;
  const step = /^\*\/(\d+)$/.exec(f.raw);
  if (step) return Number(step[1]) === 1 ? `every ${noun}` : `every ${ordinal(Number(step[1]))} ${noun}`;
  const v = f.values;
  const contiguous = v.length > 2 && v.every((x, i) => i === 0 || x === v[i - 1] + 1);
  if (contiguous && !f.raw.includes(',') && !f.raw.includes('/')) return `every ${noun} from ${name(v[0])} through ${name(v[v.length - 1])}`;
  if (f.key === 'dom') return `the ${list(v.map(name))}`;
  if (f.key === 'month' || f.key === 'dow') return list(v.map(name));
  return `${noun}${v.length === 1 ? '' : 's'} ${list(v.map(name))}`;
}

const two = (n) => String(n).padStart(2, '0');
const upper = (s) => s.charAt(0).toUpperCase() + s.slice(1);

/** One sentence summary. Best effort: the per-field table is the authoritative explanation. */
export function describeCron(c) {
  if (c.reboot) return 'Once, when the system starts (@reboot). It has no schedule, so there are no run times.';
  const secs = field(c, 'second'); const mins = field(c, 'minute'); const hrs = field(c, 'hour');
  const dom = field(c, 'dom'); const mon = field(c, 'month'); const dow = field(c, 'dow');
  const single = (f) => f.values.length === 1 && !f.raw.includes('/') && f.raw !== '*';
  let when;
  if (single(mins) && single(hrs) && (secs.values.length === 1)) when = `at ${two(hrs.values[0])}:${two(mins.values[0])}${secs.values[0] ? `:${two(secs.values[0])}` : ''}`;
  else {
    const bits = [];
    if (c.hasSeconds) bits.push(describeField(secs));
    if (!(c.hasSeconds && secs.raw === '*' && mins.raw === '*')) bits.push(describeField(mins));
    when = bits.join(', ');
    if (hrs.raw !== '*') when += ` past ${describeField(hrs)}`;
    else if (mins.raw !== '*' && !/^\*\//.test(mins.raw)) when += ' of every hour';
    if (/^(at|every) /.test(when) === false) when = `at ${when}`;
  }
  const parts = [when];
  if (!c.domStar && !c.dowStar) parts.push(`on ${describeField(dom)} or on ${describeField(dow)}`);
  else if (!c.domStar) parts.push(`on ${describeField(dom)}`);
  else if (!c.dowStar) parts.push(`on ${describeField(dow)}`);
  else if (dom.raw !== '*') parts.push(`on ${describeField(dom)}`);
  else if (dow.raw !== '*') parts.push(`on ${describeField(dow)}`);
  if (mon.raw !== '*') parts.push(`in ${describeField(mon)}`);
  return `${upper(parts.join(' '))}.`;
}
