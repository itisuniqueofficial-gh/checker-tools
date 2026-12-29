// Regression tests for the browser-only tool audit. Expected values come from independent references: JSON.parse,
// String.prototype.replace, Date/Intl, node:crypto, Python's expat XML parser (verdict table below) and BigInt.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { runRegex, MAX_STRING } from '../../../src/engines/regex-run.js';
import runRegexTool, { workerRunner } from '../../../src/client-tools/regex-tester.js';
import { validateFields } from '../../../src/core/field-validation.js';
import { toolById } from '../../../src/core/tools.js';
import { checkHtml } from '../../../src/engines/html-check.js';
import runHtml from '../../../src/client-tools/html-validator.js';
import runTime from '../../../src/client-tools/timestamp-converter.js';
import { parseInstant, zonedToUtc, civilInZone } from '../../../src/engines/time.js';
import runCss from '../../../src/client-tools/css-validator.js';
import { parseXml } from '../../../src/engines/xml.js';
import runXml from '../../../src/client-tools/xml-validator.js';
import runYaml from '../../../src/client-tools/yaml-validator.js';
import { parseCron, nextRuns } from '../../../src/engines/cron.js';
import runCron from '../../../src/client-tools/cron-parser.js';
import runEntities from '../../../src/client-tools/html-entities.js';
import runHash from '../../../src/client-tools/hash-generator.js';
import runJs from '../../../src/client-tools/js-validator.js';
import { decodeJwt } from '../../../src/engines/jwt.js';
import { base64ToBytes } from '../../../src/engines/base64.js';
import runUrl from '../../../src/client-tools/url-encoder.js';
import runJson from '../../../src/client-tools/json-validator.js';
import { parseJson } from '../../../src/engines/json-check.js';
import { lineExcerpt } from '../../../src/engines/source-pos.js';

const TOOLS_BY_ID = new Proxy({}, { get: (_, id) => toolById(id) });
const kv = (r, title) => Object.fromEntries(r.sections.find((s) => s.title === title).rows.map(([k, v]) => [k, v && typeof v === 'object' ? v.text : v]));
const timed = async (fn) => { const t = Date.now(); const value = await fn(); return { ms: Date.now() - t, value }; };
const inline = (payload) => Promise.resolve({ ok: true, result: runRegex(payload) });

// ---------- regex-tester ----------

test('regex: the replacement preview equals String.replace, including $ patterns', () => {
  const cases = [
    ['(\\d+)-(\\d+)', 'g', 'a 12-34 b 5-6 c', '$2/$1 [$&] $$ $0 $9 $10'],
    ['(?<y>\\d{4})-(?<m>\\d{2})', 'g', 'on 2024-03 and 1999-12.', '$<m>.$<y> $<nope>|'],
    ['b', 'g', 'abcabc', "<$`|$'>"],
    ['x*', 'g', 'abc', '-'],
    ['a', '', 'aaa', 'b'],
    ['(a)|(b)', 'gi', 'aBAb', '[$1$2]'],
    ['a', 'y', 'aab', 'X'],
  ];
  for (const [pattern, flags, text, replacement] of cases) {
    const r = runRegex({ pattern, flags, text, replacement });
    assert.equal(r.replaced, text.replace(new RegExp(pattern, flags), replacement), `${pattern}/${flags} ${replacement}`);
    assert.equal(r.replacedTruncated, false);
  }
});

test('regex: replacement preview, group strings and match text are capped with a truncated flag', () => {
  // Before the fix this built a string of 200 million characters.
  const text = 'x'.repeat(200000);
  const r = runRegex({ pattern: '', flags: 'g', text, replacement: 'y'.repeat(1000) });
  assert.ok(r.replaced.length <= 1_000_000, `preview length ${r.replaced.length}`);
  assert.equal(r.replacedTruncated, true);
  assert.equal(r.truncated, true);

  const long = runRegex({ pattern: '(x+)', flags: '', text });
  assert.equal(long.matches[0].match.length, MAX_STRING);
  assert.equal(long.matches[0].length, 200000);
  assert.equal(long.matches[0].groups[0].value.length, MAX_STRING);
  assert.equal(long.matches[0].groups[0].length, 200000);

  // The amplified replacement that aborted V8 outright: every $` and $' copies the text.
  const amplified = runRegex({ pattern: '', flags: 'g', text, replacement: "$`$'$&".repeat(150) });
  assert.ok(amplified.replaced.length <= 1_000_000);
  assert.equal(amplified.replacedTruncated, true);
});

test('regex: the total text returned for many groups is bounded', () => {
  // 20 groups of 300 characters: each match lists 300 + 20 * 300 = 6,300 characters, so 1,000 matches would be 6.3 MB.
  // The size budget (1,000,000) is checked before each match, so listing stops after the 159th (159 * 6,300 = 1,001,700).
  const pattern = '(a{300})'.repeat(20);
  const r = runRegex({ pattern, flags: 'g', text: 'a'.repeat(6000 * 300) });
  assert.equal(r.truncated, true);
  assert.equal(r.truncatedBy, 'size');
  assert.equal(r.matches.length, 159);
  const small = runRegex({ pattern: '(a)', flags: 'g', text: 'aaa' });
  assert.equal(small.truncated, false);
  assert.equal(small.truncatedBy, null);
});

test('regex: the tool reports truncation honestly', async () => {
  const text = 'x'.repeat(200000);
  const r = await runRegexTool({ pattern: '', flags: 'g', text, replacement: 'y'.repeat(1000) }, { runner: inline });
  assert.ok(r.findings.some((f) => /replacement preview is truncated/i.test(f.title)));
  assert.ok(r.sections.some((s) => /Replacement preview \(truncated\)/.test(s.title)));
  const one = await runRegexTool({ pattern: 'x+', flags: '', text }, { runner: inline });
  assert.match(one.sections[0].rows[0].match, /^"x{300}"… \(200,000 characters, shown cut at 300\)$/);
});

test('regex: empty flags mean no flags and the field starts as g', async () => {
  const tool = TOOLS_BY_ID['regex-tester'];
  const flags = tool.fields.find((f) => f.name === 'flags');
  assert.deepEqual(flags.defaults, ['g'], 'the visible starting value is still g');
  assert.equal(flags.default, undefined, 'but no default is forced when the field is cleared');
  const parsed = validateFields(tool.fields, (name) => ({ pattern: 'a', flags: '', text: 'aaa' })[name]);
  assert.equal(parsed.ok, true);
  assert.equal('flags' in parsed.values, false);
  const r = await runRegexTool(parsed.values, { runner: inline });
  assert.equal(r.headline, '1 match found.');
  const withG = await runRegexTool({ ...parsed.values, flags: 'g' }, { runner: inline });
  assert.equal(withG.headline, '3 matches found.');
});

test('regex: group names include Unicode names and ignore escaped text', () => {
  assert.deepEqual(runRegex({ pattern: '(?<名前>x)|(?<b>y)', flags: '', text: 'z' }).groupNames, ['名前', 'b']);
  assert.deepEqual(runRegex({ pattern: '\\(\\?<fake>x', flags: '', text: 'z' }).groupNames, []);
});

test('regex: the timeout starts when the worker is ready, not when it is created', async () => {
  const sent = [];
  class SlowStartWorker {
    constructor() { setTimeout(() => this.onmessage({ data: { ready: true } }), 150); }
    postMessage(p) { sent.push(p); setTimeout(() => this.onmessage({ data: { ok: true, result: 'done' } }), 20); }
    terminate() {}
  }
  // The limit (100 ms) is shorter than the start-up (150 ms); counting start-up would report a timeout.
  const res = await workerRunner({ pattern: 'a' }, { timeoutMs: 100 }, SlowStartWorker);
  assert.deepEqual(res, { ok: true, result: 'done' });
  assert.equal(sent.length, 1);

  class HangingWorker {
    constructor() { setTimeout(() => this.onmessage({ data: { ready: true } }), 10); }
    postMessage() {}
    terminate() {}
  }
  assert.deepEqual(await workerRunner({}, { timeoutMs: 60 }, HangingWorker), { timedOut: true });
});

test('regex: error text does not repeat the "Invalid regular expression" prefix', async () => {
  const r = await runRegexTool({ pattern: '(a', flags: 'g', text: '' }, { runner: inline });
  assert.equal((r.headline.match(/Invalid regular expression/g) || []).length, 1);
});

// ---------- html-validator ----------

test('html: deep nesting and many issues run in bounded time', async () => {
  const deep = await timed(() => checkHtml('<div>'.repeat(60000)));
  assert.ok(deep.ms < 2000, `60,000 nested divs took ${deep.ms} ms`);
  assert.equal(deep.value.issues.length, 60000);
  const lt = await timed(() => runHtml({ html: '<'.repeat(500000) }));
  assert.ok(lt.ms < 2000, `500,000 "<" took ${lt.ms} ms`);
  assert.equal(lt.value.headline, '0 errors and 500000 warnings found in 0 elements.');
  const lines = await timed(() => runHtml({ html: '<p\n'.repeat(100000) }));
  assert.ok(lines.ms < 2000, `many lines took ${lines.ms} ms`);
});

test('html: nesting rules still work with the stack counters', () => {
  const msgs = (html) => checkHtml(html).issues.map((i) => `${i.rule}@${i.line}:${i.column}`);
  assert.deepEqual(msgs('<a href=x><b><a href=y>z</a></b></a>'), ['nested-interactive@1:14']);
  assert.deepEqual(msgs('<form><div><form></form></div></form>'), ['nested-form@1:12']);
  assert.deepEqual(msgs('<div></span></div>'), ['stray-end-tag@1:6']);
});

test('html: unclosed SVG and MathML elements are reported', () => {
  assert.deepEqual(checkHtml('<svg><g></svg>').issues.map((i) => [i.rule, i.message, i.column]), [['unclosed-element', '<g> is not closed before </svg>.', 6]]);
  assert.deepEqual(checkHtml('<svg><g>').issues.map((i) => [i.rule, i.column]), [['unclosed-element', 1], ['unclosed-element', 6]]);
  assert.deepEqual(checkHtml('<svg><path d="M0"/></svg>').issues, []);
  assert.equal(checkHtml('<math><mi>x</mi></math>').issues.length, 0);
});

test('html: an unclosed script, style or title is reported once', () => {
  for (const tag of ['script', 'style', 'title']) {
    const issues = checkHtml(`<div><${tag}>x`).issues.filter((i) => i.rule === 'unclosed-element' && i.message.includes(`<${tag}>`));
    assert.equal(issues.length, 1, tag);
  }
});

test('html: text next to elements in a fragment is not "outside the root"', () => {
  assert.deepEqual(checkHtml('Hello <b>x</b>').issues, []);
  const doc = checkHtml('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title></head><body></body></html>\nstray');
  assert.deepEqual(doc.issues.map((i) => [i.rule, i.line, i.column]), [['text-outside-root', 2, 1]]);
});

// ---------- timestamp-converter ----------

test('time: years at or before 0 read the BC era correctly', () => {
  const ms = -62198755200 * 1000; // one year before year 0, year -1 in ISO 8601
  assert.equal(new Date(ms).toISOString(), '-000001-01-01T00:00:00.000Z');
  const c = civilInZone('UTC', ms);
  assert.deepEqual([c.year, c.month, c.day, c.offsetMinutes, c.weekday], [-1, 1, 1, 0, new Date(ms).getUTCDay()]);
  const r = runTime({ input: '-62198755200', zone: 'UTC' }, { now: 0, localZone: 'UTC' });
  assert.equal(kv(r, 'Converted')['UTC (ISO 8601)'], '-000001-01-01T00:00:00.000Z');
  assert.equal(kv(r, 'Calendar (UTC)')['UTC offset'], '+00:00');
  // A Friday 1 January belongs to the last ISO week of the previous year (as 2021-01-01 is in 2020-W53).
  assert.equal(kv(r, 'Calendar (UTC)')['ISO week'], '-2-W53');
  assert.equal(kv(r, 'Calendar (UTC)').Weekday, 'Friday');
  const z = zonedToUtc({ year: 0, month: 6, day: 15, hour: 12 }, 'UTC');
  assert.equal(new Date(z.ms).toISOString(), '0000-06-15T12:00:00.000Z');
  const ny = zonedToUtc({ year: 0, month: 6, day: 15, hour: 12 }, 'America/New_York');
  assert.equal(new Date(ny.ms).toISOString(), '0000-06-15T16:56:02.000Z');
});

test('time: out-of-range dates fail honestly instead of throwing', () => {
  for (const input of ['+275760-09-13T00:00:01Z', '+275760-09-14T00:00:00Z', '-271821-04-19T23:59:59Z', '+275761-01-01T00:00:00Z']) {
    const r = runTime({ input, zone: 'UTC' }, { now: 0 });
    assert.equal(r.status, 'fail', input);
    assert.match(r.headline, /outside the range/, input);
  }
  assert.equal(runTime({ input: '+275760-09-13T00:00:00Z', zone: 'UTC' }, { now: 0 }).status, 'info');
});

test('time: invalid UTC offsets are rejected', () => {
  for (const input of ['2024-01-01T00:00:00+99:99', '2024-01-01T00:00:00+24:00', '2024-01-01T00:00:00+00:60', '2024-01-01T00:00:00-99', 'Mon, 01 Jan 2024 00:00:00 +9999']) {
    const r = parseInstant(input, { nowMs: 0 });
    assert.equal(r.ok, false, input);
    assert.match(r.error, /UTC offset is not valid/, input);
  }
  assert.equal(parseInstant('2024-01-01T00:00:00+23:59', { nowMs: 0 }).ms, Date.UTC(2024, 0, 1) - (23 * 60 + 59) * 60000);
  assert.equal(parseInstant('2024-01-01T00:00:00-0530', { nowMs: 0 }).ms, Date.UTC(2024, 0, 1) + 330 * 60000);
});

test('time: offsets keep their seconds before standard time (1850 New York, -4:56:02)', () => {
  const r = zonedToUtc({ year: 1850, month: 6, day: 15, hour: 12 }, 'America/New_York');
  assert.equal(new Date(r.ms).toISOString(), '1850-06-15T16:56:02.000Z');
  assert.equal(civilInZone('America/New_York', r.ms).hour, 12);
  assert.equal(civilInZone('America/New_York', r.ms).second, 0);
  const view = runTime({ input: '1850-06-15T12:00:00', zone: 'America/New_York' }, { now: 0, localZone: 'UTC' });
  assert.equal(kv(view, 'Calendar (America/New_York)')['UTC offset'], '-04:56:02');
});

test('time: the catalog states how the unit is detected', () => {
  const limits = TOOLS_BY_ID['timestamp-converter'].limits.join(' ');
  assert.match(limits, /up to 11 digits are seconds, 12 to 14 milliseconds/);
  assert.equal(parseInstant('253402300799', { nowMs: 0 }).ms, 253402300799, 'a 12-digit value is milliseconds, as documented');
});

// ---------- css-validator ----------

test('css: env() and var() declarations are not value-checked, so they get no false error', async () => {
  for (const css of ['a{padding:env(safe-area-inset-top)}', 'a{margin-top:env(a,20px)}', 'a{color:env(x)}', 'a{padding-bottom:calc(env(safe-area-inset-bottom) + 4px)}']) {
    const r = await runCss({ css });
    assert.equal(r.status, 'pass', css);
  }
  assert.equal((await runCss({ css: 'a{color:reddd}' })).status, 'fail');
});

test('css: @page margin and margin boxes are accepted, !imprtant is not', async () => {
  assert.equal((await runCss({ css: '@page { margin: 1in; size: A4; @top-center { content: "x" } }' })).status, 'pass');
  const r = await runCss({ css: 'a {\n  color: red !imprtant;\n}' });
  assert.equal(r.status, 'fail');
  assert.match(r.findings[0].title, /^Line 2, column 3: Invalid "!imprtant"/);
  assert.equal((await runCss({ css: 'a{color:red !IMPORTANT}' })).status, 'pass');
});

test('css: CSS Nesting the parser cannot read is reported with an explanation, and the limits say so', async () => {
  const r = await runCss({ css: 'a { .b & { color: red } }' });
  assert.equal(r.status, 'fail');
  assert.match(r.findings[0].remediation, /CSS Nesting/);
  assert.match(TOOLS_BY_ID['css-validator'].limits.join(' '), /CSS Nesting is only partly supported/);
  assert.equal((await runCss({ css: 'a { color: red; &:hover { color: blue } }' })).status, 'pass');
});

test('css: finding generation is linear (many problems finish quickly)', async () => {
  const bad = await timed(() => runCss({ css: 'a{'.repeat(200000) }));
  assert.ok(bad.ms < 2500, `200,000 unclosed braces took ${bad.ms} ms`);
  assert.equal(bad.value.findings.length, 100);
});

// ---------- xml-validator ----------

// [document, does expat accept it]. The verdicts were produced by Python's xml.parsers.expat.
const EXPAT = [
  ["<\u540d\u524d>x</\u540d\u524d>", true],
  ["<caf\u00e9 a=\"1\"/>", true],
  ["<a x=\"a&b\"/>", false],
  ["<a x=\"&foo;\"/>", false],
  ["<a x=\"1\"y=\"2\"/>", false],
  ["<a>&#0;</a>", false],
  ["<a>&#xD800;</a>", false],
  ["<a>&#x110000;</a>", false],
  ["<a>&#xFFFE;</a>", false],
  ["<a>\u0001</a>", false],
  ["<a>\u0000</a>", false],
  ["<a>]]></a>", false],
  ["<a><!-- a -- b --></a>", false],
  ["<a><!-- a ---></a>", false],
  ["\n<?xml version=\"1.0\"?><a/>", false],
  ["<?xml?><a/>", false],
  ["<?xml encoding=\"UTF-8\"?><a/>", false],
  ["<?xml version=\"1.0\" standalone=\"maybe\"?><a/>", false],
  ["<![CDATA[x]]><a/>", false],
  ["<a/><!DOCTYPE a>", false],
  ["<!FOO><a/>", false],
  ["<a><?xml x?></a>", false],
  ["<? x?><a/>", false],
  ["<a\u00a0x=\"1\"/>", false],
  ["<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>ok &amp; &#x41; &#65;</a>", true],
  ["<a><![CDATA[ ]] > ]]></a>", true],
  ["<!DOCTYPE a><a/>", true],
  ["<a><!DOCTYPE a></a>", false],
  ["<?xml-stylesheet href=\"a\"?><a/>", true],
  ["<a x=\"1\" y='2'/>", true],
  ["<a\tx=\"1\"\n/>", true],
  ["<a b=\"x]]>\"/>", true],
  ["<1a/>", false],
  ["<a:b xmlns:a=\"u\"/>", true],
  ["  <a/>  ", true],
  ["<a/>text", false],
  ["\ufeff<?xml version=\"1.0\"?><a/>", true],
  ["<a>\ud83d\ude00</a>", true],
  ["<a>\ud83d</a>", false],
  ["<a>\uffff</a>", false],
  ["<a x=\"\u0001\"/>", false],
];

test('xml: well-formedness verdicts match expat', () => {
  for (const [doc, ok] of EXPAT) assert.equal(parseXml(doc).ok, ok, JSON.stringify(doc));
});

test('xml: error messages and positions for the newly enforced rules', () => {
  const at = (doc) => { const e = parseXml(doc).error; return `${e.line}:${e.column} ${e.message}`; };
  assert.equal(at('<a x="a&b"/>'), '1:8 A "&" must be written as &amp; (or be part of a valid entity).');
  assert.equal(at('<a x="1"y="2"/>'), '1:9 Attributes must be separated by whitespace.');
  assert.match(at('\n<?xml version="1.0"?><a/>'), /^2:1 The XML declaration is only allowed at the very start/);
  assert.match(at('<a>\u0001</a>'), /^1:4 Illegal character U\+0001/);
  assert.match(at('<a>]]></a>'), /^1:4 The sequence "\]\]>" is not allowed in text/);
  assert.match(at('<a><!-- a -- b --></a>'), /^1:11 A comment must not contain "--"/);
  assert.match(at('<![CDATA[x]]><a/>'), /^1:1 A CDATA section is only allowed inside an element/);
  assert.match(at('<a/><!DOCTYPE a>'), /^1:5 A DOCTYPE declaration is only allowed once, before the root element/);
  assert.equal(parseXml('<名前 属性="1">x</名前>').root.name, '名前');
});

test('xml: a UTF-8 BOM is still accepted (sitemaps are saved with one), and sitemap parsing is unaffected', () => {
  assert.equal(parseXml('\ufeff<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>https://example.com/?a=1&amp;b=2</loc></url></urlset>').ok, true);
  const r = runXml({ xml: '\ufeff<a/>' });
  assert.equal(r.status, 'warn');
});

test('xml: the depth limit is enforced and documented', () => {
  assert.equal(parseXml('<a>'.repeat(256) + '</a>'.repeat(256)).ok, true);
  const deep = parseXml('<a>'.repeat(257) + '</a>'.repeat(257));
  assert.equal(deep.ok, false);
  assert.match(deep.error.message, /nested more than 256 levels/);
  assert.match(TOOLS_BY_ID['xml-validator'].limits.join(' '), /more than 256 levels/);
});

// ---------- yaml-validator ----------

test('yaml: large integers keep every digit in the JSON conversion', async () => {
  const r = await runYaml({ yaml: 'a: 12345678901234567890\nb: -9007199254740993\nc: 0x1FFFFFFFFFFFFFFFFF\nd: 9007199254740991\ne: 2.5' });
  const json = r.sections.find((s) => s.title === 'Converted to JSON').text;
  assert.ok(json.includes(`"a": ${BigInt('12345678901234567890')}`));
  assert.ok(json.includes('"b": -9007199254740993'));
  assert.ok(json.includes('"d": 9007199254740991'));
  assert.ok(json.includes('"e": 2.5'));
  assert.ok(r.notes.some((n) => /written in full, with every digit/.test(n)), 'the conversion says what it did');
  assert.equal(JSON.stringify(JSON.parse(json).d), '9007199254740991');
});

test('yaml: hints for YAML 1.1 tags, complex keys and the depth limit are accurate', async () => {
  const hint = async (yaml) => (await runYaml({ yaml })).findings[0].remediation;
  for (const yaml of ['a: !!binary aGVsbG8=', 'a: !!set {x: ~}', 'a: !!omap [ {x: 1} ]']) assert.match(await hint(yaml), /YAML 1\.1 types\..*not part of the core schema/);
  assert.match(await hint('? [a, b]\n: v'), /key that is itself a list or mapping/);
  assert.match(await hint('['.repeat(101)), /more than 100 levels/);
  assert.match(await hint('a: !!js/function "x"'), /Language-specific tags/);
  const limits = TOOLS_BY_ID['yaml-validator'].limits.join(' ');
  assert.match(limits, /more than 100 levels/);
  assert.match(limits, /Merge keys/);
});

// ---------- cron-parser ----------

test('cron: every-second schedules in a non-UTC zone are fast and exact', async () => {
  const fromMs = Date.UTC(2024, 0, 31, 10, 20, 30);
  const c = parseCron('* * * * * *');
  const { ms, value } = await timed(() => nextRuns(c, { fromMs, count: 50, zone: 'America/New_York' }));
  assert.ok(ms < 500, `took ${ms} ms`);
  assert.deepEqual(value, Array.from({ length: 50 }, (_, i) => fromMs + (i + 1) * 1000));
  assert.deepEqual(nextRuns(c, { fromMs, count: 3, zone: 'Asia/Kolkata' }), [fromMs + 1000, fromMs + 2000, fromMs + 3000]);
});

test('cron: DST days still use per-time conversion', () => {
  const fromMs = Date.UTC(2024, 2, 9, 12);
  const gap = nextRuns(parseCron('30 2 * * *'), { fromMs, count: 2, zone: 'America/New_York' });
  assert.deepEqual(gap.map((t) => new Date(t).toISOString()), ['2024-03-11T06:30:00.000Z', '2024-03-12T06:30:00.000Z'], '02:30 does not exist on 2024-03-10');
  const overlap = nextRuns(parseCron('30 1 * * *'), { fromMs: Date.UTC(2024, 10, 2, 12), count: 2, zone: 'America/New_York' });
  assert.deepEqual(overlap.map((t) => new Date(t).toISOString()), ['2024-11-03T05:30:00.000Z', '2024-11-04T06:30:00.000Z'], 'the repeated 01:30 runs once, at its first occurrence');
});

test('cron: impossible schedules end at once with a "never runs" message', async () => {
  for (const expression of ['0 0 30 2 *', '0 0 31 4 *', '0 0 31 2,4,6,9,11 *']) {
    const { ms, value } = await timed(() => runCron({ expression, count: 5, zone: 'America/New_York' }, { now: Date.UTC(2024, 0, 1) }));
    assert.ok(ms < 200, `${expression} took ${ms} ms`);
    assert.equal(value.headline, 'Valid syntax, but the expression never runs.');
    assert.ok(value.findings.some((f) => f.title === 'This expression never matches a real date'));
  }
});

// ---------- html-entities ----------

test('entities: an unpaired surrogate on encode is replaced and reported, not thrown', () => {
  for (const scope of ['markup', 'non-ascii', 'all']) {
    const r = runEntities({ text: 'a\ud83d b', mode: 'encode', scope, numeric: 'decimal' });
    assert.equal(r.status, 'warn', scope);
    assert.match(r.findings[0].title, /^1 unpaired surrogate replaced with U\+FFFD$/);
  }
  const all = runEntities({ text: 'a\ud83d b\ude00', mode: 'encode', scope: 'all', numeric: 'decimal' });
  assert.equal(all.sections[0].text, 'a&#65533; b&#65533;');
  assert.equal(runEntities({ text: 'a😀', mode: 'encode', scope: 'all', numeric: 'decimal' }).sections[0].text, 'a&#128512;');
  assert.equal(runEntities({ text: 'a😀', mode: 'encode', scope: 'all', numeric: 'decimal' }).status, 'pass');
});

// ---------- hash-generator ----------

test('hash: without WebCrypto MD5 is computed and the rest is reported as unavailable', async () => {
  const r = await runHash({ text: 'abc', expected: '900150983cd24fb0d6963f7d28e17f72' }, { subtle: undefined });
  assert.equal(r.sections[0].rows.length, 1);
  assert.deepEqual(r.sections[0].rows[0], ['MD5', createHash('md5').update('abc').digest('hex'), 'mono']);
  assert.deepEqual(r.unavailable.map((u) => u.what), ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']);
  assert.match(r.unavailable[0].reason, /secure context/);
  assert.equal(r.headline, 'Hash matches.');
  const miss = await runHash({ text: 'abc', expected: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' }, { subtle: undefined });
  assert.equal(miss.headline, 'Could not compare: some hashes are unavailable.', 'never "does not match" for a hash that was not computed');
  const normal = await runHash({ text: 'abc' });
  assert.equal(kv(normal, 'Hex digests').SHA256 ?? kv(normal, 'Hex digests')['SHA-256'], createHash('sha256').update('abc').digest('hex'));
});

// ---------- js-validator ----------

test('js: the top-level await hint fires, a stack overflow is labelled a parser limit, U+2028 lines agree', async () => {
  const aw = await runJs({ code: 'await x;', sourceType: 'script' });
  assert.match(aw.findings[0].remediation, /Top-level await is only valid in modules/);
  const deep = await runJs({ code: `${'('.repeat(5000)}${')'.repeat(5000)}` });
  assert.match(deep.headline, /^Parser limit: The parser ran out of stack space/);
  const ls = await runJs({ code: 'a\u2028b b\nc' });
  assert.match(ls.headline, /\(line 2, column 3\)/);
  assert.equal(ls.findings[0].evidence, 'b b');
  const note = await runJs({ code: 'a\u2028debugger;' });
  assert.match(note.findings[0].title, /^Line 2, column 1: debugger statement$/);
  assert.equal(note.findings[0].evidence, 'debugger;');
});

// ---------- jwt-decoder ----------

test('jwt: five parts are a JWE only when the header decodes', () => {
  const r = decodeJwt('a.b.c.d.e');
  assert.equal(r.ok, false);
  assert.match(r.error, /^This has five dot-separated parts, as an encrypted token \(JWE\) would, but the header cannot be read/);
  const header = Buffer.from('{"alg":"dir","enc":"A128GCM"}').toString('base64url');
  const jwe = decodeJwt(`${header}.a.b.c.d`);
  assert.equal(jwe.ok, true);
  assert.equal(jwe.encrypted, true);
  assert.deepEqual(jwe.header, { alg: 'dir', enc: 'A128GCM' });
  assert.equal(decodeJwt(`${Buffer.from('[1]').toString('base64url')}.a.b.c.d`).ok, false);
});

test('jwt: the key hint and limits document the trailing-newline handling', () => {
  const tool = TOOLS_BY_ID['jwt-decoder'];
  assert.match(tool.fields.find((f) => f.name === 'key').hint, /Line breaks at the end of the key are ignored/);
  assert.match(tool.limits.join(' '), /secret that ends in a newline cannot be verified/);
});

// ---------- url-encoder ----------

test('url: the first bad escape is reported, whichever kind it is', () => {
  const text = '%E2%9C bad then %';
  assert.throws(() => decodeURIComponent(text), URIError);
  const r = runUrl({ text, operation: 'decodeURIComponent' });
  assert.equal(r.status, 'fail');
  assert.match(r.headline, /not a valid UTF-8 byte sequence/);
  assert.match(r.findings[0].evidence, /^Line 1, column 1:/);
  const lone = runUrl({ text: 'ok % %E2%9C', operation: 'decodeURIComponent' });
  assert.match(lone.headline, /followed by two hexadecimal digits/);
  assert.match(lone.findings[0].evidence, /^Line 1, column 4:/);
});

test('url: no invented default port for schemes without one', () => {
  const port = (text) => kv(runUrl({ text, operation: 'encodeURI' }), 'URL parts').Port ?? '';
  assert.equal(port('javascript:alert(1)'), '');
  assert.equal(port('mailto:a@b.example'), '');
  assert.equal(port('ssh://host.example/x'), '');
  assert.equal(port('https://host.example/x'), '(default for https)');
  assert.equal(port('https://host.example:8443/x'), '8443');
});

// ---------- json-validator ----------

test('json: the depth limit is exactly 512 levels', () => {
  const nest = (n) => '['.repeat(n) + ']'.repeat(n);
  assert.equal(parseJson(nest(512)).ok, true);
  const r = parseJson(nest(513));
  assert.equal(r.ok, false);
  assert.equal(r.error.message, 'Nesting is deeper than 512 levels.');
  assert.equal(r.error.column, 513);
  assert.doesNotThrow(() => JSON.parse(nest(512)));
});

test('json: duplicate-key findings are capped and invisible characters are shown as code points', () => {
  const json = `{${Array.from({ length: 5000 }, () => '"k":1').join(',')}}`;
  const r = runJson({ json });
  assert.equal(r.findings.length, 101);
  assert.equal(r.findings[100].title, '4,899 more duplicate keys not listed');
  assert.equal(parseJson('\u2028').error.message, 'Unexpected character U+2028.');
  assert.equal(parseJson('@').error.message, 'Unexpected character "@".');
  assert.equal(parseJson('😀').error.message, 'Unexpected character "😀".');
});

// ---------- cosmetics ----------

test('base64 and jwt errors show whole characters and correct grammar', () => {
  assert.equal(base64ToBytes('Zm9😀').error, '"😀" is not a Base64 character.');
  assert.equal(decodeJwt('😀.e30.x').error, 'The header contains "😀", which is not a Base64URL character.');
  assert.match(base64ToBytes('Zm9vY').error, /^The data length \(5 characters\)/);
  assert.match(base64ToBytes('Z').error, /^The data length \(1 character\)/);
});

test('lineExcerpt finds a line without splitting the text', () => {
  assert.equal(lineExcerpt('a\r\nbb\nccc', 2), 'bb');
  assert.equal(lineExcerpt('a\nb', 5), '');
  assert.equal(lineExcerpt('a\r\nbb\nccc', 3), 'ccc');
});
