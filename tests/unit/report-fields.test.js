import test from 'node:test';
import assert from 'node:assert/strict';
import { finding, makeReport, reportToCsv, reportToText, statusFromFindings, tableSection, cell, kvSection } from '../../src/core/report.js';
import { validateField, validateFields, parseAsn } from '../../src/core/field-validation.js';
import { TOOLS, CATEGORIES, toolsInCategory, featuredInCategory } from '../../src/catalog/index.js';
import { F } from '../../src/catalog/fields.js';

test('findings sort by severity and drive the status', () => {
  const r = makeReport({ headline: 'h', findings: [finding('low', 'l'), finding('critical', 'c'), finding('info', 'i')] });
  assert.deepEqual(r.findings.map((f) => f.severity), ['critical', 'low', 'info']);
  assert.equal(r.status, 'fail');
  assert.equal(statusFromFindings([finding('medium', 'm')]), 'warn');
  assert.equal(statusFromFindings([finding('info', 'i')]), 'pass');
  assert.throws(() => finding('urgent', 'x'));
  assert.equal(makeReport({ headline: 'h' }).status, 'info');
});

test('text and CSV exports are faithful and neutralize spreadsheet formulas', () => {
  const r = makeReport({ headline: 'Done', target: 'x.test', findings: [finding('high', 'Bad', { evidence: 'e', remediation: 'r' })], sections: [kvSection('K', [['a', 'b']]), tableSection('T', [{ key: 'u', label: 'URL' }, { key: 's', label: 'S' }], [{ u: '=HYPERLINK("x")', s: cell('200', 'ok') }, { u: 'a,b', s: 1 }])], unavailable: [{ what: 'W', reason: 'R' }], providers: [{ name: 'P' }] });
  const text = reportToText(r);
  assert.match(text, /\[HIGH\] Bad/);
  assert.match(text, /Evidence: e/);
  assert.match(text, /Not determined: W \(R\)/);
  const csv = reportToCsv(r);
  assert.equal(csv.split('\r\n')[1], '"\'=HYPERLINK(""x"")",200');
  assert.equal(csv.split('\r\n')[2], '"a,b",1');
  assert.equal(reportToCsv(makeReport({ headline: 'x' })), null);
});

test('field validation normalizes and rejects with specific messages', () => {
  assert.equal(validateField(F.urlOrDomain(), 'Example.COM').value, 'https://example.com/');
  assert.equal(validateField(F.urlOrDomain(), 'http://a.test/x?y=1#z').value, 'http://a.test/x?y=1', 'fragments are never sent');
  assert.match(validateField(F.urlOrDomain(), 'ftp://a.test').error, /http/i);
  assert.match(validateField(F.urlOrDomain(), 'http://user:pw@a.test').error, /credentials/i);
  assert.equal(validateField(F.domain(), 'WWW.Example.Com.').value, 'www.example.com');
  assert.equal(validateField(F.ip(), '[2001:DB8::1]').value, '2001:db8::1');
  assert.match(validateField(F.ip(), '999.1.1.1').error, /valid IPv4 or IPv6/);
  assert.equal(validateField({ name: 'q', kind: 'asnOrIp' }, 'as15169').value, 'AS15169');
  assert.equal(parseAsn('AS4294967295'), 4294967295);
  assert.equal(parseAsn('AS4294967296'), null);
  assert.equal(validateField(F.authorized(), '').ok, false);
  assert.equal(validateField(F.authorized(), 'true').value, true);
  assert.equal(validateField(F.select('x', 'X', ['a', 'b'], 'a'), 'c').ok, false);
  assert.equal(validateField(F.number('n', 'N', { min: 1, max: 3 }), '5').ok, false);
  assert.equal(validateField(F.text('p', 'P', { pattern: '^/', patternMessage: 'slash' }), 'x').error, 'slash');
  assert.equal(validateField(F.text('t', 'T', { maxLength: 3 }), 'abcd').ok, false);
});

test('validateFields ignores unknown parameters and applies defaults', () => {
  const fields = [F.urlOrDomain(), F.userAgent()];
  const r = validateFields(fields, (n) => ({ url: 'a.test', evil: 'x' })[n]);
  assert.deepEqual(r.values, { url: 'https://a.test/', ua: 'browser' });
  assert.equal(validateFields(fields, (n) => ({ url: 'a.test', ua: '<script>' })[n]).ok, false, 'arbitrary user agents are rejected');
});

test('catalog: six categories; empty ones are never published; unique ids and paths', async () => {
  assert.deepEqual(CATEGORIES.map((c) => c.id), ['website', 'seo', 'security', 'network', 'developer', 'crawler']);
  const { ACTIVE_CATEGORIES } = await import('../../scripts/lib/templates.js');
  for (const c of CATEGORIES) assert.equal(ACTIVE_CATEGORIES.includes(c), toolsInCategory(c.id).length >= 1, `${c.id}: a hub, menu group and footer link exist only when the category has tools`);
  for (const id of ['website', 'seo', 'security', 'network', 'crawler']) assert.ok(toolsInCategory(id).length >= 8, id);
  assert.equal(new Set(TOOLS.map((t) => t.id)).size, TOOLS.length);
  assert.equal(new Set(TOOLS.map((t) => t.path)).size, TOOLS.length);
  for (const c of CATEGORIES) assert.ok(featuredInCategory(c.id).length <= 6);
  for (const t of TOOLS) {
    assert.ok(t.title.length <= 60 && t.summary.length > 15, t.id);
    for (const f of t.fields) assert.ok(f.name && f.label, `${t.id} field`);
    if (t.mode === 'server') assert.ok(!t.fields.some((f) => f.type === 'textarea'), `${t.id}: server tools use GET and cannot take large text`);
    if (/authorized|confirm/.test(JSON.stringify(t.fields))) assert.ok(t.fields.some((f) => f.name === 'confirm' && f.required), `${t.id} requires confirmation`);
  }
});

test('tools that touch a target actively require confirmation and a low rate limit', () => {
  for (const id of ['exposed-files-checker', 'port-availability-checker']) {
    const t = TOOLS.find((x) => x.id === id);
    assert.ok(t.fields.find((f) => f.name === 'confirm')?.required, id);
    assert.ok(t.limit <= 5, `${id} limit ${t.limit}`);
  }
});
