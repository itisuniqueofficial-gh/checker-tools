import test from 'node:test';
import assert from 'node:assert/strict';
import { parseJson, stringifyNode, jsonStats } from '../../../src/engines/json-check.js';
import { formatXml, minifyXml } from '../../../src/engines/xml-format.js';
import { checkHtml } from '../../../src/engines/html-check.js';
import { positionOf, offsetOf } from '../../../src/engines/source-pos.js';
import runJson from '../../../src/client-tools/json-validator.js';
import runXml from '../../../src/client-tools/xml-validator.js';
import runHtml from '../../../src/client-tools/html-validator.js';
import runYaml from '../../../src/client-tools/yaml-validator.js';
import runCss from '../../../src/client-tools/css-validator.js';
import runJs from '../../../src/client-tools/js-validator.js';
import { loadVendor } from '../../../src/core/vendor.js';

const section = (r, title) => r.sections.find((s) => s.title === title);
const titles = (r) => r.findings.map((f) => f.title);
const err = (text) => { const r = parseJson(text); assert.equal(r.ok, false, text); return `${r.error.line}:${r.error.column} ${r.error.message}`; };

test('source positions are 1-based and handle CRLF', () => {
  assert.deepEqual(positionOf('abc\ndef', 5), { line: 2, column: 2 });
  assert.deepEqual(positionOf('abc\r\ndef', 6), { line: 2, column: 2 });
  assert.deepEqual(positionOf('abc', 99), { line: 1, column: 4 });
  assert.equal(offsetOf('abc\ndef', 2, 2), 5);
});

test('JSON: errors have exact line and column', () => {
  assert.equal(err('{"a": 1,}'), '1:8 Trailing comma: JSON does not allow a comma before "}".');
  assert.equal(err('[1, 2,]'), '1:6 Trailing comma: JSON does not allow a comma before "]".');
  assert.equal(err('{\n  "a": 1\n  "b": 2\n}'), '3:3 Expected "," or "}" after the property value but found """.');
  assert.equal(err("{'a': 1}"), '1:2 Property names must use double quotes, not single quotes.');
  assert.equal(err('{a: 1}'), '1:2 Property names must be double-quoted strings (found an unquoted name).');
  assert.equal(err('// note\n{}'), '1:1 Comments are not allowed in JSON.');
  assert.equal(err('{"a": 1 /* x */}'), '1:9 Comments are not allowed in JSON.');
  assert.equal(err('[1, 2'), '1:6 Unexpected end of input: the array is not closed with "]".');
  assert.equal(err('{"a": '), '1:7 Unexpected end of input: a value is expected.');
  assert.equal(err('{"a": "x'), '1:7 The string is not closed (missing closing ").');
  assert.equal(err('{"a": undefined}'), '1:7 undefined is not a JSON value.');
  assert.equal(err('[NaN]'), '1:2 NaN is not a JSON value.');
  assert.equal(err('[01]'), '1:2 Numbers cannot have leading zeros.');
  assert.equal(err('[1.]'), '1:3 A decimal point must be followed by at least one digit.');
  assert.equal(err('[-]'), '1:2 A "-" must be followed by a digit.');
  assert.equal(err('["a\\x"]'), '1:4 Invalid escape sequence "\\x".');
  assert.equal(err('["a\tb"]'), '1:4 A raw tab is not allowed inside a string.');
  assert.equal(err('["\\u12G4"]'), '1:3 Invalid \\u escape: four hexadecimal digits are required.');
  assert.equal(err('{} {}'), '1:4 Unexpected "{" after the end of the JSON value.');
  assert.equal(err(''), '1:1 The input is empty: JSON needs a value.');
  assert.equal(err('  \n '), '2:2 The input is empty: JSON needs a value.');
  assert.equal(err('{"a" 1}'), '1:6 Expected ":" after the property name but found "1".');
  assert.equal(err(`${'['.repeat(600)}`).startsWith('1:514 Nesting is deeper than 512'), true);
});

test('JSON: agrees with JSON.parse about validity on a corpus', () => {
  const corpus = ['{}', '[]', '0', '-0', '1e5', '1E+5', '1.5e-3', 'null', 'true', '"\\ud83d\\ude00"', '"\u2028"', '[[],{}]', '{"":1}', ' \n\t[1 , 2]\r\n',
    '{"a":}', '[,]', '[1 2]', '{"a":1,,}', '01', '+1', '.5', '5.', '"\\', 'tru', 'nul', '{"a":1}}', "'a'", '[1,]', '{,}', '\ufeff{}', '"a\nb"'];
  for (const text of corpus) {
    let native = true;
    try { JSON.parse(text); } catch { native = false; }
    const mine = parseJson(text);
    // A leading BOM is rejected by JSON.parse; this parser accepts it but reports it as a warning.
    assert.equal(mine.ok, text.startsWith('\ufeff') ? true : native, JSON.stringify(text));
  }
  assert.equal(parseJson('\ufeff{}').bom, true);
});

test('JSON tool: formatting keeps numbers exact, sorts keys, minifies', () => {
  const src = '{"b": 1.0, "a": [12345678901234567890, 1e3, -0, "x\\u00e9"], "e": {}, "f": []}';
  const pretty = section(runJson({ json: src }), 'Formatted JSON (2 spaces)').text;
  assert.equal(pretty, '{\n  "b": 1.0,\n  "a": [\n    12345678901234567890,\n    1e3,\n    -0,\n    "x\\u00e9"\n  ],\n  "e": {},\n  "f": []\n}');
  const sorted = section(runJson({ json: src, sortKeys: true }), 'Formatted JSON (2 spaces, keys sorted)').text;
  assert.ok(sorted.indexOf('"a"') < sorted.indexOf('"b"') && sorted.indexOf('"b"') < sorted.indexOf('"e"'));
  assert.equal(section(runJson({ json: src, output: 'minify' }), 'Minified JSON').text, '{"b":1.0,"a":[12345678901234567890,1e3,-0,"x\\u00e9"],"e":{},"f":[]}');
  assert.equal(JSON.stringify(JSON.parse(pretty)), JSON.stringify(JSON.parse(src)));
  const r = runJson({ json: '{"a": [1, {"b": null}], "c": "s", "d": true}' });
  assert.equal(r.status, 'pass');
  assert.equal(r.headline, 'Valid JSON: object with 4 keys, depth 3, 44 bytes.');
  const stats = Object.fromEntries(section(r, 'Statistics').rows);
  assert.deepEqual([stats['Root type'], stats['Maximum depth'], stats.Objects, stats.Arrays, stats.Strings, stats.Numbers, stats.Booleans, stats.Nulls], ['object', 3, 2, 1, 1, 1, 1, 1]);
  assert.equal(jsonStats(parseJson('[1,[2,[3]]]').root).depth, 3);
  assert.equal(jsonStats(parseJson('5').root).depth, 0);
  assert.equal(stringifyNode(parseJson('[1,2]').root, { indent: 4 }), '[\n    1,\n    2\n]');
});

test('JSON tool: invalid input is a normal failed result, duplicates and BOM are warnings', () => {
  const bad = runJson({ json: '{\n  "a": 1,\n}' });
  assert.equal(bad.status, 'fail');
  assert.match(bad.headline, /line 2, column 9\)\.$/);
  assert.equal(bad.findings[0].title, 'Line 2, column 9: Trailing comma: JSON does not allow a comma before "}".');
  assert.equal(bad.findings[0].evidence, '  "a": 1,');
  assert.equal(bad.findings[0].remediation, 'Delete the comma after the last property.');
  const dup = runJson({ json: '{"a": 1, "b": {"a": 1, "a": 2}}' });
  assert.equal(dup.status, 'warn');
  assert.deepEqual(titles(dup), ['Duplicate key "a" (line 1, column 24)']);
  const bom = runJson({ json: '\ufeff{"a":1}' });
  assert.equal(bom.status, 'warn');
  assert.match(titles(bom)[0], /byte order mark/);
});

test('XML: formatting and statistics', () => {
  const src = '<?xml version="1.0"?><!-- c --><root a="1"><item id="1"><n>A</n></item><item id="2"/><p>text <b>bold</b> more</p><c><![CDATA[<x>]]></c></root>';
  assert.equal(formatXml(src), '<?xml version="1.0"?>\n<!-- c -->\n<root a="1">\n  <item id="1">\n    <n>A</n>\n  </item>\n  <item id="2"/>\n  <p>text <b>bold</b> more</p>\n  <c><![CDATA[<x>]]></c>\n</root>');
  assert.equal(minifyXml('<a>\n  <b> x </b>\n  <c/>\n</a>'), '<a><b> x </b><c/></a>');
  const r = runXml({ xml: '<?xml version="1.0" encoding="UTF-8"?>\n<ns:root xmlns:ns="urn:x" xmlns="urn:d"><ns:i a="1"/><ns:i a="2">t</ns:i></ns:root>' });
  assert.equal(r.status, 'pass');
  assert.equal(r.headline, 'Well-formed XML: root <ns:root>, 3 elements, 4 attributes, depth 2.');
  const stats = Object.fromEntries(section(r, 'Statistics').rows);
  assert.equal(stats['Namespaces declared'], 'ns = urn:x; (default) = urn:d');
  assert.deepEqual(section(r, 'Elements').rows, [{ name: 'ns:i', count: 2, attributes: 2 }, { name: 'ns:root', count: 1, attributes: 2 }]);
});

test('XML: errors carry line and column from the shared parser', () => {
  const r = runXml({ xml: '<a>\n  <b>\n</a>' });
  assert.equal(r.status, 'fail');
  assert.equal(r.findings[0].title, 'Line 3, column 1: Closing tag </a> does not match the open tag <b>.');
  const amp = runXml({ xml: '<a>x & y</a>' });
  assert.match(amp.headline, /line 1, column 6\)/);
  assert.equal(runXml({ xml: '<a x=1/>' }).status, 'fail');
  assert.equal(runXml({ xml: '<!DOCTYPE a [<!ENTITY x "y">]><a/>' }).status, 'fail');
  assert.equal(runXml({ xml: '<a/><b/>' }).findings[0].title, 'Line 1, column 5: A document can have only one root element.');
});

test('HTML structure checker: structural problems with positions', () => {
  const rules = (html) => checkHtml(html).issues.map((i) => `${i.rule}@${i.line}:${i.column}`);
  assert.deepEqual(rules('<div><span></div>'), ['unclosed-element@1:6']);
  assert.deepEqual(rules('<div></span></div>'), ['stray-end-tag@1:6']);
  assert.deepEqual(rules('<p>One<p>Two</p>'), ['implied-p-end@1:7']);
  assert.deepEqual(rules('<p>text<div>block</div></p>'), ['implied-p-end@1:8', 'stray-end-tag@1:24']);
  assert.deepEqual(rules('<span><div>x</div></span>'), ['block-in-inline@1:7']);
  assert.deepEqual(rules('<ul><li>a<li>b</ul>'), []);
  assert.deepEqual(rules('<div><li>a</li></div>'), ['invalid-parent@1:6']);
  assert.deepEqual(rules('<table><tr><td>a<td>b</table>'), []);
  assert.deepEqual(rules('<div id="a"></div><p id="a"></p>'), ['duplicate-id@1:22']);
  assert.deepEqual(rules('<div class="a" class="b"></div>'), ['duplicate-attribute@1:16']);
  assert.deepEqual(rules('<img src="a.png">'), ['img-no-alt@1:1']);
  assert.deepEqual(rules('<img src="a.png" alt="">'), []);
  assert.deepEqual(rules('<center>x</center>'), ['obsolete-element@1:1']);
  assert.deepEqual(rules('<p>a</br></p>'), ['void-end-tag@1:5']);
  assert.deepEqual(rules('<div/>'), ['self-closing-non-void@1:1', 'unclosed-element@1:1']);
  assert.deepEqual(rules('<a><a>x</a></a>'), ['nested-interactive@1:4']);
  assert.deepEqual(rules('<a href>x</a>'), ['attribute-needs-value@1:4']);
  assert.deepEqual(rules('<foo>x</foo>'), ['unknown-element@1:1']);
  assert.deepEqual(rules('<my-widget>x</my-widget>'), []);
  assert.deepEqual(rules('<!-- open'), ['unclosed-comment@1:1']);
  assert.deepEqual(rules('<div'), ['unclosed-tag@1:1']);
  assert.deepEqual(rules('<div class="x>text</div>'), ['unclosed-attribute-value@1:12']);
  assert.deepEqual(rules('<label for="x">a</label>'), ['label-for-missing@1:8']);
  assert.deepEqual(rules('<svg><path d="M0 0"/><circle r="1"></circle></svg>'), [], 'SVG self-closing is fine');
  assert.deepEqual(rules('<table align="center"><tr><td>x</td></tr></table>'), ['obsolete-attribute@1:8']);
  assert.deepEqual(rules('<script>if (a < b) { x = "</div>"; }</script><p>ok</p>'), [], 'script content is raw text');
  assert.deepEqual(rules('<p>a</p>').length, 0);
});

test('HTML structure checker: document-level checks and fragments', () => {
  const doc = checkHtml('<html><head></head><body><p>x</p></body></html>');
  assert.deepEqual(doc.issues.map((i) => i.rule), ['missing-doctype', 'missing-lang', 'missing-title', 'missing-charset']);
  assert.deepEqual(checkHtml('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>T</title></head><body><h1>Hi</h1></body></html>').issues, []);
  assert.equal(checkHtml('<!doctype html><html lang="en"><head><meta charset="utf-8"><title> </title></head><body></body></html>').issues[0].message, 'The <title> is empty.');
  assert.match(checkHtml('<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN"><html lang="en"><head><meta charset="utf-8"><title>t</title></head></html>').issues[0].message, /Legacy doctype/);
  const frag = checkHtml('<p>fragment</p>');
  assert.deepEqual(frag.issues, []);
  assert.equal(frag.stats.isDocument, false);
  assert.match(runHtml({ html: '<p>fragment</p>' }).notes.join(' '), /HTML fragment/);
  assert.equal(frag.stats.elements, 1);
});

test('HTML tool report', () => {
  const r = runHtml({ html: '<!doctype html>\n<html lang="en">\n<head><meta charset="utf-8"><title>Example</title></head>\n<body>\n<div id="a"><p>One<p>Two</div>\n<img src="logo.png">\n<span><div>Block in inline</div></span>\n</body>\n</html>' });
  assert.equal(r.status, 'fail');
  assert.equal(r.headline, '2 errors and 1 warning found in 11 elements.');
  assert.deepEqual(titles(r), ['Line 6, column 1: <img> has no alt attribute. Add a description, or alt="" if the image is decorative.', 'Line 7, column 7: <div> is block-level content and is not allowed inside <span>.', 'Line 5, column 19: <p> starts while the previous <p> is still open; the previous paragraph is closed implicitly.']);
  assert.equal(r.findings[0].evidence, '<img src="logo.png">');
  assert.match(r.notes[0], /structure checker/);
  const ok = runHtml({ html: '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>T</title></head><body><h1>Hi</h1></body></html>' });
  assert.equal(ok.status, 'pass');
  assert.match(ok.headline, /^No structural problems found/);
});

test('YAML: valid documents, JSON conversion, multiple documents', async () => {
  const r = await runYaml({ yaml: 'name: Checker\nlist:\n  - 1\n  - two\n  - null\nflag: yes\nnum: 0x10\nanchor: &a [1, 2]\nref: *a\n', convert: true });
  assert.equal(r.status, 'pass');
  assert.equal(r.headline, 'Valid YAML: 1 document.');
  assert.deepEqual(JSON.parse(section(r, 'Converted to JSON').text), { name: 'Checker', list: [1, 'two', null], flag: 'yes', num: 16, anchor: [1, 2], ref: [1, 2] });
  const multi = await runYaml({ yaml: 'a: 1\n---\nb: 2\n---\n- x\n', convert: true });
  assert.equal(multi.headline, 'Valid YAML: 3 documents.');
  assert.deepEqual(JSON.parse(section(multi, 'Converted to JSON').text), [{ a: 1 }, { b: 2 }, ['x']]);
  assert.equal(section(await runYaml({ yaml: 'a: 1', convert: false }), 'Converted to JSON'), undefined);
  assert.equal((await runYaml({ yaml: '# only a comment\n' })).findings[0].title, 'The stream contains no documents');
  assert.equal(JSON.parse(section(await runYaml({ yaml: 'a: .inf\nb: 2024-01-01\n' }), 'Converted to JSON').text).a, null);
});

test('YAML: errors with line and column, duplicates, unsafe tags rejected', async () => {
  const dup = await runYaml({ yaml: 'a: 1\nb: 2\na: 3\n' });
  assert.equal(dup.status, 'fail');
  assert.equal(dup.findings[0].title, 'Line 3, column 1: duplicated mapping key');
  assert.match(dup.findings[0].remediation, /Remove or rename the duplicate/);
  const indent = await runYaml({ yaml: 'a:\n  b: 1\n c: 2\n' });
  assert.equal(indent.status, 'fail');
  assert.match(indent.findings[0].title, /^Line 3, column \d+: /);
  const tab = await runYaml({ yaml: 'a:\n\tb: 1\n' });
  assert.equal(tab.status, 'fail');
  assert.match(tab.findings[0].title, /^Line 2, column \d+: /);
  const fn = await runYaml({ yaml: 'x: !!js/function "function(){}"\n' });
  assert.equal(fn.status, 'fail');
  assert.match(fn.findings[0].title, /^Line 1, column 4: unknown scalar tag/);
  assert.match(fn.findings[0].remediation, /not loaded, on purpose/);
  const later = await runYaml({ yaml: 'a: 1\n---\nb: [1, 2\nc: 3\n' });
  assert.equal(later.status, 'fail');
  assert.match(later.findings[0].title, /^Line 4, column 1: /);
});

test('YAML: alias expansion and recursion cannot exhaust memory', async () => {
  const lines = ['a: &a ["x","x","x","x","x","x","x","x","x","x"]'];
  let prev = 'a';
  for (const n of 'bcdefghij') { lines.push(`${n}: &${n} [${Array(10).fill(`*${prev}`).join(',')}]`); prev = n; }
  const big = await runYaml({ yaml: lines.join('\n'), convert: true });
  assert.equal(big.status, 'warn');
  assert.match(big.findings.find((f) => f.severity === 'medium').evidence, /would exceed 2,000,000 characters/);
  const rec = await runYaml({ yaml: '&a [*a]', convert: true });
  assert.match(JSON.stringify(rec.findings), /recursive alias|could not be converted/);
});

test('CSS: valid, unknown properties, bad values, brackets and parse errors', async () => {
  const ok = await runCss({ css: 'a { color: red; margin: 0 auto; display: flex; width: calc(100% - 1px); --x: 1; transition: opacity .2s ease }\n@media (min-width: 10px) { b { color: #fff } }\n@font-face { font-family: x; src: url(a.woff2) format("woff2") }' });
  assert.equal(ok.status, 'pass', JSON.stringify(ok.findings));
  const bad = await runCss({ css: 'body {\n  margin: 0;\n  colr: red;\n  color: reddd;\n  margin: 1px 2px 3px 4px 5px;\n}\n' });
  assert.equal(bad.status, 'fail');
  assert.deepEqual(titles(bad), ['Line 4, column 3: Invalid value for "color": reddd', 'Line 5, column 3: Invalid value for "margin": 1px 2px 3px 4px 5px', 'Line 3, column 3: Unknown property "colr"']);
  assert.equal(bad.findings[0].remediation, 'Expected: <color>');
  const open = await runCss({ css: 'a { color: red;\n' });
  assert.equal(open.status, 'fail');
  assert.ok(titles(open).includes('Line 1, column 3: Opening bracket is never closed (expected "}").'));
  const extra = await runCss({ css: 'a { color: red } }' });
  assert.ok(titles(extra).includes('Line 1, column 18: Unexpected "}" with no matching opening bracket.'));
  const comment = await runCss({ css: 'a { color: red } /* open' });
  assert.ok(titles(comment).includes('Line 1, column 18: Comment is not closed with */.'));
  const str = await runCss({ css: 'a::after { content: "oops\n}' });
  assert.ok(titles(str).some((t) => /String is not closed/.test(t)));
  const vars = await runCss({ css: 'a { width: var(--w); -webkit-foo: 1 }' });
  assert.equal(vars.status, 'pass');
  assert.match(vars.notes.join(' '), /var\(\) or env\(\)/);
  assert.match(vars.notes.join(' '), /vendor-prefixed/);
  const at = await runCss({ css: '@bogus x { }' });
  assert.deepEqual(titles(at), ['Line 1, column 1: Unknown at-rule @bogus']);
});

test('JavaScript: syntax errors with line and column, never executed', async () => {
  globalThis.__executed = false;
  const ok = await runJs({ code: 'const f = (a, b) => a + b;\nclass A { #p = 1; static x = 2 }\nasync function g() { await f(1, 2); }\nglobalThis.__executed = true;\n', sourceType: 'script' });
  assert.equal(ok.status, 'pass');
  assert.equal(ok.headline, 'Valid JavaScript (script): 5 lines, 2 functions, 0 notes.');
  assert.equal(globalThis.__executed, false, 'parsing must not run the code');
  const bad = await runJs({ code: 'let a = 1;\nfunction f( {', sourceType: 'script' });
  assert.equal(bad.status, 'fail');
  assert.equal(bad.findings[0].title, 'Line 2, column 14: Unexpected token');
  assert.equal(bad.findings[0].evidence, 'function f( {');
  const imp = await runJs({ code: 'import x from "y";', sourceType: 'script' });
  assert.match(imp.findings[0].remediation, /Select "Module"/);
  assert.equal((await runJs({ code: 'import x from "y"; export default x; await 1;', sourceType: 'module' })).status, 'pass');
  assert.equal((await runJs({ code: '#!/usr/bin/env node\nlet x = 1;', sourceType: 'script' })).status, 'pass', 'hashbang allowed');
  assert.equal((await runJs({ code: 'let x = 1; let x = 2;', sourceType: 'script' })).status, 'fail', 'redeclaration is a syntax error');
  const notes = await runJs({ code: 'eval("1");\nnew Function("return 1");\nsetTimeout("x()", 1);\nwith (a) { b; }\ndebugger;\n', sourceType: 'script' });
  assert.equal(notes.status, 'warn');
  assert.deepEqual(notes.findings.map((f) => f.title.replace(/^Line (\d+), column \d+: /, '$1: ')).sort(), ['1: Call to eval()', '2: new Function(...) builds code from strings', '3: setTimeout() with a string argument', '4: "with" statement', '5: debugger statement'].sort());
});

test('vendor loader returns the real packages in Node and caches the import', async () => {
  const a = await loadVendor('acorn');
  assert.equal(typeof a.parse, 'function');
  assert.equal(await loadVendor('acorn'), a);
  assert.equal(typeof (await loadVendor('css-tree')).parse, 'function');
  assert.equal(typeof (await loadVendor('js-yaml')).load, 'function');
  await assert.rejects(() => loadVendor('no-such-package-xyz'));
});
