import test from 'node:test';
import assert from 'node:assert/strict';
import { parseXml, childrenNamed } from '../../../src/engines/xml.js';
import { parseHtml, decodeEntities, metaContent, resolveUrl } from '../../../src/engines/html-parser.js';

test('well-formed XML is parsed into a tree', () => {
  const r = parseXml('<?xml version="1.0"?><a x="1&amp;2"><b>t &lt; u</b><c/><![CDATA[<raw>]]></a>');
  assert.equal(r.ok, true);
  assert.equal(r.root.attrs.x, '1&2');
  assert.equal(childrenNamed(r.root, 'b')[0].text, 't < u');
  assert.ok(r.root.text.includes('<raw>'));
});

test('XML entities decode in one pass (no double unescaping) and numeric references work', () => {
  const r = parseXml('<a t="&amp;lt;b&#x26;">&amp;amp; &#65;&#x42; &amp;quot;</a>');
  assert.equal(r.root.attrs.t, '&lt;b&');
  assert.equal(r.root.text, '&amp; AB &quot;');
});

test('XML errors carry line and column', () => {
  const r = parseXml('<a>\n  <b>\n</a>');
  assert.equal(r.ok, false);
  assert.equal(r.error.line, 3);
  assert.match(r.error.message, /does not match the open tag <b>/);
  assert.match(parseXml('<a>&foo;</a>').error.message, /Undefined entity/);
  assert.match(parseXml('<a x=1/>').error.message, /must be quoted/);
  assert.match(parseXml('<a/><b/>').error.message, /only one root/);
  assert.match(parseXml('<!DOCTYPE a [<!ENTITY x "y">]><a/>').error.message, /entity-expansion/);
  assert.match(parseXml('<a>').error.message, /never closed/);
});

test('HTML scanner extracts the facts the checkers rely on', () => {
  const p = parseHtml(`<!doctype html><html lang="en"><head><title> A &amp; B </title>
    <meta name="description" content="x > y"><link rel="canonical" href="/c"><script type="application/ld+json">{"a":"</b>"}</script>
    <!-- <h2>hidden</h2> --></head><body><h1>Head <b>one</b></h1><a href="/x" rel="nofollow">link <img src=a.png alt=""></a>
    <img src="b.png"><script>var s = "<h3>not a heading</h3>";</script><div onclick="x()"></div><p>Visible text</p>
    <div itemscope itemtype="https://schema.org/Product"></div></body></html>`);
  assert.equal(p.title, 'A & B');
  assert.equal(p.lang, 'en');
  assert.equal(metaContent(p, 'description'), 'x > y');
  assert.deepEqual(p.headings.map((h) => [h.level, h.text]), [[1, 'Head one']]);
  assert.equal(p.anchors[0].text, 'link');
  assert.equal(p.anchors[0].hasImage, true);
  assert.deepEqual(p.images.map((i) => i.alt), ['', null]);
  assert.equal(p.scripts.length, 2);
  assert.equal(p.inlineHandlers, 1);
  assert.deepEqual(p.microdata, ['https://schema.org/Product']);
  assert.ok(p.text.includes('Visible text') && !p.text.includes('hidden') && !p.text.includes('not a heading'));
});

test('entities and URL resolution', () => {
  assert.equal(decodeEntities('&lt;&#65;&#x42;&copy;&unknown;'), '<AB©&unknown;');
  assert.equal(resolveUrl('../a?b#c', 'https://x.test/d/e/f').toString(), 'https://x.test/d/a?b#c');
  assert.equal(resolveUrl('mailto:a@b.c', 'https://x.test/'), null);
  assert.equal(resolveUrl('javascript:alert(1)', 'https://x.test/'), null);
});
