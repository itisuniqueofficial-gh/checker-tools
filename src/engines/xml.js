// Strict, small XML well-formedness parser with line/column errors. Builds a light tree; used for sitemaps and the XML validator.
// It does not resolve external entities, DTDs or namespaces (nothing is fetched or expanded), so it is safe on untrusted input.

// XML 1.0 (fifth edition) Name production. Non-ASCII names such as <名前> or <café> are legal.
const NAME_START = ':A-Z_a-z\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u02FF\\u0370-\\u037D\\u037F-\\u1FFF\\u200C-\\u200D\\u2070-\\u218F\\u2C00-\\u2FEF\\u3001-\\uD7FF\\uF900-\\uFDCF\\uFDF0-\\uFFFD\\u{10000}-\\u{EFFFF}';
// NameChar adds digits and a few marks to NameStartChar. The combining-mark ranges sit in their own classes: ESLint rejects them next to a base character in one class.
const NAME = new RegExp(`[${NAME_START}](?:[${NAME_START}]|[\\-.0-9\\u00B7]|[\\u0300-\\u036F]|[\\u203F-\\u2040])*`, 'uy');
// Characters XML 1.0 allows in a document: tab, LF, CR and everything from U+0020 except the surrogates, U+FFFE and U+FFFF.
const ILLEGAL_CHAR = /[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;
const isXmlChar = (code) => code === 9 || code === 10 || code === 13 || (code >= 0x20 && code <= 0xd7ff) || (code >= 0xe000 && code <= 0xfffd) || (code >= 0x10000 && code <= 0x10ffff);
const DECLARATION = /^<\?xml[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*(["'])1\.[0-9]+\1(?:[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(["'])[A-Za-z][A-Za-z0-9._-]*\2)?(?:[ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*(["'])(?:yes|no)\3)?[ \t\r\n]*\?>$/;
const PREDEFINED = new Set(['amp', 'lt', 'gt', 'quot', 'apos']);
const PREDEFINED_CHARS = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

/** Decode the five predefined entities and numeric references in ONE pass, so "&amp;lt;" stays "&lt;" (never double-unescaped). */
export function decodeXmlText(s) {
  return s.replace(/&(?:#x([0-9a-fA-F]+)|#(\d+)|(amp|lt|gt|quot|apos));/g, (m, hex, dec, name) => {
    if (name) return PREDEFINED_CHARS[name];
    const code = hex ? parseInt(hex, 16) : Number(dec);
    return code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff) ? String.fromCodePoint(code) : m;
  });
}

/** Longest nesting parseXml accepts by default (the XML validator page documents this limit). */
export const MAX_XML_DEPTH = 256;

export function parseXml(src, { maxDepth = MAX_XML_DEPTH } = {}) {
  let i = 0;
  const n = src.length;
  const root = { name: '#document', attrs: {}, children: [], text: '' };
  const stack = [root];
  let rootCount = 0;
  let sawDoctype = false;
  const pos = (at = i) => {
    let l = 1; let s = 0;
    for (let k = 0; k < at; k++) if (src.charCodeAt(k) === 10) { l++; s = k + 1; }
    return { line: l, column: at - s + 1 };
  };
  // An illegal character is reported when it comes before the first syntax error, as a real parser (which reads left to right) would.
  const illegal = ILLEGAL_CHAR.exec(src);
  const illegalFail = () => {
    const cp = src.codePointAt(illegal.index);
    return { ok: false, error: { message: `Illegal character U+${cp.toString(16).toUpperCase().padStart(4, '0')}: XML 1.0 does not allow it, not even escaped.`, ...pos(illegal.index) } };
  };
  const fail = (message, at = i) => (illegal && illegal.index < at ? illegalFail() : { ok: false, error: { message, ...pos(at) } });
  // XML whitespace is only space, tab, CR and LF (not NBSP or other Unicode spaces). Returns whether anything was skipped.
  const skipWs = () => { const from = i; while (i < n && (src[i] === ' ' || src[i] === '\t' || src[i] === '\n' || src[i] === '\r')) i++; return i > from; };
  const firstNonWs = (text) => { for (let k = 0; k < text.length; k++) { const c = text[k]; if (c !== ' ' && c !== '\t' && c !== '\n' && c !== '\r') return k; } return -1; };
  const nameAt = (at) => { NAME.lastIndex = at; return NAME.exec(src)?.[0] ?? null; };

  /** Checks "&" references in text or an attribute value; returns a failure or null. `base` is the offset of `text` in the source. */
  const checkReferences = (text, base) => {
    const bad = /&(?!(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z][\w.-]*);)/.exec(text);
    if (bad) return fail('A "&" must be written as &amp; (or be part of a valid entity).', base + bad.index);
    for (const e of text.matchAll(/&(?:#x([0-9a-fA-F]+)|#([0-9]+)|([A-Za-z][\w.-]*));/g)) {
      if (e[3] !== undefined) {
        if (!PREDEFINED.has(e[3])) return fail(`Undefined entity &${e[3]}; (only amp, lt, gt, quot, apos are predefined).`, base + e.index);
      } else {
        const code = e[1] !== undefined ? parseInt(e[1], 16) : Number(e[2]);
        if (!isXmlChar(code)) return fail(`Character reference ${e[0]} is not a legal XML character.`, base + e.index);
      }
    }
    return null;
  };

  if (src.charCodeAt(0) === 0xfeff) i = 1; // a UTF-8 byte order mark is tolerated: crawlers and editors produce it
  const declStart = i;
  if (/^<\?xml(?=[ \t\r\n?])/.test(src.slice(i, i + 7))) {
    const end = src.indexOf('?>', i);
    if (end === -1) return fail('The XML declaration is not closed with ?>.');
    if (!DECLARATION.test(src.slice(i, end + 2))) return fail('Invalid XML declaration. It must look like <?xml version="1.0" encoding="UTF-8" standalone="yes"?> with version first, then the optional encoding and standalone.');
    i = end + 2;
  }
  while (i < n) {
    const top = stack[stack.length - 1];
    if (src[i] !== '<') {
      const next = src.indexOf('<', i);
      const text = src.slice(i, next === -1 ? n : next);
      if (stack.length === 1) {
        const k = firstNonWs(text);
        if (k !== -1) return fail('Text outside the root element.', i + k);
      }
      const cdEnd = text.indexOf(']]>');
      if (cdEnd !== -1) return fail('The sequence "]]>" is not allowed in text. Write "]]&gt;".', i + cdEnd);
      const badRef = checkReferences(text, i);
      if (badRef) return badRef;
      top.text += decodeXmlText(text);
      i = next === -1 ? n : next;
      continue;
    }
    if (src.startsWith('<!--', i)) {
      const end = src.indexOf('-->', i + 4);
      if (end === -1) return fail('Comment is not closed with -->.');
      const body = src.slice(i + 4, end);
      const dd = body.indexOf('--');
      if (dd !== -1) return fail('A comment must not contain "--".', i + 4 + dd);
      if (body.endsWith('-')) return fail('A comment must not end with "-" before "-->".', end - 1);
      i = end + 3;
      continue;
    }
    if (src.startsWith('<![CDATA[', i)) {
      if (stack.length === 1) return fail('A CDATA section is only allowed inside an element.');
      const end = src.indexOf(']]>', i);
      if (end === -1) return fail('CDATA section is not closed with ]]>.');
      top.text += src.slice(i + 9, end);
      i = end + 3;
      continue;
    }
    if (src.startsWith('<?', i)) {
      const target = nameAt(i + 2);
      if (target === null) return fail('A processing instruction must start with a name: <?target ... ?>.');
      if (target.toLowerCase() === 'xml') return fail(i === declStart ? 'Invalid XML declaration.' : 'The XML declaration is only allowed at the very start of the document: no spaces, blank lines or other text may come before it.');
      const after = src[i + 2 + target.length];
      if (after !== ' ' && after !== '\t' && after !== '\n' && after !== '\r' && !src.startsWith('?>', i + 2 + target.length)) return fail('The processing instruction target must be followed by whitespace or "?>".', i + 2 + target.length);
      const end = src.indexOf('?>', i);
      if (end === -1) return fail('Processing instruction is not closed with ?>.');
      i = end + 2;
      continue;
    }
    if (src.startsWith('<!', i)) {
      const end = src.indexOf('>', i);
      if (end === -1) return fail('Declaration is not closed with >.');
      const decl = src.slice(i, end + 1);
      if (/<!ENTITY/i.test(decl) || (/<!DOCTYPE[^>]*\[/i.test(decl))) return fail('DTDs with internal subsets or entity declarations are not accepted (they enable entity-expansion attacks).', i);
      if (!src.startsWith('<!DOCTYPE', i)) return fail('Invalid markup declaration. Only <!DOCTYPE ...>, comments (<!-- -->) and CDATA sections are allowed.');
      if (stack.length > 1 || rootCount > 0 || sawDoctype) return fail('A DOCTYPE declaration is only allowed once, before the root element.');
      sawDoctype = true;
      i = end + 1;
      continue;
    }
    if (src[i + 1] === '/') {
      const start = i;
      i += 2;
      const name = nameAt(i);
      if (name === null) return fail('Closing tag has no name.', start);
      i += name.length;
      skipWs();
      if (src[i] !== '>') return fail('Closing tag is not terminated with >.');
      i++;
      if (stack.length === 1) return fail(`Unexpected closing tag </${name}>.`, start);
      if (top.name !== name) return fail(`Closing tag </${name}> does not match the open tag <${top.name}>.`, start);
      top.closed = true;
      stack.pop();
      continue;
    }
    const start = i;
    i++;
    const tagName = nameAt(i);
    if (tagName === null) return fail('"<" must be followed by a tag name (write &lt; for a literal "<").', start);
    i += tagName.length;
    const attrs = {};
    for (;;) {
      const spaced = skipWs();
      if (src[i] === '>' || src.startsWith('/>', i) || i >= n) break;
      if (!spaced) return fail('Attributes must be separated by whitespace.');
      const attrName = nameAt(i);
      if (attrName === null) return fail('Invalid attribute name.');
      i += attrName.length;
      skipWs();
      if (src[i] !== '=') return fail(`Attribute "${attrName}" has no value (XML requires name="value").`);
      i++;
      skipWs();
      const q = src[i];
      if (q !== '"' && q !== "'") return fail(`Attribute "${attrName}" value must be quoted.`);
      const end = src.indexOf(q, i + 1);
      if (end === -1) return fail(`Attribute "${attrName}" value is not closed.`);
      const value = src.slice(i + 1, end);
      if (value.includes('<')) return fail(`Attribute "${attrName}" value contains "<".`, i);
      if (attrName in attrs) return fail(`Attribute "${attrName}" is repeated.`, i);
      const badRef = checkReferences(value, i + 1);
      if (badRef) return badRef;
      attrs[attrName] = decodeXmlText(value);
      i = end + 1;
    }
    if (i >= n) return fail(`Tag <${tagName}> is not closed.`, start);
    const selfClose = src[i] === '/';
    i += selfClose ? 2 : 1;
    if (stack.length === 1) { rootCount++; if (rootCount > 1) return fail('A document can have only one root element.', start); }
    const el = { name: tagName, attrs, children: [], text: '', closed: selfClose };
    top.children.push(el);
    if (!selfClose) { if (stack.length > maxDepth) return fail(`Elements are nested more than ${maxDepth} levels deep.`, start); stack.push(el); }
  }
  if (stack.length > 1) return fail(`Element <${stack[stack.length - 1].name}> is never closed.`, n);
  if (rootCount === 0) return fail('The document has no root element.', 0);
  if (illegal) return illegalFail();
  return { ok: true, root: root.children[0] };
}

export const childrenNamed = (el, name) => el.children.filter((c) => c.name === name || c.name.endsWith(`:${name}`));
export const childText = (el, name) => childrenNamed(el, name)[0]?.text.trim();
