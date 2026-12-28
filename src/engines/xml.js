// Strict, small XML well-formedness parser with line/column errors. Builds a light tree; used for sitemaps and the XML validator.
// It does not resolve external entities, DTDs or namespaces (nothing is fetched or expanded), so it is safe on untrusted input.

const NAME = /[A-Za-z_:][\w:.-]*/y;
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

export function parseXml(src, { maxDepth = 256 } = {}) {
  let i = 0;
  const n = src.length;
  const root = { name: '#document', attrs: {}, children: [], text: '' };
  const stack = [root];
  let rootCount = 0;
  const pos = (at = i) => {
    let l = 1; let s = 0;
    for (let k = 0; k < at; k++) if (src.charCodeAt(k) === 10) { l++; s = k + 1; }
    return { line: l, column: at - s + 1 };
  };
  const fail = (message, at = i) => ({ ok: false, error: { message, ...pos(at) } });
  const skipWs = () => { while (i < n && /\s/.test(src[i])) i++; };
  if (src.charCodeAt(0) === 0xfeff) i = 1;
  if (/^\s*<\?xml/.test(src.slice(i, i + 10))) {
    const end = src.indexOf('?>', i);
    if (end === -1) return fail('The XML declaration is not closed with ?>.');
    i = end + 2;
  }
  while (i < n) {
    const top = stack[stack.length - 1];
    if (src[i] !== '<') {
      const next = src.indexOf('<', i);
      const text = src.slice(i, next === -1 ? n : next);
      if (stack.length === 1 && text.trim()) return fail('Text outside the root element.', i + text.search(/\S/));
      const bad = /&(?!(#x[0-9a-fA-F]+|#\d+|[A-Za-z][\w.-]*);)/.exec(text);
      if (bad) return fail('A "&" must be written as &amp; (or be part of a valid entity).', i + bad.index);
      for (const e of text.matchAll(/&([A-Za-z][\w.-]*);/g)) if (!PREDEFINED.has(e[1])) return fail(`Undefined entity &${e[1]}; (only amp, lt, gt, quot, apos are predefined).`, i + e.index);
      top.text += decodeXmlText(text);
      i = next === -1 ? n : next;
      continue;
    }
    if (src.startsWith('<!--', i)) { const end = src.indexOf('-->', i + 4); if (end === -1) return fail('Comment is not closed with -->.'); i = end + 3; continue; }
    if (src.startsWith('<![CDATA[', i)) { const end = src.indexOf(']]>', i); if (end === -1) return fail('CDATA section is not closed with ]]>.'); top.text += src.slice(i + 9, end); i = end + 3; continue; }
    if (src.startsWith('<?', i)) { const end = src.indexOf('?>', i); if (end === -1) return fail('Processing instruction is not closed with ?>.'); i = end + 2; continue; }
    if (src.startsWith('<!', i)) {
      const end = src.indexOf('>', i);
      if (end === -1) return fail('Declaration is not closed with >.');
      if (/<!ENTITY/i.test(src.slice(i, end + 1)) || (/<!DOCTYPE[^>]*\[/i.test(src.slice(i, end + 1)))) return fail('DTDs with internal subsets or entity declarations are not accepted (they enable entity-expansion attacks).', i);
      i = end + 1;
      continue;
    }
    if (src[i + 1] === '/') {
      const start = i;
      i += 2;
      NAME.lastIndex = i;
      const m = NAME.exec(src);
      if (!m) return fail('Closing tag has no name.', start);
      i += m[0].length;
      skipWs();
      if (src[i] !== '>') return fail('Closing tag is not terminated with >.');
      i++;
      if (stack.length === 1) return fail(`Unexpected closing tag </${m[0]}>.`, start);
      if (top.name !== m[0]) return fail(`Closing tag </${m[0]}> does not match the open tag <${top.name}>.`, start);
      top.closed = true;
      stack.pop();
      continue;
    }
    const start = i;
    i++;
    NAME.lastIndex = i;
    const nm = NAME.exec(src);
    if (!nm) return fail('"<" must be followed by a tag name (write &lt; for a literal "<").', start);
    i += nm[0].length;
    const attrs = {};
    for (;;) {
      skipWs();
      if (src[i] === '>' || src.startsWith('/>', i) || i >= n) break;
      NAME.lastIndex = i;
      const am = NAME.exec(src);
      if (!am) return fail('Invalid attribute name.');
      i += am[0].length;
      skipWs();
      if (src[i] !== '=') return fail(`Attribute "${am[0]}" has no value (XML requires name="value").`);
      i++;
      skipWs();
      const q = src[i];
      if (q !== '"' && q !== "'") return fail(`Attribute "${am[0]}" value must be quoted.`);
      const end = src.indexOf(q, i + 1);
      if (end === -1) return fail(`Attribute "${am[0]}" value is not closed.`);
      const value = src.slice(i + 1, end);
      if (value.includes('<')) return fail(`Attribute "${am[0]}" value contains "<".`, i);
      if (am[0] in attrs) return fail(`Attribute "${am[0]}" is repeated.`, i);
      attrs[am[0]] = decodeXmlText(value);
      i = end + 1;
    }
    if (i >= n) return fail(`Tag <${nm[0]}> is not closed.`, start);
    const selfClose = src[i] === '/';
    i += selfClose ? 2 : 1;
    if (stack.length === 1) { rootCount++; if (rootCount > 1) return fail('A document can have only one root element.', start); }
    const el = { name: nm[0], attrs, children: [], text: '', closed: selfClose };
    top.children.push(el);
    if (!selfClose) { if (stack.length > maxDepth) return fail('Elements are nested too deeply.', start); stack.push(el); }
  }
  if (stack.length > 1) return fail(`Element <${stack[stack.length - 1].name}> is never closed.`, n);
  if (rootCount === 0) return fail('The document has no root element.', 0);
  return { ok: true, root: root.children[0] };
}

export const childrenNamed = (el, name) => el.children.filter((c) => c.name === name || c.name.endsWith(`:${name}`));
export const childText = (el, name) => childrenNamed(el, name)[0]?.text.trim();
