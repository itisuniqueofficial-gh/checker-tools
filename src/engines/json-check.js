// A strict JSON (RFC 8259) parser written for diagnostics. JSON.parse reports errors differently in every engine and
// silently keeps the last of duplicate keys, so this scanner computes the exact offset itself, collects duplicate
// keys, and keeps the original text of numbers and strings so reformatting never changes a value (1.0 stays 1.0,
// 12345678901234567890 keeps all its digits).
//
// Nodes: { t: 'object', entries: [{ key, raw, node, at }] } | { t: 'array', items } | { t: 'string', raw, value }
//        | { t: 'number', raw } | { t: 'true' | 'false' | 'null' }, each with `at` (start offset).
import { positionOf } from './source-pos.js';

const MAX_DEPTH = 512;
const WS = new Set([' ', '\t', '\n', '\r']);
const ESCAPES = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

class JsonSyntaxError extends Error {
  constructor(message, at, hint) { super(message); this.at = at; this.hint = hint; }
}

/** @returns {{ok:true, root:object, duplicates:{key:string, at:number}[], bom:boolean}|{ok:false, error:{message:string, at:number, line:number, column:number, hint?:string}, bom:boolean}} */
export function parseJson(text) {
  const bom = text.charCodeAt(0) === 0xfeff;
  let i = bom ? 1 : 0;
  const duplicates = [];

  const fail = (message, at = i, hint) => { throw new JsonSyntaxError(message, at, hint); };
  const skipWs = () => {
    for (;;) {
      while (i < text.length && WS.has(text[i])) i++;
      if (text[i] === '/' && (text[i + 1] === '/' || text[i + 1] === '*')) fail('Comments are not allowed in JSON.', i, 'Remove the comment. Standard JSON has no comment syntax (JSON5 and JSONC do).');
      return;
    }
  };

  function parseString() {
    const start = i;
    i++;
    let value = '';
    for (;;) {
      if (i >= text.length) fail('The string is not closed (missing closing ").', start);
      const c = text[i];
      if (c === '"') { i++; return { t: 'string', raw: text.slice(start, i), value, at: start }; }
      if (c === '\\') {
        const e = text[i + 1];
        if (e === 'u') {
          const hex = text.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('Invalid \\u escape: four hexadecimal digits are required.', i);
          value += String.fromCharCode(parseInt(hex, 16));
          i += 6;
        } else if (e !== undefined && e in ESCAPES) { value += ESCAPES[e]; i += 2; }
        else fail(`Invalid escape sequence "\\${e ?? ''}".`, i, 'Valid escapes are \\" \\\\ \\/ \\b \\f \\n \\r \\t and \\uXXXX.');
      } else if (c < ' ') {
        fail(`A raw ${c === '\n' ? 'line break' : c === '\t' ? 'tab' : 'control character'} is not allowed inside a string.`, i, 'Write it as an escape such as \\n or \\t.');
      } else { value += c; i++; }
    }
  }

  function parseNumber() {
    const m = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
    m.lastIndex = i;
    const r = m.exec(text);
    if (!r) {
      if (text[i] === '-' ) fail('A "-" must be followed by a digit.', i);
      fail('Invalid number.', i);
    }
    const end = i + r[0].length;
    if (/[\d.]/.test(text[end] ?? '') || /^[eE]/.test(text[end] ?? '')) {
      if (text[end] === '.' && !/\d/.test(text[end + 1] ?? '')) fail('A decimal point must be followed by at least one digit.', end);
      if (/\d/.test(text[end]) && /^-?0$/.test(r[0])) fail('Numbers cannot have leading zeros.', i, 'Write 7 instead of 07, or quote the value as a string.');
      fail('Invalid number.', end);
    }
    const node = { t: 'number', raw: r[0], at: i };
    i = end;
    return node;
  }

  function parseValue(depth) {
    skipWs();
    const c = text[i];
    // `depth` is the number of containers already open, so the (MAX_DEPTH + 1)th nested array or object is the first refused.
    if ((c === '{' || c === '[') && depth >= MAX_DEPTH) fail(`Nesting is deeper than ${MAX_DEPTH} levels.`, i);
    if (c === undefined) fail('Unexpected end of input: a value is expected.', i);
    if (c === '{') return parseObject(depth);
    if (c === '[') return parseArray(depth);
    if (c === '"') return parseString();
    if (c === '-' || (c >= '0' && c <= '9')) return parseNumber();
    for (const word of ['true', 'false', 'null']) {
      if (text.startsWith(word, i) && !/[A-Za-z0-9_$]/.test(text[i + word.length] ?? '')) { const node = { t: word, at: i }; i += word.length; return node; }
    }
    if (c === "'") fail('Strings must use double quotes, not single quotes.', i);
    const word = /^[A-Za-z_$][\w$]*/.exec(text.slice(i, i + 32))?.[0];
    if (word === 'undefined' || word === 'NaN' || word === 'Infinity') fail(`${word} is not a JSON value.`, i, 'Use null, or write the value as a string.');
    if (word) fail(`Unexpected "${word}": JSON values are strings, numbers, true, false, null, objects and arrays.`, i);
    if (c === ',' || c === ']' || c === '}' || c === ':') fail(`Unexpected "${c}": a value is expected here.`, i);
    fail(`Unexpected character ${/^[\p{C}\p{Z}]$/u.test(String.fromCodePoint(text.codePointAt(i))) ? `U+${text.codePointAt(i).toString(16).toUpperCase().padStart(4, '0')}` : `"${String.fromCodePoint(text.codePointAt(i))}"`}.`, i);
    return null;
  }

  function parseArray(depth) {
    const node = { t: 'array', items: [], at: i };
    i++;
    skipWs();
    if (text[i] === ']') { i++; return node; }
    for (;;) {
      node.items.push(parseValue(depth + 1));
      skipWs();
      if (text[i] === ',') {
        const comma = i;
        i++;
        skipWs();
        if (text[i] === ']') fail('Trailing comma: JSON does not allow a comma before "]".', comma, 'Delete the comma after the last item.');
        continue;
      }
      if (text[i] === ']') { i++; return node; }
      if (i >= text.length) fail('Unexpected end of input: the array is not closed with "]".', i);
      fail(`Expected "," or "]" after the array item but found "${text[i]}".`, i, text[i] === '"' || /[\w[{-]/.test(text[i]) ? 'A comma may be missing between items.' : undefined);
    }
  }

  function parseObject(depth) {
    const node = { t: 'object', entries: [], at: i };
    const seen = new Set();
    i++;
    skipWs();
    if (text[i] === '}') { i++; return node; }
    for (;;) {
      skipWs();
      if (text[i] === '}') fail('Trailing comma: JSON does not allow a comma before "}".', text.lastIndexOf(',', i), 'Delete the comma after the last property.');
      if (text[i] !== '"') {
        if (i >= text.length) fail('Unexpected end of input: the object is not closed with "}".', i);
        if (text[i] === "'") fail('Property names must use double quotes, not single quotes.', i);
        if (/[A-Za-z_$]/.test(text[i] ?? '')) fail('Property names must be double-quoted strings (found an unquoted name).', i, 'Wrap the name in double quotes.');
        fail(`Expected a double-quoted property name but found "${text[i]}".`, i);
      }
      const key = parseString();
      skipWs();
      if (text[i] !== ':') fail(i >= text.length ? 'Unexpected end of input: ":" is expected after the property name.' : `Expected ":" after the property name but found "${text[i]}".`, i);
      i++;
      const value = parseValue(depth + 1);
      if (seen.has(key.value)) duplicates.push({ key: key.value, at: key.at });
      seen.add(key.value);
      node.entries.push({ key: key.value, raw: key.raw, node: value, at: key.at });
      skipWs();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === '}') { i++; return node; }
      if (i >= text.length) fail('Unexpected end of input: the object is not closed with "}".', i);
      fail(`Expected "," or "}" after the property value but found "${text[i]}".`, i, text[i] === '"' ? 'A comma may be missing between properties.' : undefined);
    }
  }

  try {
    skipWs();
    if (i >= text.length) fail('The input is empty: JSON needs a value.', i);
    const root = parseValue(0);
    skipWs();
    if (i < text.length) fail(`Unexpected "${text[i]}" after the end of the JSON value.`, i, 'A JSON document holds exactly one value. For several, wrap them in an array.');
    return { ok: true, root, duplicates, bom };
  } catch (e) {
    if (!(e instanceof JsonSyntaxError)) throw e;
    return { ok: false, bom, error: { message: e.message, at: e.at, ...positionOf(text, e.at), ...(e.hint ? { hint: e.hint } : {}) } };
  }
}

/** Serialise a parsed tree. indent 0 gives the minified form. Number and string text is preserved exactly. */
export function stringifyNode(node, { indent = 2, sortKeys = false } = {}) {
  const pad = (n) => (indent ? `\n${' '.repeat(indent * n)}` : '');
  const sep = indent ? ': ' : ':';
  // An explicit stack-free recursion limit is not needed: parseJson caps depth at MAX_DEPTH.
  const walk = (n, level) => {
    switch (n.t) {
      case 'object': {
        if (!n.entries.length) return '{}';
        const entries = sortKeys ? [...n.entries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)) : n.entries;
        return `{${entries.map((e) => `${pad(level + 1)}${e.raw}${sep}${walk(e.node, level + 1)}`).join(',')}${pad(level)}}`;
      }
      case 'array':
        if (!n.items.length) return '[]';
        return `[${n.items.map((x) => `${pad(level + 1)}${walk(x, level + 1)}`).join(',')}${pad(level)}]`;
      case 'string': case 'number': return n.raw;
      default: return n.t;
    }
  };
  return walk(node, 0);
}

const TYPE_NAMES = { object: 'object', array: 'array', string: 'string', number: 'number', true: 'boolean', false: 'boolean', null: 'null' };

/** Counts for the stats table. */
export function jsonStats(root) {
  // depth counts levels of nested arrays and objects: a bare value has depth 0.
  const stats = { rootType: TYPE_NAMES[root.t], depth: 0, objects: 0, arrays: 0, strings: 0, numbers: 0, booleans: 0, nulls: 0, keys: 0, uniqueKeys: 0 };
  const names = new Set();
  const stack = [[root, 1]];
  while (stack.length) {
    const [n, d] = stack.pop();
    if (n.t === 'object' || n.t === 'array') stats.depth = Math.max(stats.depth, d);
    if (n.t === 'object') { stats.objects++; for (const e of n.entries) { stats.keys++; names.add(e.key); stack.push([e.node, d + 1]); } }
    else if (n.t === 'array') { stats.arrays++; for (const x of n.items) stack.push([x, d + 1]); }
    else if (n.t === 'string') stats.strings++;
    else if (n.t === 'number') stats.numbers++;
    else if (n.t === 'null') stats.nulls++;
    else stats.booleans++;
  }
  stats.uniqueKeys = names.size;
  return stats;
}
