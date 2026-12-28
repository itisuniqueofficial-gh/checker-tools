// Runs a JavaScript regular expression against text and returns plain data. It is deliberately free of DOM and Worker
// code: src/client-tools/regex-worker.js runs it off the main thread so catastrophic backtracking cannot freeze the page.
export const VALID_FLAGS = 'dgimsuvy';

/** Checks the pattern/flags by compiling them. Compiling never backtracks, so this is safe on the main thread. */
export function compileRegex(pattern, flags) {
  if (/[^dgimsuvy]/.test(flags) || new Set(flags).size !== flags.length) {
    const bad = [...flags].find((f, i) => !VALID_FLAGS.includes(f) || flags.indexOf(f) !== i);
    return { ok: false, error: `Invalid flag "${bad}". Valid flags are d, g, i, m, s, u, v, y, each at most once.` };
  }
  try { return { ok: true, regex: new RegExp(pattern, flags) }; } catch (e) { return { ok: false, error: e.message }; }
}

const advance = (text, index, unicode) => {
  if (unicode && index < text.length) { const cp = text.codePointAt(index); return index + (cp > 0xffff ? 2 : 1); }
  return index + 1;
};

/** Longest match or group string handed back to the page. The full length is always reported separately. */
export const MAX_STRING = 300;
/** Total characters of match and group text one run may return, so 1,000 matches with many groups cannot reach hundreds of MB. */
export const MAX_LISTED_CHARS = 1_000_000;
/** Longest replacement preview. A replacement such as $`$'$& repeated can multiply the text by the match count. */
export const MAX_REPLACED = 1_000_000;

// Cut on a code point boundary so a surrogate pair is never split into an unpaired half.
const clip = (s) => {
  if (s.length <= MAX_STRING) return s;
  const last = s.charCodeAt(MAX_STRING - 1);
  return s.slice(0, last >= 0xd800 && last < 0xdc00 ? MAX_STRING - 1 : MAX_STRING);
};

/**
 * ECMAScript GetSubstitution ($$, $&, $`, $', $n, $nn, $<name>). It is implemented here instead of calling String.replace
 * so that the size of the output can be bounded while it is built; String.replace has no such limit.
 */
function expand(template, m, text) {
  if (!template.includes('$')) return template;
  const caps = m.length - 1;
  const end = m.index + m[0].length;
  let out = '';
  for (let i = 0; i < template.length; i++) {
    const ch = template[i];
    if (ch !== '$' || i === template.length - 1) { out += ch; continue; }
    const n = template[i + 1];
    if (n === '$') { out += '$'; i++; } else if (n === '&') { out += m[0]; i++; } else if (n === '`') { out += text.slice(0, m.index); i++; } else if (n === "'") { out += text.slice(end); i++; } else if (n >= '0' && n <= '9') {
      const two = /^\d\d/.exec(template.slice(i + 1, i + 3));
      let digits = 0;
      let idx = 0;
      if (two && Number(two[0]) >= 1 && Number(two[0]) <= caps) { digits = 2; idx = Number(two[0]); } else if (Number(n) >= 1 && Number(n) <= caps) { digits = 1; idx = Number(n); }
      if (digits) { out += m[idx] ?? ''; i += digits; } else out += '$';
    } else if (n === '<' && m.groups) {
      const close = template.indexOf('>', i + 2);
      if (close === -1) { out += '$'; continue; }
      out += m.groups[template.slice(i + 2, close)] ?? '';
      i = close;
    } else out += '$';
  }
  return out;
}

/** Names of all named groups, read from the compiled pattern itself (so Unicode names work and escaped text is not mistaken for a group). */
function groupNamesOf(pattern, flags) {
  try {
    const probe = new RegExp(`(?:${pattern})|`, flags.replace(/[gyd]/g, ''));
    return Object.keys(probe.exec('')?.groups ?? {});
  } catch { return []; }
}

/**
 * @param {{pattern:string, flags:string, text:string, replacement?:string, maxMatches?:number}} p
 * @returns {{ok:true, matches:object[], truncated:boolean, truncatedBy:string|null, replaced:string|null, replacedTruncated:boolean, groupNames:string[]}|{ok:false, error:string}}
 */
export function runRegex({ pattern, flags, text, replacement = null, maxMatches = 1000 }) {
  const c = compileRegex(pattern, flags);
  if (!c.ok) return c;
  const re = c.regex;
  const global = re.global; // without g, JavaScript itself finds only the first match (also with y)
  const unicode = re.unicode || re.unicodeSets;
  const wantReplace = replacement !== null && replacement !== undefined;
  const matches = [];
  let truncated = false;
  let truncatedBy = null;
  let listed = 0;
  let replaced = wantReplace ? '' : null;
  let replacedTruncated = false;
  let copiedTo = 0; // text before this offset is already in `replaced`
  re.lastIndex = 0;
  for (;;) {
    const m = re.exec(text);
    if (!m) break;
    if (matches.length >= maxMatches) { truncated = true; truncatedBy = 'count'; break; }
    if (listed > MAX_LISTED_CHARS) { truncated = true; truncatedBy = 'size'; break; }
    const groups = m.slice(1).map((value, i) => ({ index: i + 1, value: value == null ? null : clip(value), ...(value != null && value.length > MAX_STRING ? { length: value.length } : {}), ...(m.indices?.[i + 1] ? { start: m.indices[i + 1][0], end: m.indices[i + 1][1] } : {}) }));
    const named = m.groups ? Object.fromEntries(Object.entries(m.groups).map(([k, v]) => [k, v === undefined ? undefined : clip(v)])) : null;
    listed += m[0].length > MAX_STRING ? MAX_STRING : m[0].length;
    for (const g of groups) listed += g.value ? g.value.length : 0;
    matches.push({ match: clip(m[0]), ...(m[0].length > MAX_STRING ? { length: m[0].length } : {}), index: m.index, end: m.index + m[0].length, groups, named });
    if (wantReplace && !replacedTruncated) {
      if (replaced.length > MAX_REPLACED) replacedTruncated = true;
      else { replaced += text.slice(copiedTo, m.index) + expand(replacement, m, text); copiedTo = m.index + m[0].length; }
    }
    if (!global) break;
    // An empty match would repeat forever at the same position.
    if (m[0] === '') re.lastIndex = advance(text, re.lastIndex, unicode);
  }
  if (wantReplace) {
    // Matches beyond the cap are not replaced in the preview, so the tail is left out rather than shown as if it were final.
    if (!truncated && !replacedTruncated) replaced += text.slice(copiedTo);
    else replacedTruncated = true;
    if (replaced.length > MAX_REPLACED) replaced = replaced.slice(0, MAX_REPLACED);
  }
  return { ok: true, matches, truncated, truncatedBy, replaced, replacedTruncated, groupNames: groupNamesOf(pattern, flags) };
}
