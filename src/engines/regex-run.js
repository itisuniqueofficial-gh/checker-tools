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

/**
 * @param {{pattern:string, flags:string, text:string, replacement?:string, maxMatches?:number}} p
 * @returns {{ok:true, matches:object[], truncated:boolean, replaced:string|null, groupNames:string[]}|{ok:false, error:string}}
 */
export function runRegex({ pattern, flags, text, replacement = null, maxMatches = 1000 }) {
  const c = compileRegex(pattern, flags);
  if (!c.ok) return c;
  const re = c.regex;
  const global = re.global; // without g, JavaScript itself finds only the first match (also with y)
  const unicode = re.unicode || re.unicodeSets;
  const matches = [];
  let truncated = false;
  re.lastIndex = 0;
  for (;;) {
    const m = re.exec(text);
    if (!m) break;
    if (matches.length >= maxMatches) { truncated = true; break; }
    const groups = m.slice(1).map((value, i) => ({ index: i + 1, value: value ?? null, ...(m.indices?.[i + 1] ? { start: m.indices[i + 1][0], end: m.indices[i + 1][1] } : {}) }));
    matches.push({ match: m[0], index: m.index, end: m.index + m[0].length, groups, named: m.groups ? Object.fromEntries(Object.entries(m.groups)) : null });
    if (!global) break;
    // An empty match would repeat forever at the same position.
    if (m[0] === '') re.lastIndex = advance(text, re.lastIndex, unicode);
  }
  let replaced = null;
  if (replacement !== null && replacement !== undefined) {
    const re2 = new RegExp(pattern, flags.replace('d', ''));
    replaced = text.replace(re2, replacement);
  }
  const names = [...pattern.matchAll(/\(\?<([A-Za-z_$][\w$]*)>/g)].map((m) => m[1]);
  return { ok: true, matches, truncated, replaced, groupNames: [...new Set(names)] };
}
