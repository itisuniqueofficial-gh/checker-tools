// robots.txt parser and matcher following RFC 9309 (the Robots Exclusion Protocol) and Google's documented behavior:
// the group of the most specific matching user-agent is used, the longest matching rule wins and Allow wins a tie.

const KNOWN = new Set(['user-agent', 'allow', 'disallow', 'sitemap', 'crawl-delay', 'host', 'clean-param', 'request-rate', 'visit-time', 'content-signal']);
export const ROBOTS_MAX_BYTES = 500 * 1024; // Google ignores content beyond 500 KiB

/** RFC 9309 §2.2.1 / Google: the product token is the leading run of [A-Za-z_-]; matching is case-insensitive. */
export const productToken = (value) => (value.trim() === '*' ? '*' : (/^[A-Za-z_-]+/.exec(value.trim())?.[0] ?? '').toLowerCase());

/** Cut text at `max` UTF-8 bytes (crawlers stop reading there; RFC 9309 §2.5 requires at least 500 KiB to be parsed). */
function truncateBytes(text, max) {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length <= max) return { text, truncated: false };
  return { text: new TextDecoder().decode(bytes.subarray(0, max)).replace(/\uFFFD$/, ''), truncated: true };
}

export function parseRobots(input) {
  const { text, truncated } = truncateBytes(input, ROBOTS_MAX_BYTES);
  const clean = text.replace(/^\uFEFF/, '');
  const groups = [];
  const sitemaps = [];
  const issues = [];
  let current = null;
  let lastWasAgent = false;
  clean.split(/\r\n|\n|\r/).forEach((raw, idx) => {
    const lineNo = idx + 1;
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) return;
    const colon = line.indexOf(':');
    if (colon === -1) { issues.push({ line: lineNo, text: raw.trim(), problem: 'Line is not a "directive: value" pair and is ignored.' }); return; }
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === 'user-agent') {
      if (!lastWasAgent || !current) { current = { agents: [], rules: [], crawlDelay: null, line: lineNo, other: [] }; groups.push(current); }
      const token = productToken(value);
      if (token) current.agents.push(token);
      else issues.push({ line: lineNo, text: raw.trim(), problem: 'User-agent value has no valid product token (letters, "_" and "-") and matches no crawler.' });
      lastWasAgent = true;
      return;
    }
    lastWasAgent = false;
    if (key === 'sitemap') { sitemaps.push({ url: value, line: lineNo }); return; }
    if (!KNOWN.has(key)) {
      issues.push({ line: lineNo, text: raw.trim(), problem: key === 'noindex' ? 'Noindex in robots.txt is not supported by Google (since 2019). Use a robots meta tag or X-Robots-Tag header.' : `Unknown directive "${key}" is ignored by crawlers.` });
      return;
    }
    if (!current) { issues.push({ line: lineNo, text: raw.trim(), problem: `"${key}" appears before any User-agent line and is ignored.` }); return; }
    if (key === 'allow' || key === 'disallow') current.rules.push({ type: key, pattern: value, line: lineNo });
    else if (key === 'crawl-delay') current.crawlDelay = Number(value);
    else current.other.push({ key, value, line: lineNo });
  });
  return { groups, sitemaps, issues, bytes: new TextEncoder().encode(input).length, truncated };
}

/**
 * Normalise a path or pattern for comparison (RFC 9309 §2.2.2): percent-escapes of unreserved characters are decoded,
 * other escapes get uppercase hex, and non-ASCII characters are percent-encoded as UTF-8. `*` and `$` are untouched.
 */
export function normalizePath(value) {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch === '%' && /^[0-9A-Fa-f]{2}$/.test(value.slice(i + 1, i + 3))) {
      const code = parseInt(value.slice(i + 1, i + 3), 16);
      const c = String.fromCharCode(code);
      out += /[A-Za-z0-9\-._~]/.test(c) ? c : `%${value.slice(i + 1, i + 3).toUpperCase()}`;
      i += 2;
    } else if (ch.charCodeAt(0) > 0x7e || ch.charCodeAt(0) < 0x21) {
      const cp = value.codePointAt(i);
      const s = String.fromCodePoint(cp);
      if (cp > 0xffff) i++;
      out += [...new TextEncoder().encode(s)].map((b) => `%${b.toString(16).toUpperCase().padStart(2, '0')}`).join('');
    } else out += ch;
  }
  return out;
}

/**
 * Does a robots pattern match the start of `path`? `*` matches any run of characters and a trailing `$` anchors the
 * end. Iterative wildcard matching that only ever backtracks to the most recent `*`, so the work is bounded by
 * pattern length × path length; a hostile pattern such as `/*a*a*a*a*b` cannot cause the exponential backtracking an
 * equivalent RegExp can.
 */
export function patternMatches(pattern, path) {
  const anchored = pattern.endsWith('$');
  const pat = anchored ? pattern.slice(0, -1) : pattern;
  let p = 0;
  let s = 0;
  let star = -1;
  let mark = 0;
  while (s < path.length) {
    if (p < pat.length && pat[p] === '*') { star = p++; mark = s; continue; }
    if (p === pat.length && !anchored) return true; // pattern consumed: a prefix match is enough
    if (p < pat.length && pat[p] === path[s]) { p++; s++; continue; }
    if (star === -1) return false;
    p = star + 1;
    s = ++mark;
  }
  while (p < pat.length && pat[p] === '*') p++;
  return p === pat.length;
}

// Google documents that its specialised crawlers fall back to the Googlebot group when they have no group of their own.
const FALLBACK = { 'googlebot-image': 'googlebot', 'googlebot-news': 'googlebot', 'googlebot-video': 'googlebot' };

/** Pick the group for a crawler token: a group naming exactly that product token, a documented fallback, else "*". */
export function groupFor(parsed, token) {
  const t = productToken(token);
  const has = (a) => parsed.groups.some((g) => g.agents.includes(a));
  const agent = has(t) ? t : FALLBACK[t] && has(FALLBACK[t]) ? FALLBACK[t] : has('*') ? '*' : null;
  if (!agent) return { agent: null, rules: [], crawlDelay: null };
  const matching = parsed.groups.filter((g) => g.agents.includes(agent));
  return { agent, rules: matching.flatMap((g) => g.rules), crawlDelay: matching.find((g) => g.crawlDelay !== null)?.crawlDelay ?? null };
}

/** @returns {{allowed:boolean, rule:object|null, agent:string|null}} */
export function isAllowed(parsed, token, pathWithQuery) {
  const group = groupFor(parsed, token);
  let winner = null;
  const path = normalizePath(pathWithQuery);
  for (const rule of group.rules) {
    if (rule.pattern === '') continue; // an empty Allow or Disallow matches nothing
    const pattern = normalizePath(rule.pattern);
    if (!patternMatches(pattern, path)) continue;
    // specificity is the length of the whole pattern, `$` included (Google's reference matcher)
    const len = pattern.length;
    if (!winner || len > winner.len || (len === winner.len && rule.type === 'allow' && winner.rule.type === 'disallow')) winner = { len, rule };
  }
  return { allowed: !winner || winner.rule.type === 'allow', rule: winner?.rule ?? null, agent: group.agent };
}
