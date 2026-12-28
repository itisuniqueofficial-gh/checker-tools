// robots.txt parser and matcher following RFC 9309 (the Robots Exclusion Protocol) and Google's documented behavior:
// the group of the most specific matching user-agent is used, the longest matching rule wins and Allow wins a tie.

const KNOWN = new Set(['user-agent', 'allow', 'disallow', 'sitemap', 'crawl-delay', 'host', 'clean-param', 'request-rate', 'visit-time', 'content-signal']);
export const ROBOTS_MAX_BYTES = 500 * 1024; // Google ignores content beyond 500 KiB

export function parseRobots(text) {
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
      current.agents.push(value.toLowerCase());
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
  return { groups, sitemaps, issues, bytes: new TextEncoder().encode(clean).length };
}

/** Convert a robots path pattern to a RegExp: `*` matches any run of characters and a trailing `$` anchors the end. */
function patternRegex(pattern) {
  const anchored = pattern.endsWith('$');
  const body = (anchored ? pattern.slice(0, -1) : pattern).split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*');
  return new RegExp(`^${body}${anchored ? '$' : ''}`);
}

/** Pick the group for a crawler token ("googlebot"): the longest agent string that is contained in the token, else "*". */
export function groupFor(parsed, token) {
  const t = token.toLowerCase();
  let best = null;
  let bestLen = -1;
  for (const g of parsed.groups) for (const a of g.agents) if (a !== '*' && a && t.includes(a) && a.length > bestLen) { bestLen = a.length; best = a; }
  const agent = best ?? '*';
  const matching = parsed.groups.filter((g) => g.agents.includes(agent));
  return matching.length ? { agent, rules: matching.flatMap((g) => g.rules), crawlDelay: matching.find((g) => g.crawlDelay !== null)?.crawlDelay ?? null } : { agent: null, rules: [], crawlDelay: null };
}

/** @returns {{allowed:boolean, rule:object|null, agent:string|null}} */
export function isAllowed(parsed, token, pathWithQuery) {
  const group = groupFor(parsed, token);
  let winner = null;
  for (const rule of group.rules) {
    if (rule.type === 'disallow' && rule.pattern === '') continue; // empty Disallow allows everything
    if (rule.pattern === '' ) continue;
    if (!patternRegex(rule.pattern).test(pathWithQuery)) continue;
    const len = rule.pattern.replace(/\$$/, '').length;
    if (!winner || len > winner.len || (len === winner.len && rule.type === 'allow' && winner.rule.type === 'disallow')) winner = { len, rule };
  }
  return { allowed: !winner || winner.rule.type === 'allow', rule: winner?.rule ?? null, agent: group.agent };
}
