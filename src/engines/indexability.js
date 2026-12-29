// Robots directives from <meta name="robots"> and the X-Robots-Tag header, as documented by Google and Bing.
const WITH_VALUE_KEYS = new Set(['max-snippet', 'max-image-preview', 'max-video-preview', 'unavailable_after', 'indexifembedded']);
const DIRECTIVES = new Set(['all', 'none', 'index', 'noindex', 'follow', 'nofollow', 'noarchive', 'nocache', 'nosnippet', 'notranslate', 'noimageindex', 'noimageai', 'noai', 'indexifembedded', 'noodp', 'noydir']);
const WEEKDAY = /^(mon|tue|wed|thu|fri|sat|sun)[a-z]*$/i;

/**
 * Split a directive list on commas, keeping the comma inside an `unavailable_after` RFC 850 / RFC 1123 date
 * ("unavailable_after: Wed, 25 Jun 2025 10:00:00 GMT") together with its value.
 */
function splitList(value) {
  const parts = [];
  for (const raw of String(value || '').split(',')) {
    const prev = parts[parts.length - 1];
    if (prev && /unavailable_after\s*:\s*[A-Za-z]+\s*$/i.test(prev) && WEEKDAY.test(prev.split(':').pop().trim())) parts[parts.length - 1] = `${prev},${raw}`;
    else parts.push(raw);
  }
  return parts.map((p) => p.trim()).filter(Boolean);
}

/**
 * @returns {{directives:Set<string>, values:Record<string,string>, expired:boolean}}
 * `expired` is true when an unavailable_after date has passed, which search engines treat as noindex.
 */
export function parseDirectiveList(value, now = Date.now()) {
  const set = new Set();
  const values = {};
  for (const part of splitList(value)) {
    const t = part.toLowerCase();
    const m = /^([a-z_-]+)\s*:\s*(.+)$/.exec(t);
    if (m && WITH_VALUE_KEYS.has(m[1])) { set.add(m[1]); values[m[1]] = part.slice(part.indexOf(':') + 1).trim(); } else set.add(t);
  }
  if (set.has('none')) { set.add('noindex'); set.add('nofollow'); }
  const until = values.unavailable_after ? Date.parse(values.unavailable_after) : NaN;
  const expired = Number.isFinite(until) && until <= now;
  if (expired) set.add('noindex');
  return { directives: set, values, expired };
}

/**
 * X-Robots-Tag entries that apply to `bot`. A header may carry a crawler name ("googlebot: noindex, nofollow"), which
 * scopes the directives after it up to the next crawler name. Several headers arrive joined with ", " by the Fetch
 * API, so the scope is tracked per comma-separated part, not per header string.
 */
export function xRobotsDirectives(headerValue, bot) {
  const applied = [];
  for (const header of [].concat(headerValue || [])) {
    let scope = 'all';
    let current = [];
    const flush = () => { if (current.length && (scope === 'all' || scope === bot.toLowerCase())) applied.push({ scope, value: current.join(', ') }); current = []; };
    for (const part of splitList(header)) {
      const m = /^([a-z0-9_-]+)\s*:\s*(.*)$/i.exec(part);
      const name = m?.[1].toLowerCase();
      if (m && !WITH_VALUE_KEYS.has(name) && !DIRECTIVES.has(name)) {
        flush();
        scope = name;
        if (m[2].trim()) current.push(m[2].trim());
      } else current.push(part);
    }
    flush();
  }
  return applied;
}

/**
 * Effective indexing directives for a crawler.
 * @param {object} page parsed HTML page (may be null for non-HTML)
 * @param {string|string[]|undefined} xRobots X-Robots-Tag header value(s)
 * @param {string} bot meta name of the crawler, e.g. 'googlebot'
 */
export function effectiveDirectives(page, xRobots, bot, now = Date.now()) {
  const sources = [];
  if (page) {
    for (const m of page.meta) {
      const name = (m.name || '').toLowerCase();
      if (name === 'robots' || name === bot.toLowerCase()) sources.push({ where: `<meta name="${name}">`, value: m.content || '' });
    }
  }
  for (const x of xRobotsDirectives(xRobots, bot)) sources.push({ where: `X-Robots-Tag${x.scope === 'all' ? '' : ` (${x.scope})`}`, value: x.value });
  const all = new Set();
  let expired = false;
  for (const s of sources) { const d = parseDirectiveList(s.value, now); expired ||= d.expired; for (const v of d.directives) all.add(v); }
  return { noindex: all.has('noindex'), nofollow: all.has('nofollow'), noarchive: all.has('noarchive'), nosnippet: all.has('nosnippet'), expired, directives: [...all], sources };
}
