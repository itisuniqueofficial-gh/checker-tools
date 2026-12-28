// Robots directives from <meta name="robots"> and the X-Robots-Tag header, as documented by Google and Bing.
const WITH_VALUE = /^(max-snippet|max-image-preview|max-video-preview|unavailable_after|indexifembedded)\s*:/i;

export function parseDirectiveList(value) {
  const set = new Set();
  const values = {};
  for (const raw of String(value || '').split(',')) {
    const t = raw.trim().toLowerCase();
    if (!t) continue;
    const m = /^([a-z_-]+)\s*:\s*(.+)$/.exec(t);
    if (m && WITH_VALUE.test(t)) { set.add(m[1]); values[m[1]] = m[2]; } else set.add(t);
  }
  if (set.has('none')) { set.add('noindex'); set.add('nofollow'); }
  return { directives: set, values };
}

/** X-Robots-Tag may carry a leading bot name ("googlebot: noindex"); only entries for `bot` or without a name apply. */
export function xRobotsDirectives(headerValue, bot) {
  const applied = [];
  for (const line of [].concat(headerValue || [])) {
    const m = /^\s*([a-z0-9_-]+)\s*:\s*(.*)$/i.exec(line);
    const named = m && !WITH_VALUE.test(line.trim()) ? m : null;
    if (named) { if (named[1].toLowerCase() === bot.toLowerCase()) applied.push({ scope: named[1].toLowerCase(), value: named[2] }); } else applied.push({ scope: 'all', value: line });
  }
  return applied;
}

/**
 * Effective indexing directives for a crawler.
 * @param {object} page parsed HTML page (may be null for non-HTML)
 * @param {string|string[]|undefined} xRobots X-Robots-Tag header value(s)
 * @param {string} bot meta name of the crawler, e.g. 'googlebot'
 */
export function effectiveDirectives(page, xRobots, bot) {
  const sources = [];
  if (page) {
    for (const m of page.meta) {
      const name = (m.name || '').toLowerCase();
      if (name === 'robots' || name === bot.toLowerCase()) sources.push({ where: `<meta name="${name}">`, value: m.content || '' });
    }
  }
  for (const x of xRobotsDirectives(xRobots, bot)) sources.push({ where: `X-Robots-Tag${x.scope === 'all' ? '' : ` (${x.scope})`}`, value: x.value });
  const all = new Set();
  for (const s of sources) for (const d of parseDirectiveList(s.value).directives) all.add(d);
  return { noindex: all.has('noindex'), nofollow: all.has('nofollow'), noarchive: all.has('noarchive'), nosnippet: all.has('nosnippet'), directives: [...all], sources };
}
