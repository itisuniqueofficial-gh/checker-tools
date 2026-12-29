// Small, dependency-free HTML scanner for SEO and security analysis. It is not a full HTML5 parser: it tokenizes tags and
// attributes (quoted values, comments, raw-text elements) well enough to extract what the checkers need, and it runs unchanged
// in Workers, Node and the browser. It never builds a DOM and never executes anything.

import { decodeHtmlEntities } from './entities.js';

/** Decodes character references (named and numeric); unknown ones are left as written. */
export function decodeEntities(s) {
  return decodeHtmlEntities(s);
}

const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title']);
const ATTR_RE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function parseAttrs(src) {
  const attrs = {};
  ATTR_RE.lastIndex = 0;
  let m;
  while ((m = ATTR_RE.exec(src))) {
    const name = m[1].toLowerCase();
    if (!(name in attrs)) attrs[name] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return attrs;
}

const collapse = (s) => s.replace(/\s+/g, ' ').trim();

/**
 * @param {string} html
 * @returns {object} extracted page model; see the return statement for the fields
 */
export function parseHtml(html) {
  const out = {
    doctype: null, lang: null, htmlAttrs: {}, title: null, titleCount: 0, base: null, meta: [], links: [], headings: [], images: [], anchors: [],
    scripts: [], styles: [], iframes: [], forms: [], media: [], resources: [], microdata: [], rdfa: [], inlineHandlers: 0, text: '', hasBody: false, tagCount: 0,
  };
  const textParts = [];
  let i = 0;
  const n = html.length;
  let inHead = false;
  let skipText = 0; // depth inside script/style/noscript/template
  // Depth inside <svg>/<math>: their <title> is an accessible name for the graphic, not the document title.
  let foreignDepth = 0;
  let heading = null; // {level, text, start}
  let anchor = null;
  let button = null;

  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt === -1) { addText(html.slice(i)); break; }
    if (lt > i) addText(html.slice(i, lt));
    i = lt;
    if (html.startsWith('<!--', i)) { const end = html.indexOf('-->', i + 4); i = end === -1 ? n : end + 3; continue; }
    if (html[i + 1] === '!' || html[i + 1] === '?') {
      const end = html.indexOf('>', i);
      if (/^<!doctype/i.test(html.slice(i, i + 9))) out.doctype = html.slice(i, end === -1 ? i + 40 : end + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    const close = html[i + 1] === '/';
    const m = /^<\/?([a-zA-Z][a-zA-Z0-9:-]*)/.exec(html.slice(i, i + 64));
    if (!m) { addText('<'); i += 1; continue; }
    const name = m[1].toLowerCase();
    // find tag end, honouring quoted attribute values that may contain '>'
    let j = i + m[0].length;
    let quote = null;
    while (j < n) {
      const c = html[j];
      if (quote) { if (c === quote) quote = null; } else if (c === '"' || c === "'") quote = c; else if (c === '>') break;
      j++;
    }
    const rawAttrs = html.slice(i + m[0].length, j);
    const selfClosing = /\/\s*$/.test(rawAttrs);
    const attrSrc = rawAttrs.replace(/\/\s*$/, '');
    i = j + 1;
    out.tagCount++;

    if (close) { onClose(name); continue; }
    const attrs = parseAttrs(attrSrc);
    for (const k of Object.keys(attrs)) if (k.startsWith('on') && k.length > 2) out.inlineHandlers++;
    if ('itemscope' in attrs) out.microdata.push(attrs.itemtype || '');
    if (attrs.typeof !== undefined && attrs.property === undefined) out.rdfa.push(attrs.typeof);
    let raw = null;
    if (RAW_TEXT.has(name)) {
      const re = new RegExp(`</${name}\\s*>`, 'i');
      const rest = html.slice(i);
      const end = rest.search(re);
      raw = end === -1 ? rest : rest.slice(0, end);
      i += end === -1 ? rest.length : end + rest.match(re)[0].length;
    }
    if ((name === 'svg' || name === 'math') && !selfClosing) foreignDepth++;
    onOpen(name, attrs, raw);
  }
  out.text = collapse(textParts.join(' '));
  return out;

  function addText(t) {
    if (!t) return;
    const decoded = decodeEntities(t);
    if (heading) heading.text += decoded;
    if (anchor) anchor.text += decoded;
    if (button) button.text += decoded;
    if (!inHead && skipText === 0) textParts.push(decoded);
  }

  function onOpen(name, attrs, raw) {
    switch (name) {
      case 'html': out.lang = attrs.lang ?? null; out.htmlAttrs = attrs; break;
      case 'head': inHead = true; break;
      case 'body': out.hasBody = true; inHead = false; break;
      case 'title': if (foreignDepth > 0 || skipText > 0) break; out.titleCount++; if (out.title === null) out.title = collapse(decodeEntities(raw || '')); break;
      case 'base': if (out.base === null) out.base = attrs.href ?? ''; break;
      case 'meta': out.meta.push(attrs); break;
      case 'link': out.links.push(attrs); if (attrs.href) out.resources.push({ tag: 'link', attr: 'href', url: attrs.href, rel: attrs.rel || '' }); break;
      case 'script':
        out.scripts.push({ ...attrs, inline: !attrs.src, text: attrs.src ? '' : raw || '' });
        if (attrs.src) out.resources.push({ tag: 'script', attr: 'src', url: attrs.src });
        break;
      case 'style': out.styles.push({ ...attrs, text: raw || '' }); break;
      case 'img': {
        // Content of <template> is inert and <noscript> is not rendered when scripts run (browsers, Google's renderer), so
        // images there are not page images (typical case: a tracking pixel in <noscript>).
        if (skipText > 0) break;
        out.images.push({ src: attrs.src ?? null, srcset: attrs.srcset ?? null, alt: 'alt' in attrs ? attrs.alt : null, width: attrs.width ?? null, height: attrs.height ?? null, loading: attrs.loading ?? null, role: attrs.role ?? null, ariaHidden: attrs['aria-hidden'] ?? null, insideAnchor: Boolean(anchor) });
        if (attrs.src) out.resources.push({ tag: 'img', attr: 'src', url: attrs.src });
        break;
      }
      case 'a': anchor = { href: attrs.href ?? null, rel: attrs.rel || '', target: attrs.target || '', text: '', title: attrs.title || '', ariaLabel: attrs['aria-label'] || '', hasImage: false }; out.anchors.push(anchor); break;
      case 'iframe': out.iframes.push(attrs); if (attrs.src) out.resources.push({ tag: 'iframe', attr: 'src', url: attrs.src }); break;
      case 'form': out.forms.push(attrs); if (attrs.action) out.resources.push({ tag: 'form', attr: 'action', url: attrs.action }); break;
      case 'video': case 'audio': case 'source': case 'embed': case 'object': case 'track': {
        const url = attrs.src || attrs.data;
        out.media.push({ tag: name, ...attrs });
        if (url) out.resources.push({ tag: name, attr: attrs.src ? 'src' : 'data', url });
        break;
      }
      case 'button': button = { text: '' }; break;
      case 'noscript': skipText++; break;
      case 'template': skipText++; break;
      default:
        if (/^h[1-6]$/.test(name) && skipText === 0) { heading = { level: Number(name[1]), text: '' }; out.headings.push(heading); }
    }
    if (name === 'img' && anchor) anchor.hasImage = true;
  }

  function onClose(name) {
    if (name === 'head') inHead = false;
    else if (name === 'svg' || name === 'math') foreignDepth = Math.max(0, foreignDepth - 1);
    else if (name === 'a' && anchor) { anchor.text = collapse(anchor.text); anchor = null; }
    else if (/^h[1-6]$/.test(name) && heading) { heading.text = collapse(heading.text); heading = null; }
    else if (name === 'button') button = null;
    else if (name === 'noscript') { skipText = Math.max(0, skipText - 1); }
    else if (name === 'template') skipText = Math.max(0, skipText - 1);
  }
}

/** Meta tag value by name or property (case-insensitive); returns the first match. */
export function metaContent(page, key) {
  const k = key.toLowerCase();
  const m = page.meta.find((x) => (x.name || '').toLowerCase() === k || (x.property || '').toLowerCase() === k);
  return m ? m.content ?? '' : null;
}
export const metaAll = (page, key) => page.meta.filter((x) => (x.name || '').toLowerCase() === key.toLowerCase() || (x.property || '').toLowerCase() === key.toLowerCase());

/**
 * URLs of a srcset attribute, parsed as the HTML standard does: a candidate URL is a run of non-whitespace (it may contain
 * commas, as image CDNs use them in paths), trailing commas end it, and descriptors follow whitespace up to the next comma.
 */
export function srcsetUrls(srcset) {
  const out = [];
  const s = String(srcset ?? '');
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /[\s,]/.test(s[i])) i++;
    if (i >= s.length) break;
    let j = i;
    while (j < s.length && !/\s/.test(s[j])) j++;
    let url = s.slice(i, j);
    const endsCandidate = /,+$/.test(url);
    url = url.replace(/,+$/, '');
    if (url) out.push(url);
    i = j;
    if (!endsCandidate) {
      // skip descriptors (inside parentheses commas do not separate candidates)
      let depth = 0;
      while (i < s.length && (depth > 0 || s[i] !== ',')) { if (s[i] === '(') depth++; else if (s[i] === ')') depth = Math.max(0, depth - 1); i++; }
    }
  }
  return out;
}

/** Resolve a possibly relative reference against a base URL; returns null when unparseable or non-http(s). */
export function resolveUrl(ref, base) {
  if (ref === null || ref === undefined) return null;
  try {
    const u = new URL(String(ref).trim(), base);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
  } catch { return null; }
}
