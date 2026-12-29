// An HTML structure checker. It is NOT a conformance checker for the HTML Living Standard: it tokenizes the markup
// with positions and reports the structural mistakes that break pages in practice (unclosed and mis-nested tags,
// invalid parent/child combinations, duplicate ids and attributes, obsolete elements, missing document essentials).
// It never builds a DOM and never executes anything, so it runs in browsers, workers and Node.
// (The full html-validate package was evaluated and rejected: its schema compiler needs eval, which the site CSP forbids.)
import { lineStarts, positionIn } from './source-pos.js';

const VOID = new Set('area base br col embed hr img input link meta param source track wbr'.split(' '));
const RAW_TEXT = new Set(['script', 'style']);
const RCDATA = new Set(['textarea', 'title']);
const OBSOLETE = new Set('acronym applet basefont bgsound big blink center dir font frame frameset isindex keygen listing marquee menuitem multicol nextid nobr noembed noframes plaintext rb rtc spacer strike tt xmp'.split(' '));
const KNOWN = new Set(`a abbr address area article aside audio b base bdi bdo blockquote body br button canvas caption cite code col colgroup data datalist dd del details dfn dialog div dl dt em embed fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hgroup hr html i iframe img input ins kbd label legend li link main map mark menu meta meter nav noscript object ol optgroup option output p param picture pre progress q rp rt ruby s samp script search section select slot small source span strong style sub summary sup table tbody td template textarea tfoot th thead time title tr track u ul var video wbr svg math`.split(' '));
// Elements whose end tag may be omitted (HTML spec "optional tags"). Closing them implicitly is valid, not an error.
const OPTIONAL_END = new Set('html head body p li dt dd tr td th thead tbody tfoot option optgroup colgroup caption rp rt'.split(' '));
// Elements that close an open <p> when they start (the browser inserts </p> itself, which surprises authors).
const CLOSES_P = new Set('address article aside blockquote details dialog div dl fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hgroup hr main menu nav ol p pre search section table ul'.split(' '));
const PHRASING_ONLY = new Set('abbr b bdi bdo cite code data dfn em i kbd label mark q s samp small span strong sub sup time u var'.split(' '));
const FLOW_BLOCKS = new Set('address article aside blockquote div dl fieldset figure footer form h1 h2 h3 h4 h5 h6 header hr main nav ol p pre section table ul'.split(' '));
const CLOSES = { li: ['li'], dt: ['dt', 'dd'], dd: ['dt', 'dd'], tr: ['td', 'th', 'tr'], td: ['td', 'th'], th: ['td', 'th'], thead: ['td', 'th', 'tr', 'thead', 'tbody', 'tfoot'], tbody: ['td', 'th', 'tr', 'thead', 'tbody', 'tfoot'], tfoot: ['td', 'th', 'tr', 'thead', 'tbody'], option: ['option'], optgroup: ['option', 'optgroup'], body: ['head'] };
const PARENTS = {
  li: ['ul', 'ol', 'menu'], dt: ['dl', 'div'], dd: ['dl', 'div'], tr: ['table', 'thead', 'tbody', 'tfoot'], td: ['tr'], th: ['tr'],
  thead: ['table'], tbody: ['table'], tfoot: ['table'], caption: ['table'], colgroup: ['table'], option: ['select', 'datalist', 'optgroup'], optgroup: ['select'],
  figcaption: ['figure'], legend: ['fieldset'], summary: ['details'], source: ['picture', 'audio', 'video'], track: ['audio', 'video'],
};
const OBSOLETE_ATTRS = { align: 'use CSS text-align or margin', bgcolor: 'use CSS background-color', valign: 'use CSS vertical-align', cellpadding: 'use CSS padding', cellspacing: 'use CSS border-spacing', nowrap: 'use CSS white-space', hspace: 'use CSS margin', vspace: 'use CSS margin', background: 'use CSS background-image', frameborder: 'use CSS border', marginwidth: 'use CSS margin', marginheight: 'use CSS margin', clear: 'use CSS clear', compact: 'use CSS', language: 'omit it; script type defaults to JavaScript', charset: null };
// Attributes that always need a value to mean anything (a bare `href` or `class` is almost certainly a typo).
const NEEDS_VALUE = new Set('href src id class name for rel type content action method style title lang srcset sizes media target role'.split(' '));
const BOOLEAN = new Set('allowfullscreen async autofocus autoplay checked controls default defer disabled formnovalidate hidden inert ismap itemscope loop multiple muted nomodule novalidate open playsinline readonly required reversed selected'.split(' '));

/**
 * @param {string} html
 * @returns {{ issues: {severity:'error'|'warning'|'info', rule:string, message:string, line:number, column:number, at:number}[], stats: object }}
 */
export function checkHtml(html) {
  const issues = [];
  // A line table makes each issue's position a binary search; rescanning the text per issue is quadratic on inputs with many issues.
  const starts = lineStarts(html);
  const pos = (at) => positionIn(starts, html.length, at);
  const add = (severity, rule, message, at) => issues.push({ severity, rule, message, at, ...pos(at) });
  const ids = new Map();
  const labelFor = [];
  const stats = { elements: 0, comments: 0, maxDepth: 0, forms: 0, images: 0, links: 0, scripts: 0, doctype: null, hasHtml: false, hasHead: false, hasBody: false, title: null, lang: null, charset: false };
  const stack = []; // open elements { name, at, foreign }
  // Counters kept next to the stack so "is an <a> open?" and "are we inside SVG?" are O(1). Scanning the stack on every
  // start tag made deeply nested input quadratic (60,000 nested divs took about a minute).
  const openCount = new Map();
  let foreignOpen = 0;
  const push = (el) => { stack.push(el); openCount.set(el.name, (openCount.get(el.name) ?? 0) + 1); if (el.foreign) foreignOpen++; };
  const pop = () => { const el = stack.pop(); openCount.set(el.name, openCount.get(el.name) - 1); if (el.foreign) foreignOpen--; return el; };
  const strayText = []; // text outside any element; only a problem in a full document, which is known at the end
  let i = 0;
  const n = html.length;
  let sawDoctype = false;
  let titleAt = -1;
  let rootCount = 0;

  // Pops stack entries down to (and including) index `to`; entries that are not allowed to end implicitly are errors.
  const closeTo = (to, byEndTag) => {
    while (stack.length > to + 1) {
      const el = pop();
      if (el.foreign || !OPTIONAL_END.has(el.name)) add('error', 'unclosed-element', `<${el.name}> is not closed before ${byEndTag ? `</${byEndTag}>` : 'the end of its parent'}.`, el.at);
    }
    pop();
  };

  while (i < n) {
    if (html[i] !== '<') {
      const next = html.indexOf('<', i);
      const end = next === -1 ? n : next;
      const text = html.slice(i, end);
      // "&name" without ";" is an ambiguous ampersand (a lone "&" before a space is allowed).
      for (const m of text.matchAll(/&([A-Za-z][A-Za-z0-9]*)(?![A-Za-z0-9;])/g)) {
        if (m[1].length > 1) add('warning', 'ambiguous-ampersand', `"&${m[1]}" has no closing ";". Write &amp; for a literal ampersand.`, i + m.index);
      }
      if (!stack.length && text.trim()) strayText.push(i + text.search(/\S/));
      i = end;
      continue;
    }
    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4);
      stats.comments++;
      if (end === -1) { add('error', 'unclosed-comment', 'Comment is not closed with -->.', i); break; }
      i = end + 3;
      continue;
    }
    if (html.startsWith('<![CDATA[', i)) {
      const end = html.indexOf(']]>', i);
      if (!foreignOpen) add('error', 'cdata-in-html', 'CDATA sections are only allowed in SVG and MathML, not in HTML content.', i);
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (/^<!doctype/i.test(html.slice(i, i + 9))) {
      const end = html.indexOf('>', i);
      const text = html.slice(i, end === -1 ? n : end + 1);
      if (sawDoctype) add('error', 'duplicate-doctype', 'More than one doctype.', i);
      else if (i > 0 && html.slice(0, i).trim()) add('error', 'doctype-position', 'The doctype must come first in the document.', i);
      sawDoctype = true;
      stats.doctype = text;
      if (!/^<!doctype\s+html\s*>$/i.test(text.replace(/\s+/g, ' '))) add('warning', 'obsolete-doctype', `Legacy doctype ${text.slice(0, 60)}. Use <!doctype html>.`, i);
      if (end === -1) { add('error', 'unclosed-doctype', 'Doctype is not closed with >.', i); break; }
      i = end + 1;
      continue;
    }
    if (html.startsWith('<?', i)) { add('warning', 'processing-instruction', 'Processing instructions (<? ... ?>) are not part of HTML; browsers treat them as comments.', i); const end = html.indexOf('>', i); i = end === -1 ? n : end + 1; continue; }
    if (html.startsWith('<!', i)) { add('error', 'bogus-markup', 'Invalid markup declaration. Comments start with <!-- and the doctype is <!doctype html>.', i); const end = html.indexOf('>', i); i = end === -1 ? n : end + 1; continue; }

    // End tag
    if (html[i + 1] === '/') {
      const m = /^<\/([A-Za-z][^\s/>]*)\s*>/.exec(html.slice(i, i + 200));
      if (!m) {
        if (/^<\/[A-Za-z]/.test(html.slice(i, i + 3))) add('error', 'malformed-end-tag', 'Malformed end tag: it must look like </name>.', i);
        else add('error', 'stray-lt', '"</" is not followed by a tag name.', i);
        const end = html.indexOf('>', i);
        i = end === -1 ? n : end + 1;
        continue;
      }
      const name = m[1].toLowerCase();
      const at = i;
      i += m[0].length;
      if (VOID.has(name)) { add('error', 'void-end-tag', `</${name}> is not allowed: <${name}> is a void element and has no end tag.`, at); continue; }
      let idx = -1;
      if (openCount.get(name) > 0) for (let k = stack.length - 1; k >= 0; k--) if (stack[k].name === name) { idx = k; break; }
      if (idx === -1) {
        if (name === 'p') add('error', 'stray-end-tag', 'Unexpected </p> with no open <p> (a browser would insert an empty paragraph).', at);
        else add('error', 'stray-end-tag', `Unexpected </${name}>: there is no open <${name}> to close.`, at);
        continue;
      }
      closeTo(idx, name);
      continue;
    }

    // Start tag
    const nameMatch = /^<([A-Za-z][^\s/>]*)/.exec(html.slice(i, i + 200));
    if (!nameMatch) {
      add('warning', 'stray-lt', '"<" does not start a tag. Write &lt; for a literal "<".', i);
      i++;
      continue;
    }
    const tagAt = i;
    const rawName = nameMatch[1];
    const name = rawName.toLowerCase();
    i += nameMatch[0].length;
    const attrs = [];
    let selfClose = false;
    let closed = false;
    let aborted = false;
    for (;;) {
      while (i < n && /\s/.test(html[i])) i++;
      if (i >= n) break;
      if (html[i] === '>') { i++; closed = true; break; }
      if (html[i] === '/' && html[i + 1] === '>') { selfClose = true; i += 2; closed = true; break; }
      if (html[i] === '/') { i++; continue; }
      const am = /^[^\s"'<>/=]+/.exec(html.slice(i, i + 300));
      if (!am) { add('error', 'invalid-attribute', `Unexpected "${html[i]}" inside the <${name}> tag.`, i); i++; continue; }
      const aName = am[0];
      const aAt = i;
      i += aName.length;
      let j = i;
      while (j < n && /\s/.test(html[j])) j++;
      let value = null;
      if (html[j] === '=') {
        j++;
        while (j < n && /\s/.test(html[j])) j++;
        const q = html[j];
        if (q === '"' || q === "'") {
          const end = html.indexOf(q, j + 1);
          if (end === -1) { add('error', 'unclosed-attribute-value', `The value of "${aName}" is not closed (missing ${q}).`, j); aborted = true; break; }
          value = html.slice(j + 1, end);
          i = end + 1;
        } else {
          const um = /^[^\s>]*/.exec(html.slice(j, j + 2000));
          value = um[0];
          if (/["'<=`]/.test(value)) add('error', 'invalid-unquoted-value', `Unquoted value of "${aName}" contains characters that need quotes.`, j);
          if (value === '') add('error', 'missing-attribute-value', `Attribute "${aName}" has "=" but no value.`, aAt);
          i = j + value.length;
        }
      }
      attrs.push({ name: aName.toLowerCase(), value, at: aAt });
    }
    if (!closed) { if (!aborted) add('error', 'unclosed-tag', `The <${name}> tag is not closed with ">".`, tagAt); break; }

    const foreign = foreignOpen > 0 || name === 'svg' || name === 'math';
    stats.elements++;

    // Attributes
    const seenAttr = new Set();
    const get = (a) => attrs.find((x) => x.name === a);
    for (const a of attrs) {
      if (seenAttr.has(a.name)) add('error', 'duplicate-attribute', `Attribute "${a.name}" is repeated on <${name}>; browsers ignore all but the first.`, a.at);
      seenAttr.add(a.name);
      if (!foreign && a.value === null && NEEDS_VALUE.has(a.name) && !BOOLEAN.has(a.name)) add('error', 'attribute-needs-value', `Attribute "${a.name}" on <${name}> has no value.`, a.at);
      if (!foreign && a.name in OBSOLETE_ATTRS && OBSOLETE_ATTRS[a.name]) add('warning', 'obsolete-attribute', `Attribute "${a.name}" on <${name}> is obsolete: ${OBSOLETE_ATTRS[a.name]}.`, a.at);
    }
    const id = get('id');
    if (id) {
      if (id.value === null || id.value === '') add('error', 'empty-id', 'The id attribute must not be empty.', id.at);
      else if (/\s/.test(id.value)) add('error', 'id-whitespace', `The id "${id.value}" contains whitespace, which is not allowed.`, id.at);
      else if (ids.has(id.value)) add('error', 'duplicate-id', `Duplicate id "${id.value}" (first used on line ${ids.get(id.value).line}).`, id.at);
      else ids.set(id.value, { at: id.at, ...pos(id.at) });
    }

    if (!foreign) {
      if (OBSOLETE.has(name)) add('error', 'obsolete-element', `<${name}> is obsolete and must not be used.`, tagAt);
      else if (!KNOWN.has(name) && !name.includes('-')) add('warning', 'unknown-element', `<${name}> is not a standard HTML element (custom elements need a hyphen in the name).`, tagAt);
      if (selfClose && !VOID.has(name)) add('warning', 'self-closing-non-void', `The "/>" on <${name}> is ignored by HTML parsers: the element stays open. Add </${name}>.`, tagAt);
      // Nesting rules. Start tags that implicitly end optional-end-tag elements (<li> after <li>, <td> after <td>, ...).
      while (stack.length && CLOSES[name]?.includes(stack[stack.length - 1].name)) pop();
      const top = stack[stack.length - 1];
      const isOpen = (tag) => openCount.get(tag) > 0;
      if (CLOSES_P.has(name) && top?.name === 'p') {
        add(name === 'p' ? 'warning' : 'error', 'implied-p-end', name === 'p' ? '<p> starts while the previous <p> is still open; the previous paragraph is closed implicitly.' : `<${name}> is not allowed inside <p>; the browser closes the <p> first, so the markup does not nest as written.`, tagAt);
        pop();
      }
      if (name === 'a' && isOpen('a')) add('error', 'nested-interactive', '<a> must not be nested inside another <a>.', tagAt);
      else if (name === 'button' && isOpen('button')) add('error', 'nested-interactive', '<button> must not be nested inside another <button>.', tagAt);
      else if (name === 'form' && isOpen('form')) add('error', 'nested-form', '<form> must not be nested inside another <form>.', tagAt);
      if (FLOW_BLOCKS.has(name) && top && PHRASING_ONLY.has(top.name)) add('error', 'block-in-inline', `<${name}> is block-level content and is not allowed inside <${top.name}>.`, tagAt);
      const allowed = PARENTS[name];
      if (allowed) {
        const parent = stack[stack.length - 1]?.name;
        // Fragments may legitimately start with <li> or <td>, so only check when there is a parent.
        if (parent && !allowed.includes(parent)) add('error', 'invalid-parent', `<${name}> must be a child of ${allowed.map((a) => `<${a}>`).join(', ')}, but its parent is <${parent}>.`, tagAt);
      }
      // Element specific checks
      if (name === 'html') { stats.hasHtml = true; rootCount++; stats.lang = get('lang')?.value ?? null; if (stack.length) add('error', 'misplaced-html', '<html> must be the root element.', tagAt); }
      if (name === 'head') stats.hasHead = true;
      if (name === 'body') stats.hasBody = true;
      if (name === 'title') titleAt = tagAt;
      if (name === 'meta' && get('charset')) stats.charset = true;
      if (name === 'meta' && get('http-equiv')?.value?.toLowerCase() === 'content-type') stats.charset = true;
      if (name === 'img') {
        stats.images++;
        if (!get('src') && !get('srcset')) add('error', 'img-no-src', '<img> has no src attribute.', tagAt);
        if (!get('alt')) add('error', 'img-no-alt', '<img> has no alt attribute. Add a description, or alt="" if the image is decorative.', tagAt);
      }
      if (name === 'a') stats.links++;
      if (name === 'form') stats.forms++;
      if (name === 'script') stats.scripts++;
      if (name === 'label' && get('for')?.value) labelFor.push({ id: get('for').value, at: get('for').at });
      if (name === 'iframe' && !get('title')) add('warning', 'iframe-no-title', '<iframe> has no title attribute, which assistive technology uses to name it.', tagAt);
      if (name === 'a' && get('target')?.value === '_blank' && !/noopener|noreferrer/.test(get('rel')?.value ?? '')) add('info', 'target-blank', 'target="_blank" without rel="noopener": modern browsers imply noopener, older ones do not.', tagAt);
    }

    if (VOID.has(name) && !foreign) continue;
    if (selfClose && foreign) { stats.maxDepth = Math.max(stats.maxDepth, stack.length + 1); continue; }
    if (selfClose && !foreign) { push({ name, at: tagAt, foreign }); stats.maxDepth = Math.max(stats.maxDepth, stack.length); continue; }
    push({ name, at: tagAt, foreign });
    stats.maxDepth = Math.max(stats.maxDepth, stack.length);
    if (!foreign && (RAW_TEXT.has(name) || RCDATA.has(name))) {
      // Search from `i` with lastIndex: slicing the rest of the document for every <script> is quadratic.
      const re = new RegExp(`</${name}[\\s/>]`, 'ig');
      re.lastIndex = i;
      const m = re.exec(html);
      const contentEnd = m ? m.index : n;
      if (name === 'title') stats.title = html.slice(i, contentEnd);
      if (!m) { pop(); add('error', 'unclosed-element', `<${name}> is never closed.`, tagAt); break; } // popped first so the end-of-input pass does not report it again
      i = contentEnd;
    }
  }

  // Anything still open at the end
  while (stack.length) {
    const el = pop();
    if (el.foreign || !OPTIONAL_END.has(el.name)) add('error', 'unclosed-element', `<${el.name}> is never closed.`, el.at);
  }

  for (const l of labelFor) if (!ids.has(l.id)) add('warning', 'label-for-missing', `<label for="${l.id}"> points to an id that does not exist in this document.`, l.at);

  // Whole-document checks apply when the input looks like a full page, not a fragment.
  const isDocument = stats.hasHtml || stats.hasHead || sawDoctype;
  if (isDocument) {
    if (!sawDoctype) add('warning', 'missing-doctype', 'Missing <!doctype html>: browsers fall back to quirks mode.', 0);
    if (stats.hasHtml && !stats.lang) add('warning', 'missing-lang', '<html> has no lang attribute, which screen readers and search engines use.', html.search(/<html/i));
    if (stats.title === null || !String(stats.title).trim()) add('error', 'missing-title', stats.title === null ? 'The document has no <title>.' : 'The <title> is empty.', titleAt === -1 ? 0 : titleAt);
    if (!stats.charset) add('warning', 'missing-charset', 'No <meta charset="utf-8">: declare the character encoding within the first 1024 bytes.', 0);
    if (rootCount > 1) add('error', 'multiple-html', 'More than one <html> element.', html.search(/<html/i));
  }
  if (isDocument) for (const at of strayText) add('warning', 'text-outside-root', 'Text outside any element.', at);
  stats.isDocument = isDocument;
  issues.sort((a, b) => a.at - b.at);
  return { issues, stats };
}
