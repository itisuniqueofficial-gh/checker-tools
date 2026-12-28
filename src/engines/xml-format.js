// Re-indents well-formed XML (validate with parseXml first). Works on the source text, so comments, CDATA,
// processing instructions and the original spelling of attributes survive. Elements that mix text and child
// elements are written back unchanged, because adding whitespace there would change the document's content.

function tokenize(src) {
  const tokens = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    if (src[i] !== '<') {
      const next = src.indexOf('<', i);
      const end = next === -1 ? n : next;
      tokens.push({ k: 'text', s: src.slice(i, end) });
      i = end;
      continue;
    }
    let end;
    let k;
    if (src.startsWith('<!--', i)) { end = src.indexOf('-->', i) + 3; k = 'comment'; }
    else if (src.startsWith('<![CDATA[', i)) { end = src.indexOf(']]>', i) + 3; k = 'cdata'; }
    else if (src.startsWith('<?', i)) { end = src.indexOf('?>', i) + 2; k = 'pi'; }
    else if (src.startsWith('<!', i)) { end = src.indexOf('>', i) + 1; k = 'decl'; }
    else {
      // Skip over quoted attribute values, which may contain ">".
      let j = i + 1;
      let q = null;
      for (; j < n; j++) {
        const c = src[j];
        if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if (c === '>') break;
      }
      end = j + 1;
      k = src[i + 1] === '/' ? 'close' : src[j - 1] === '/' ? 'empty' : 'open';
    }
    tokens.push({ k, s: src.slice(i, end) });
    i = end;
  }
  return tokens;
}

function build(tokens) {
  const root = { children: [] };
  const stack = [root];
  for (const t of tokens) {
    const top = stack[stack.length - 1];
    if (t.k === 'open') { const el = { open: t.s, children: [], close: null }; top.children.push(el); stack.push(el); }
    else if (t.k === 'close') { top.close = t.s; stack.pop(); }
    else top.children.push(t);
  }
  return root;
}

const raw = (node) => (node.open === undefined ? node.s : `${node.open}${node.children.map(raw).join('')}${node.close ?? ''}`);
const blank = (c) => c.k === 'text' && !c.s.trim();

export function formatXml(src, { indent = 2 } = {}) {
  const lines = [];
  const pad = (d) => ' '.repeat(indent * d);
  const emit = (node, depth) => {
    if (node.open === undefined) { lines.push(`${pad(depth)}${node.s.trim()}`); return; }
    const kids = node.children.filter((c) => !blank(c));
    const hasText = kids.some((c) => c.k === 'text' || c.k === 'cdata');
    const hasElements = kids.some((c) => c.open !== undefined);
    if (!kids.length) { lines.push(`${pad(depth)}${node.open}${node.close ?? ''}`); return; }
    if (hasText && hasElements) { lines.push(`${pad(depth)}${raw(node)}`); return; } // mixed content: keep as written
    if (hasText) { lines.push(`${pad(depth)}${node.open}${kids.map((c) => (c.k === 'text' ? c.s.trim() : c.s)).join('')}${node.close}`); return; }
    lines.push(`${pad(depth)}${node.open}`);
    for (const c of kids) emit(c, depth + 1);
    lines.push(`${pad(depth)}${node.close}`);
  };
  for (const c of build(tokenize(src)).children) if (!blank(c)) emit(c, 0);
  return lines.join('\n');
}

export const minifyXml = (src) => {
  const out = [];
  const walk = (node) => {
    if (node.open === undefined) { if (!blank(node)) out.push(node.s); return; }
    const mixed = node.children.some((c) => c.k === 'text' && c.s.trim());
    out.push(node.open);
    for (const c of node.children) { if (mixed && blank(c)) out.push(c.s); else walk(c); }
    if (node.close) out.push(node.close);
  };
  for (const c of build(tokenize(src)).children) walk(c);
  return out.join('');
};
