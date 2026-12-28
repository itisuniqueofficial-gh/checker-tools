// Line/column helpers shared by the validators. Lines and columns are 1-based; a column counts UTF-16 code units,
// which is what JavaScript string offsets use, so it can differ from an editor's column for astral characters.

/** { line, column } of a string offset. */
export function positionOf(text, index) {
  const at = Math.max(0, Math.min(index, text.length));
  let line = 1;
  let lineStart = 0;
  for (let i = text.indexOf('\n'); i !== -1 && i < at; i = text.indexOf('\n', i + 1)) { line++; lineStart = i + 1; }
  return { line, column: at - lineStart + 1 };
}

/** Offset of a 1-based line/column. */
export function offsetOf(text, line, column) {
  let at = 0;
  for (let l = 1; l < line; l++) { const n = text.indexOf('\n', at); if (n === -1) return text.length; at = n + 1; }
  return Math.min(text.length, at + Math.max(0, column - 1));
}

/** The source line (trailing CR removed), shortened around the column so evidence stays readable. */
export function lineExcerpt(text, line, column = 1, width = 100) {
  const lines = text.split('\n');
  const src = (lines[line - 1] ?? '').replace(/\r$/, '');
  if (src.length <= width) return src;
  const start = Math.max(0, Math.min(column - 1 - Math.floor(width / 2), src.length - width));
  return `${start > 0 ? '…' : ''}${src.slice(start, start + width)}${start + width < src.length ? '…' : ''}`;
}

/** Evidence text for a finding at an offset: "line 3, column 7: <source line>". */
export function evidenceAt(text, index) {
  const { line, column } = positionOf(text, index);
  return `Line ${line}, column ${column}: ${lineExcerpt(text, line, column)}`;
}
