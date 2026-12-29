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

/** Offsets at which each line starts, for repeated lookups: building it is O(n), each lookup with positionIn is O(log n). */
export function lineStarts(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

/** Same result as positionOf, using a table from lineStarts. Validators that report thousands of issues need this: positionOf rescans the text each time. */
export function positionIn(starts, textLength, index) {
  const at = Math.max(0, Math.min(index, textLength));
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= at) lo = mid; else hi = mid - 1;
  }
  return { line: lo + 1, column: at - starts[lo] + 1 };
}

/** Offset of a 1-based line/column. */
export function offsetOf(text, line, column) {
  let at = 0;
  for (let l = 1; l < line; l++) { const n = text.indexOf('\n', at); if (n === -1) return text.length; at = n + 1; }
  return Math.min(text.length, at + Math.max(0, column - 1));
}

/** The source line (trailing CR removed), shortened around the column so evidence stays readable. */
export function lineExcerpt(text, line, column = 1, width = 100) {
  // Find the one line instead of splitting the whole text: callers may ask for many excerpts of a large input.
  let from = 0;
  for (let l = 1; l < line && from !== -1; l++) { const nl = text.indexOf('\n', from); from = nl === -1 ? -1 : nl + 1; }
  let src = '';
  if (from !== -1) { const to = text.indexOf('\n', from); src = text.slice(from, to === -1 ? text.length : to).replace(/\r$/, ''); }
  if (src.length <= width) return src;
  const start = Math.max(0, Math.min(column - 1 - Math.floor(width / 2), src.length - width));
  return `${start > 0 ? '…' : ''}${src.slice(start, start + width)}${start + width < src.length ? '…' : ''}`;
}

/** Evidence text for a finding at an offset: "line 3, column 7: <source line>". */
export function evidenceAt(text, index) {
  const { line, column } = positionOf(text, index);
  return `Line ${line}, column ${column}: ${lineExcerpt(text, line, column)}`;
}
