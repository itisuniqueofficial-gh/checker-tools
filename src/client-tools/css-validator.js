import { kvSection, makeReport } from '../core/report.js';
import { loadVendor } from '../core/vendor.js';
import { located, capFindings } from '../engines/diagnostics.js';
import { positionOf } from '../engines/source-pos.js';

const CLOSER = { '{-token': '}-token', '(-token': ')-token', '[-token': ']-token', 'function-token': ')-token' };
const GLYPH = { '}-token': '}', ')-token': ')', ']-token': ']' };

/** Bracket balance, computed from css-tree's tokenizer so braces inside strings and comments are ignored. */
function bracketProblems(css, lib) {
  const problems = [];
  const stack = [];
  lib.tokenize(css, (type, start, end) => {
    const name = lib.tokenNames[type];
    if (name in CLOSER) stack.push({ closer: CLOSER[name], start });
    else if (name in GLYPH) {
      if (stack.length && stack[stack.length - 1].closer === name) stack.pop();
      else problems.push({ message: `Unexpected "${GLYPH[name]}" with no matching opening bracket.`, at: start });
    } else if (name === 'comment-token' && !(css.slice(start, end).length >= 4 && css.slice(start, end).endsWith('*/'))) {
      problems.push({ message: 'Comment is not closed with */.', at: start });
    } else if (name === 'bad-string-token') {
      problems.push({ message: 'String is not closed (a line break or the end of the input came first).', at: start });
    }
  });
  for (const s of stack) problems.push({ message: `Opening bracket is never closed (expected "${GLYPH[s.closer]}").`, at: s.start });
  return problems;
}

export default async function run({ css }) {
  const lib = await loadVendor('css-tree');
  const entries = [];
  const seen = new Set();
  const report = (severity, message, line, column, hint) => {
    const key = `${severity}|${line}|${column}|${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ line, column, f: located(severity, css, { message, line, column, hint }) });
  };

  const parseErrors = [];
  const ast = lib.parse(css, { positions: true, onParseError: (e) => parseErrors.push(e) });
  for (const e of parseErrors) report('high', `${e.message}${e.message === 'Unexpected input' ? ' (could not be parsed as valid CSS)' : ''}`, e.line, e.column);
  for (const p of bracketProblems(css, lib)) { const { line, column } = positionOf(css, p.at); report('high', p.message, line, column); }

  // Report in source order (the report then groups by severity, keeping this order within each group).
  const stats = { rules: 0, atrules: 0, declarations: 0, selectors: 0, customProperties: 0, skippedVar: 0, skippedVendor: 0 };
  lib.walk(ast, function visit(node) {
    if (node.type === 'Rule') { stats.rules++; if (node.prelude?.type === 'SelectorList') stats.selectors += node.prelude.children.size ?? node.prelude.children.length ?? 0; }
    else if (node.type === 'Atrule') {
      stats.atrules++;
      if (node.loc && !lib.lexer.getAtrule(node.name) && !/^-\w+-/.test(node.name)) report('medium', `Unknown at-rule @${node.name}`, node.loc.start.line, node.loc.start.column, 'Check the spelling. The at-rule is missing from css-tree\'s data, which may also mean it is very new.');
    } else if (node.type === 'Declaration') {
      stats.declarations++;
      const prop = node.property;
      const { line, column } = node.loc.start;
      if (prop.startsWith('--')) { stats.customProperties++; return; }
      if (/^-\w+-/.test(prop)) { stats.skippedVendor++; return; }
      if (node.value.type === 'Raw') return; // the parse error above already explains it
      const atrule = this.atrule;
      const match = atrule && atrule.name !== 'media' && atrule.name !== 'supports' && atrule.name !== 'layer' && atrule.name !== 'container' && lib.lexer.getAtrule(atrule.name)?.descriptors
        ? lib.lexer.matchAtruleDescriptor(atrule.name, prop, node.value) : lib.lexer.matchProperty(prop, node.value);
      const err = match.error;
      if (!err) return;
      if (/var\(\)|env\(\)/.test(err.message)) { stats.skippedVar++; return; }
      if (err.name === 'SyntaxReferenceError') report('medium', `Unknown property "${prop}"`, line, column, 'Check the spelling. Properties missing from css-tree\'s data (very new or experimental ones) are also reported here.');
      else if (err.name === 'SyntaxMatchError') {
        const expected = typeof err.syntax === 'string' ? err.syntax.replace(/\s+/g, ' ').slice(0, 140) : '';
        report('high', `Invalid value for "${prop}": ${lib.generate(node.value).slice(0, 80)}`, line, column, expected ? `Expected: ${expected}` : undefined);
      }
    }
    return undefined;
  });

  const findings = entries.sort((a, b) => a.line - b.line || a.column - b.column).map((e) => e.f);
  const { findings: shown, omitted } = capFindings(findings);
  const errors = findings.filter((f) => f.severity === 'high').length;
  const warnings = findings.length - errors;
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  const notes = ['Syntax and property values are checked against css-tree\'s CSS data. This is not a browser support check: a valid declaration may still be unsupported in some browsers.'];
  if (stats.skippedVar) notes.push(`${plural(stats.skippedVar, 'declaration')} using var() or env() cannot be matched statically and were not value-checked.`);
  if (stats.skippedVendor) notes.push(`${plural(stats.skippedVendor, 'vendor-prefixed declaration')} (such as -webkit-) were not checked.`);
  if (omitted) notes.push(`${plural(omitted, 'more issue')} not shown.`);
  return makeReport({
    status: errors ? 'fail' : warnings ? 'warn' : 'pass',
    headline: findings.length ? `${plural(errors, 'error')} and ${plural(warnings, 'warning')} found in ${plural(stats.declarations, 'declaration')}.` : `No problems found: ${plural(stats.rules, 'rule')}, ${plural(stats.declarations, 'declaration')}.`,
    findings: shown,
    sections: [kvSection('Overview', [['Rules', stats.rules], ['At-rules', stats.atrules], ['Selectors', stats.selectors], ['Declarations', stats.declarations], ['Custom properties', stats.customProperties], ['Lines', css.split('\n').length]])],
    notes,
  });
}
