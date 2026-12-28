import { kvSection, makeReport } from '../core/report.js';
import { loadVendor } from '../core/vendor.js';
import { positionOf } from '../engines/source-pos.js';
import { located } from '../engines/diagnostics.js';

/** Iterative walk over every node of an acorn AST (acorn-walk is not shipped). */
function* nodes(root) {
  const stack = [root];
  while (stack.length) {
    const n = stack.pop();
    yield n;
    for (const key of Object.keys(n)) {
      if (key === 'loc') continue;
      const v = n[key];
      if (Array.isArray(v)) { for (let i = v.length - 1; i >= 0; i--) if (v[i] && typeof v[i].type === 'string') stack.push(v[i]); }
      else if (v && typeof v === 'object' && typeof v.type === 'string') stack.push(v);
    }
  }
}

const isId = (n, name) => n?.type === 'Identifier' && n.name === name;

/** Static notes from the syntax tree only. The code is never run. */
function staticNotes(ast, src) {
  const out = [];
  const at = (n, severity, title, remediation) => { const { line, column } = positionOf(src, n.start); out.push(located(severity, src, { message: title, line, column, hint: remediation })); };
  const counts = { functions: 0, classes: 0, imports: 0, exports: 0, awaits: 0 };
  for (const n of nodes(ast)) {
    switch (n.type) {
      case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression': counts.functions++; break;
      case 'ClassDeclaration': case 'ClassExpression': counts.classes++; break;
      case 'ImportDeclaration': case 'ImportExpression': counts.imports++; break;
      case 'ExportNamedDeclaration': case 'ExportDefaultDeclaration': case 'ExportAllDeclaration': counts.exports++; break;
      case 'AwaitExpression': counts.awaits++; break;
      case 'CallExpression':
        if (isId(n.callee, 'eval')) at(n, 'medium', 'Call to eval()', 'eval runs a string as code. It blocks minifier optimizations and is forbidden by strict Content Security Policies. Parse data with JSON.parse instead.');
        else if ((isId(n.callee, 'setTimeout') || isId(n.callee, 'setInterval')) && n.arguments[0]?.type === 'Literal' && typeof n.arguments[0].value === 'string') at(n, 'medium', `${n.callee.name}() with a string argument`, 'A string argument is evaluated like eval. Pass a function instead.');
        break;
      case 'NewExpression':
        if (isId(n.callee, 'Function')) at(n, 'medium', 'new Function(...) builds code from strings', 'Like eval, this is blocked by strict Content Security Policies. Write the function directly.');
        break;
      case 'WithStatement': at(n, 'medium', '"with" statement', 'with is forbidden in strict mode and makes scope unpredictable. Use an explicit variable instead.'); break;
      case 'DebuggerStatement': at(n, 'low', 'debugger statement', 'Remove it before shipping: it pauses execution whenever developer tools are open.'); break;
      default:
    }
  }
  return { findings: out, counts };
}

export default async function run({ code, sourceType = 'script' }) {
  const acorn = await loadVendor('acorn');
  let ast;
  try {
    ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType, locations: true, allowHashBang: true });
  } catch (e) {
    if (!(e instanceof SyntaxError) || !e.loc) throw e;
    const message = e.message.replace(/\s*\(\d+:\d+\)$/, '');
    const column = e.loc.column + 1;
    const hint = sourceType === 'script' && /import.*export|export.*import|'import' and 'export'/i.test(message) ? 'Select "Module" as the source type for code that uses import or export.'
      : sourceType === 'script' && /await/i.test(message) ? 'Top-level await is only valid in modules. Select "Module", or wrap the code in an async function.' : undefined;
    return makeReport({
      status: 'fail', headline: `Syntax error: ${message} (line ${e.loc.line}, column ${column}).`,
      findings: [located('high', code, { message, line: e.loc.line, column, hint })],
      notes: ['Only the first syntax error is reported, because the parser stops there. Nothing was executed.'],
    });
  }
  const { findings, counts } = staticNotes(ast, code);
  const lines = code.split('\n').length;
  return makeReport({
    status: findings.length ? 'warn' : 'pass',
    headline: `Valid JavaScript (${sourceType}): ${lines.toLocaleString('en-US')} line${lines === 1 ? '' : 's'}, ${counts.functions} function${counts.functions === 1 ? '' : 's'}, ${findings.length} note${findings.length === 1 ? '' : 's'}.`,
    findings,
    sections: [kvSection('Overview', [['Source type', sourceType === 'module' ? 'Module (strict mode)' : 'Script'], ['Lines', lines], ['Top-level statements', ast.body.length], ['Functions', counts.functions], ['Classes', counts.classes], ['Imports', counts.imports], ['Exports', counts.exports], ['await expressions', counts.awaits]])],
    notes: ['Parsed with acorn using the latest ECMAScript syntax. The code was parsed only, never executed. Syntax validity does not mean the code is correct: undefined variables and runtime errors are not detected.'],
  });
}
