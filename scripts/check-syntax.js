// Parses every JavaScript file as an ES module without executing it.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const SKIP = new Set(['node_modules', '.git', '.wrangler', 'vendor']);
const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (p === join('public', 'assets', 'js')) continue; // generated copy of src/
      walk(p);
    } else if (/\.(js|mjs)$/.test(name)) files.push(p);
  }
})('.');

let failed = 0;
for (const f of files) {
  const r = spawnSync(process.execPath, ['--input-type=module', '--check'], { input: readFileSync(f), encoding: 'utf8' });
  if (r.status !== 0) {
    failed++;
    console.error(`Syntax error in ${f}\n${r.stderr}`);
  }
}
for (const f of ['package.json', 'public/_routes.json']) JSON.parse(readFileSync(f, 'utf8'));
console.log(`Checked ${files.length} JavaScript files and 2 JSON files; ${failed} failed.`);
process.exit(failed ? 1 : 0);
