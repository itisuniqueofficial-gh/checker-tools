// Bundles the few npm packages that client-side tools need into single same-origin ES modules (vendor/<name>.js).
// The site has no bundler for its own code; these libraries are the exception because they are CommonJS or have many
// internal files. Output is plain static JS: nothing is evaluated from strings, so it works under the strict CSP.
// (html-validate was evaluated and rejected: its ajv dependency compiles schemas with `new Function`, which the CSP forbids.)
import { build } from 'esbuild';
import { mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '../..');

/** name (as requested by src/core/vendor.js) -> npm package that is bundled. */
export const VENDORS = { acorn: 'acorn', 'js-yaml': 'js-yaml', 'css-tree': 'css-tree' };

/** Versions of the vendored packages, taken from the lockfile. Part of the asset hash so a package upgrade gives new URLs. */
export function vendorFingerprint() {
  const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages || {};
  const parts = Object.values(VENDORS).map((pkg) => `${pkg}@${lock[`node_modules/${pkg}`]?.version ?? 'unknown'}`);
  // The bundler settings are part of the output too.
  return `${parts.join(',')};${readFileSync(fileURLToPath(import.meta.url), 'utf8')}`;
}

/** Writes <outDir>/<name>.js for every vendored package. */
export async function buildVendors(outDir) {
  mkdirSync(outDir, { recursive: true });
  for (const [name, pkg] of Object.entries(VENDORS)) {
    await build({
      stdin: { contents: `export * from '${pkg}';`, resolveDir: root, loader: 'js' },
      bundle: true, format: 'esm', platform: 'browser', target: 'es2022', minify: true, sourcemap: false, legalComments: 'none',
      outfile: join(outDir, `${name}.js`), logLevel: 'warning',
    });
  }
}
