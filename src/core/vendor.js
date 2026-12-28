// Loads a vendored third-party library (acorn, js-yaml, css-tree) lazily.
// Browser: a same-origin bundle produced by scripts/lib/vendor.js (allowed by the CSP, no eval).
// Node (unit tests): the npm package itself, so tests exercise the same library version.
const cache = new Map();

export function loadVendor(name) {
  if (!cache.has(name)) {
    const p = typeof window === 'undefined' ? import(/* @vite-ignore */ name) : import(/* @vite-ignore */ new URL(`../vendor/${name}.js`, import.meta.url).href);
    // A failed load must not be cached forever (for example a network drop).
    cache.set(name, p.catch((e) => { cache.delete(name); throw e; }));
  }
  return cache.get(name);
}
