// Icons come from Font Awesome Free's SVG files, inlined as a <symbol> sprite at build time.
// This replaces the icon font and its CSS: fewer bytes, no font swap, no layout shift.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { TOOLS, CATEGORIES } from '../../src/core/tools.js';

const FA = join(import.meta.dirname, '../../node_modules/@fortawesome/fontawesome-free');
const EXTRA = ['stethoscope', 'bars', 'magnifying-glass', 'xmark', 'eraser', 'copy', 'code', 'triangle-exclamation', 'circle-info', 'circle-check', 'book', 'shield-halved', 'arrow-up-right-from-square', 'chevron-down', 'arrow-right', 'list-check', 'wand-magic-sparkles', 'circle-check', 'triangle-exclamation', 'circle-xmark', 'download'];
export const iconName = (n) => n.replace(/^fa-/, '');
export const ICON_NAMES = [...new Set([...TOOLS.map((t) => iconName(t.icon)), ...CATEGORIES.map((c) => iconName(c.icon)), ...EXTRA])].sort();

export function buildSprite() {
  const version = JSON.parse(readFileSync(join(FA, 'package.json'), 'utf8')).version;
  const symbols = ICON_NAMES.map((name) => {
    const svg = readFileSync(join(FA, 'svgs/solid', `${name}.svg`), 'utf8');
    const viewBox = /viewBox="([^"]+)"/.exec(svg)[1];
    const paths = [...svg.matchAll(/<path[^>]*\sd="([^"]+)"/g)].map((m) => `<path d="${m[1]}"/>`).join('');
    return `<symbol id="i-${name}" viewBox="${viewBox}">${paths}</symbol>`;
  });
  return `<!-- Icons: Font Awesome Free ${version} by @fontawesome, https://fontawesome.com/license/free (CC BY 4.0) -->\n<svg class="sprite" width="0" height="0" aria-hidden="true" focusable="false">${symbols.join('')}</svg>`;
}

export const icon = (name, cls = '') => `<svg class="icon${cls ? ` ${cls}` : ''}" aria-hidden="true" focusable="false"><use href="#i-${iconName(name)}"/></svg>`;
