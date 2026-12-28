// Aggregates every tool definition into the single TOOLS list that drives pages, navigation, sitemap, docs and tests.
//
// A tool definition (generic tools) looks like:
//   { id, path, short, title, category, icon, summary, description,
//     mode: 'server' | 'client',            // server tools call /api/check/<id>; client tools run in the browser
//     fields: [...],                        // see fields.js
//     example: { fieldName: 'value' },      // a real input; also used by the tests to verify the tool returns genuine data
//     expect: /regex/,                      // text the example result must contain (tests)
//     about: '...', limits: ['...'],        // page copy; limits must be accurate
//     related: ['toolId', ...],             // 3+ related tools (descriptive links are generated from their summaries)
//     limit, cacheSeconds, featured }       // API rate limit per minute, cache TTL, shown in the header menu
import { LEGACY_TOOLS, TOOL_NOTES as LEGACY_NOTES, TOOL_RELATED as LEGACY_RELATED } from './legacy.js';
import { CATEGORIES } from './categories.js';
import { WEBSITE_TOOLS } from './website.js';
import { SEO_TOOLS } from './seo.js';
import { SECURITY_TOOLS } from './security.js';
import { NETWORK_TOOLS } from './network.js';
import { DEVELOPER_TOOLS } from './developer.js';
import { CRAWLER_TOOLS } from './crawler.js';

const withCategory = (category, tools) => tools.map((t) => ({ category, ...t }));
const GENERIC = [
  ...withCategory('website', WEBSITE_TOOLS), ...withCategory('seo', SEO_TOOLS), ...withCategory('security', SECURITY_TOOLS),
  ...withCategory('network', NETWORK_TOOLS), ...withCategory('developer', DEVELOPER_TOOLS), ...withCategory('crawler', CRAWLER_TOOLS),
].map((t) => ({ path: t.id, mode: 'server', limit: 20, cacheSeconds: 0, ...t }));

const categoryRank = Object.fromEntries(CATEGORIES.map((c, i) => [c.id, i]));
const LEGACY = LEGACY_TOOLS.map((t, i) => ({ ...t, mode: 'legacy', order: i, featured: true }));

/** Every tool, ordered by category then definition order (legacy tools first within their category). */
export const TOOLS = [...LEGACY, ...GENERIC.map((t, i) => ({ ...t, order: 100 + i }))]
  .sort((a, b) => categoryRank[a.category] - categoryRank[b.category] || a.order - b.order);

export { CATEGORIES };
export const toolById = (id) => TOOLS.find((t) => t.id === id);
export const toolsInCategory = (id) => TOOLS.filter((t) => t.category === id);
export const categoryById = (id) => CATEGORIES.find((c) => c.id === id);
export const hubUrl = (category) => `/${category.path}/`;
/** Up to six tools shown in the header menu for a category. */
export const featuredInCategory = (id) => {
  const all = toolsInCategory(id);
  const featured = all.filter((t) => t.featured);
  return (featured.length >= 3 ? featured : all).slice(0, 6);
};

export const TOOL_NOTES = {
  ...LEGACY_NOTES,
  ...Object.fromEntries(GENERIC.map((t) => [t.id, { about: t.about, limits: t.limits }])),
};

/** Related-tool links: legacy tools keep hand-written anchors; generic tools derive them from the target's summary. */
export const TOOL_RELATED = {
  ...LEGACY_RELATED,
  ...Object.fromEntries(GENERIC.map((t) => [t.id, (t.related || []).filter((id) => toolById(id)).map((id) => ({ id, text: toolById(id).summary }))])),
};
