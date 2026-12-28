// Build-time HTML templates. Output is plain static HTML so SEO and no-JS rendering do not depend on scripts.
import { createHash } from 'node:crypto';
import { TOOLS, TOOL_NOTES, TOOL_RELATED, CATEGORIES, toolsInCategory, toolById, featuredInCategory, hubUrl } from '../../src/core/tools.js';
import { API, API_LEGACY, API_CHECKS, ERROR_CODES, apiById } from '../../src/core/api-spec.js';
import { SITE, DOH_PROVIDERS, DEFAULT_PROVIDER, DNS_TYPE_LIST, LIMITS } from '../../src/core/constants.js';
import { buildSprite, icon } from './icons.js';
import { COMMON_HEADERS, DOCUMENT_HEADERS, RESOURCE_CSP, documentCsp } from '../../src/core/security-headers.js';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export const toolUrl = (t) => `/${t.path}/`;

/** Base URL of this build's content-hashed assets; build.js sets it before rendering. */
export const assets = { base: '/assets' };
export const BOOT_SCRIPT = "document.documentElement.classList.add('js')";
export const BOOT_HASH = `sha256-${createHash('sha256').update(BOOT_SCRIPT).digest('base64')}`;
const OG_IMAGE = { path: '/og-image.png', width: 1200, height: 630, alt: 'Checker Tools: DNS, RDAP, HTTP, SSL and IP checkers' };
/** Categories with at least one published tool (empty categories get no menu entry, hub page or sitemap URL). */
export const ACTIVE_CATEGORIES = CATEGORIES.filter((c) => TOOLS.some((t) => t.category === c.id));
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const SHARED_MODULES = ['tools/shared/tool-page.js', 'core/api-client.js', 'core/error-handler.js', 'core/dom.js', 'components/loading.js', 'components/notifications.js', 'components/navigation.js', 'components/results-table.js'];

/* ---------- shared layout pieces ---------- */

function menuGroups(activeId) {
  const tools = ACTIVE_CATEGORIES.map((c) => {
    const all = toolsInCategory(c.id);
    const links = featuredInCategory(c.id).map((t) => `<li><a class="menu-link" href="${toolUrl(t)}"${t.id === activeId ? ' aria-current="page"' : ''}>${icon(t.icon)}<span>${esc(t.short)}</span></a></li>`).join('');
    const more = `<li><a class="menu-link menu-link-all" href="${hubUrl(c)}">${icon('arrow-right')}<span>All ${all.length} ${esc(c.short)} tools</span></a></li>`;
    return `<div class="menu-group"><p class="menu-group-title" id="menu-${c.id}">${esc(c.title)}</p><ul class="menu-list" aria-labelledby="menu-${c.id}">${links}${more}</ul></div>`;
  }).join('');
  const resources = [['/tools/', 'All tools and search', 'list-check'], ['/docs/', 'API documentation', 'book'], ['/privacy/', 'Privacy', 'shield-halved'], ['/llms.txt', 'llms.txt', 'circle-info']]
    .map(([href, label, ic]) => `<li><a class="menu-link" href="${href}">${icon(ic)}<span>${label}</span></a></li>`).join('');
  return `${tools}<div class="menu-group"><p class="menu-group-title" id="menu-resources">Resources</p><ul class="menu-list" aria-labelledby="menu-resources">${resources}</ul></div>`;
}

function nav(activeId, section) {
  const current = (key) => (section === key ? ' aria-current="page"' : '');
  return `<header class="site-header">
  <div class="site-container header-inner">
    <div class="header-bar content-box">
      <a class="brand" href="/">${icon('stethoscope')}<span>${esc(SITE.name)}</span></a>
      <div class="header-nav">
        <button class="btn menu-toggle${activeId ? ' is-current' : ''}" type="button" aria-expanded="false" aria-controls="tools-menu">${icon('bars')}<span>Tools</span>${icon('chevron-down', 'menu-chevron')}</button>
        <a class="header-link" href="/tools/"${current('tools')}>All tools</a>
        <a class="header-link" href="/docs/"${current('docs')}>API docs</a>
      </div>
    </div>
    <nav id="tools-menu" class="menu-panel content-box" aria-label="Tools"><div class="menu-grid">${menuGroups(activeId)}</div></nav>
  </div>
</header>`;
}

function footer() {
  const cats = ACTIVE_CATEGORIES.map((c) => `<li><a href="${hubUrl(c)}">${esc(c.title)}</a></li>`).join('');
  return `<footer class="site-footer"><div class="site-container"><div class="content-box footer-box">
  <nav aria-label="Footer" class="footer-grid">
    <div><p class="footer-title">Tool categories</p><ul class="footer-links">${cats}<li><a href="/tools/">All ${TOOLS.length} tools</a></li></ul></div>
    <div><p class="footer-title">Pages</p><ul class="footer-links">
      <li><a href="/">Home</a></li>
      <li><a href="/privacy/">Privacy and data handling</a></li>
      <li><a href="${SITE.repo}" rel="noopener">Source code on GitHub</a></li>
    </ul></div>
    <div><p class="footer-title">Documentation</p><ul class="footer-links">
      <li><a href="/docs/">API documentation</a></li>
      <li><a href="/openapi.json">OpenAPI specification</a></li>
      <li><a href="/llms.txt">llms.txt for AI assistants</a></li>
      <li><a href="/sitemap.xml">Sitemap</a></li>
    </ul></div>
  </nav>
  <div class="footer-bottom">
    <p>&copy; ${new Date().getFullYear()} ${esc(SITE.name)}. Released under the <a href="${SITE.repo}/blob/main/LICENSE" rel="noopener">MIT License</a>. Results reflect what public services return when you check.</p>
    <p>Icons: <a href="https://fontawesome.com/license/free" rel="noopener">Font Awesome Free</a> (CC BY 4.0). Typeface: <a href="https://rsms.me/inter/" rel="noopener">Inter</a> (SIL OFL 1.1).</p>
  </div>
</div></div></footer>`;
}

function crumbs(items) {
  const last = items.length - 1;
  return `<nav class="breadcrumbs" aria-label="Breadcrumb"><ol>${items.map((c, i) => `<li>${i === last ? `<span aria-current="page">${esc(c.name)}</span>` : `<a href="${c.href}">${esc(c.name)}</a>`}</li>`).join('')}</ol></nav>`;
}

function jsonLdGraph({ siteUrl, path, name, description, crumbItems, extra = [] }) {
  const url = `${siteUrl}${path}`;
  const graph = [
    { '@type': 'WebSite', '@id': `${siteUrl}/#website`, url: `${siteUrl}/`, name: SITE.name, description: SITE.description, inLanguage: 'en' },
    { '@type': 'WebPage', '@id': `${url}#webpage`, url, name, description, isPartOf: { '@id': `${siteUrl}/#website` }, inLanguage: 'en', ...(crumbItems ? { breadcrumb: { '@id': `${url}#breadcrumb` } } : {}) },
    ...(crumbItems ? [{ '@type': 'BreadcrumbList', '@id': `${url}#breadcrumb`, itemListElement: crumbItems.map((c, i) => ({ '@type': 'ListItem', position: i + 1, name: c.name, item: `${siteUrl}${c.href}` })) }] : []),
    ...extra,
  ];
  return { '@context': 'https://schema.org', '@graph': graph };
}

function head({ title, description, path, siteUrl, jsonLd, noindex = false, modules = [] }) {
  const url = `${siteUrl}${path}`;
  const img = `${siteUrl}${OG_IMAGE.path}`;
  return `<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<meta name="robots" content="${noindex ? 'noindex,nofollow' : 'index,follow,max-image-preview:large'}">
<link rel="canonical" href="${esc(url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta name="theme-color" content="#ffffff">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${esc(SITE.name)}">
<meta property="og:locale" content="en_US">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:url" content="${esc(url)}">
<meta property="og:image" content="${esc(img)}">
<meta property="og:image:width" content="${OG_IMAGE.width}">
<meta property="og:image:height" content="${OG_IMAGE.height}">
<meta property="og:image:alt" content="${esc(OG_IMAGE.alt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(img)}">
<meta name="twitter:image:alt" content="${esc(OG_IMAGE.alt)}">
<script>${BOOT_SCRIPT}</script>
<link rel="preload" href="${assets.base}/fonts/inter-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${assets.base}/css/main.css">
${modules.map((m) => `<link rel="modulepreload" href="${assets.base}/js/${m}">`).join('\n')}
${jsonLd ? `<script type="application/ld+json">${JSON.stringify(jsonLd).replace(/</g, '\\u003c')}</script>` : ''}`;
}

const layout = ({ headHtml, body, scripts = '' }) => `<!DOCTYPE html>
<html lang="en">
<head>
${headHtml}
</head>
<body>
${buildSprite()}
<a class="skip-link" href="#main">Skip to main content</a>
${body}
<div id="toasts" class="toasts" aria-hidden="true"></div>
<p id="announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></p>
${scripts}
</body>
</html>
`;

const navScript = () => `<script type="module" src="${assets.base}/js/components/navigation.js"></script>`;

/** Table with data-label attributes so it can stack into labelled rows on small screens. */
function table(headers, rows, { mono = [] } = {}) {
  const head = `<tr>${headers.map((h) => `<th scope="col">${esc(h)}</th>`).join('')}</tr>`;
  const body = rows.map((r) => `<tr>${r.map((c, i) => `<td data-label="${esc(headers[i])}"${mono.includes(i) ? ' class="cell-code"' : ''}>${c}</td>`).join('')}</tr>`).join('');
  return `<div class="table-wrap"><table class="data-table"><thead>${head}</thead><tbody>${body}</tbody></table></div>`;
}

/* ---------- forms ---------- */

const optionOf = (o) => (typeof o === 'object' ? o : { value: String(o), label: String(o) });

function field(f) {
  const id = `f-${f.name}`;
  const hint = f.hint ? `<p class="hint" id="${id}-hint">${esc(f.hint)}</p>` : '';
  const described = f.hint ? ` aria-describedby="${id}-hint"` : '';
  if (f.type === 'checkboxes') {
    const boxes = f.options.map((o) => `<label class="check"><input type="checkbox" name="${f.name}" value="${o}"${f.defaults?.includes(o) ? ' checked' : ''}><span>${o}</span></label>`).join('');
    return `<fieldset class="field field-full"><legend>${esc(f.label)}</legend><div class="checks">${boxes}</div><div class="field-tools"><button type="button" class="link-button" data-check-all="${f.name}">Select all</button><button type="button" class="link-button" data-check-none="${f.name}">Select none</button></div></fieldset>`;
  }
  if (f.type === 'checkbox') {
    return `<div class="field field-full"><label class="check check-single"><input type="checkbox" name="${f.name}" id="${id}"${f.required ? ' required' : ''}${f.default ? ' checked' : ''}${described}><span>${esc(f.label)}</span></label>${hint}</div>`;
  }
  if (f.type === 'provider') {
    const opts = Object.entries(DOH_PROVIDERS).map(([k, p]) => `<option value="${k}"${k === DEFAULT_PROVIDER ? ' selected' : ''}>${esc(p.label)}</option>`).join('');
    return `<div class="field"><label for="${id}">${esc(f.label)}</label><select class="select" id="${id}" name="${f.name}">${opts}</select></div>`;
  }
  if (f.type === 'select') {
    const selected = f.default ?? f.defaults?.[0];
    const opts = f.options.map(optionOf).map((o) => `<option value="${esc(o.value)}"${o.value === selected ? ' selected' : ''}>${esc(o.label)}</option>`).join('');
    return `<div class="field"><label for="${id}">${esc(f.label)}</label><select class="select" id="${id}" name="${f.name}"${described}>${opts}</select>${hint}</div>`;
  }
  if (f.type === 'textarea') {
    return `<div class="field field-full"><label for="${id}">${esc(f.label)}</label><textarea class="input textarea" id="${id}" name="${f.name}" rows="${f.rows || 8}" placeholder="${esc(f.placeholder || '')}" autocomplete="off" autocapitalize="off" spellcheck="false"${f.required ? ' required' : ''}${described}></textarea>${hint}</div>`;
  }
  const inputType = f.type === 'url' ? 'url' : f.type === 'number' ? 'number' : 'text';
  const extra = f.type === 'number' ? ` min="${f.min ?? 1}" max="${f.max ?? 65535}" inputmode="numeric"` : f.type === 'url' ? ' inputmode="url"' : ' inputmode="text"';
  const initial = f.default ?? f.defaults?.[0];
  const value = initial !== undefined && initial !== '' ? ` value="${esc(initial)}"` : '';
  const kind = f.kind ? ` data-kind="${f.kind}"` : '';
  return `<div class="field${f.type === 'number' ? '' : ' field-grow'}"><label for="${id}">${esc(f.label)}</label><input class="input" id="${id}" name="${f.name}" type="${inputType}"${extra}${kind}${value} placeholder="${esc(f.placeholder || '')}" autocomplete="off"${inputType === 'text' ? ' autocapitalize="off"' : ''} spellcheck="false"${f.required ? ' required' : ''}${described}>${hint}</div>`;
}

/* ---------- pages ---------- */

const GENERIC_MODULES = ['tools/generic.js', 'components/report-view.js', 'core/report.js', 'core/field-validation.js', 'core/validators.js', 'core/api-client.js', 'core/error-handler.js', 'core/dom.js', 'components/loading.js', 'components/notifications.js', 'components/navigation.js', 'components/alert.js'];

/** The one tool-list component: icon, title and a one-line description. `attrs` adds e.g. data-search on the tools index. */
const card = ({ href, iconName, title, text, meta, attrs = '' }) => `<li class="tool-card"${attrs}><a href="${href}">${icon(iconName)}<h3>${esc(title)}</h3><p>${esc(text)}</p>${meta ? `<p class="card-meta">${esc(meta)}</p>` : ''}</a></li>`;
const toolCard = (t, attrs) => card({ href: toolUrl(t), iconName: t.icon, title: t.title, text: t.summary, attrs });
const categoryCard = (c) => card({ href: hubUrl(c), iconName: c.icon, title: c.title, text: c.summary, meta: plural(toolsInCategory(c.id).length, 'tool') });
const searchAttr = (t, c) => ` data-search="${esc(`${t.title} ${t.summary} ${c.short}`.toLowerCase())}"`;
/** The tool search used on the home page and /tools/: filters the cards below it (components/tool-filter.js). */
const searchBox = (extra = '') => `<section class="content-box search-box" aria-labelledby="tool-filter-label">
    <label id="tool-filter-label" for="tool-filter" class="section-title">Search ${TOOLS.length} tools</label>
    <input class="input" id="tool-filter" type="search" placeholder="Tool name or topic, for example redirect, dns or jwt" autocomplete="off" spellcheck="false" aria-describedby="tool-filter-status">
    <p class="hint" id="tool-filter-status" role="status" aria-live="polite">Showing all ${TOOLS.length} tools.</p>
    <p id="tool-filter-empty" class="alert alert-info" hidden>${icon('circle-info')}<span>No tool matches that search. Try a shorter word, or browse the categories.</span></p>${extra}
  </section>`;

export function renderToolPage(tool, siteUrl) {
  const notes = TOOL_NOTES[tool.id];
  const category = CATEGORIES.find((c) => c.id === tool.category);
  const path = toolUrl(tool);
  const crumbItems = [{ name: 'Home', href: '/' }, { name: category.title, href: hubUrl(category) }, { name: tool.title, href: path }];
  const related = TOOL_RELATED[tool.id].map((r) => { const t = toolById(r.id); return card({ href: toolUrl(t), iconName: t.icon, title: t.title, text: r.text }); }).join('');
  const api = API.find((a) => a.tool === tool.id);
  const apiNote = api ? `      <p>Developers can call this tool over HTTP: see <a href="${api.path.startsWith('/api/check/') ? '/docs/#checks' : `/docs/#${api.id}`}">the <code>${esc(api.path)}</code> endpoint documentation</a>.</p>\n` : '';
  const title = `${tool.title} | ${SITE.name}`;
  const generic = tool.mode !== 'legacy';
  const app = { '@type': 'WebApplication', '@id': `${siteUrl}${path}#app`, name: tool.title, description: tool.description, url: `${siteUrl}${path}`, applicationCategory: 'DeveloperApplication', operatingSystem: 'Any', browserRequirements: 'Requires JavaScript', isAccessibleForFree: true, offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' }, mainEntityOfPage: { '@id': `${siteUrl}${path}#webpage` } };
  const example = tool.example ? ` data-example="${esc(JSON.stringify(tool.example))}"` : '';
  const clientNote = tool.mode === 'client' ? `<p class="alert alert-info">${icon('circle-info')}<span>This tool runs entirely in your browser. What you paste is not uploaded or sent to any server.</span></p>\n  ` : '';
  const body = `${nav(tool.id)}
<main id="main" class="site-container page-layout" tabindex="-1" data-tool="${tool.id}" data-mode="${tool.mode}">
  <header class="page-header">
    ${crumbs(crumbItems)}
    <h1 class="page-title">${icon(tool.icon)}<span>${esc(tool.title)}</span></h1>
    <p class="page-description">${esc(tool.description)}</p>
  </header>
  <section class="tool-panel content-box" aria-label="${esc(tool.title)} form">
    ${clientNote}<form id="tool-form" class="tool-form" novalidate${example}>
      ${tool.fields.map((f) => field(f)).join('\n      ')}
      <div class="actions">
        <button type="submit" class="btn btn-primary" id="submit-btn">${icon('magnifying-glass')}<span>${esc(tool.action || 'Check')}</span></button>
        <button type="button" class="btn" id="cancel-btn" hidden>${icon('xmark')}<span>Cancel</span></button>
        <button type="reset" class="btn" id="clear-btn">${icon('eraser')}<span>Clear</span></button>${tool.example ? `\n        <button type="button" class="btn" id="example-btn">${icon('wand-magic-sparkles')}<span>Use example</span></button>` : ''}
      </div>
      <p class="alert alert-danger" id="form-error" role="alert" hidden></p>
    </form>
    <noscript><p class="alert alert-danger">This tool needs JavaScript to run.</p></noscript>
  </section>
  <section id="results" class="results" aria-label="Results" data-state="empty">
    <div class="state state-empty">${icon('circle-info')}<p>Enter a value above and press ${esc(tool.action || 'Check')}. Results appear here.</p></div>
  </section>
  <div class="tool-docs content-grid">
    <section class="content-box prose" aria-labelledby="about-h">
      <h2 id="about-h">About this tool</h2>
      <p>${esc(notes.about)}</p>
${apiNote}    </section>
    <section class="content-box prose" aria-labelledby="limits-h">
      <h2 id="limits-h">Limitations</h2>
      <ul>${notes.limits.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>
    </section>
    <section class="content-box span-full" aria-labelledby="related-h">
      <h2 id="related-h" class="section-title">Related tools</h2>
      <ul class="tool-grid">${related}</ul>
      <p class="section-footer"><a href="${hubUrl(category)}">Back to all ${esc(category.title)}</a></p>
    </section>
  </div>
</main>
${footer()}`;
  return layout({
    headHtml: head({ title, description: tool.description, path, siteUrl, modules: generic ? GENERIC_MODULES : SHARED_MODULES.concat(`tools/${tool.id}/index.js`), jsonLd: jsonLdGraph({ siteUrl, path, name: title, description: tool.description, crumbItems, extra: [app] }) }),
    body,
    scripts: `<script type="module" src="${assets.base}/js/${generic ? 'tools/generic.js' : `tools/${tool.id}/index.js`}"></script>`,
  });
}

export function renderHub(category, siteUrl) {
  const path = hubUrl(category);
  const tools = toolsInCategory(category.id);
  const crumbItems = [{ name: 'Home', href: '/' }, { name: category.title, href: path }];
  const others = ACTIVE_CATEGORIES.filter((c) => c.id !== category.id).map(categoryCard).join('');
  const title = `${category.title}: ${plural(tools.length, 'free checker')} | ${SITE.name}`;
  const itemList = { '@type': 'ItemList', '@id': `${siteUrl}${path}#tools`, numberOfItems: tools.length, itemListElement: tools.map((t, i) => ({ '@type': 'ListItem', position: i + 1, name: t.title, url: `${siteUrl}${toolUrl(t)}` })) };
  const body = `${nav(null)}
<main id="main" class="site-container page-layout" tabindex="-1">
  <header class="page-header">
    ${crumbs(crumbItems)}
    <h1 class="page-title">${icon(category.icon)}<span>${esc(category.title)}</span></h1>
    <p class="page-description">${esc(category.description)}</p>
  </header>
  <section class="content-box" aria-labelledby="list-h">
    <h2 id="list-h" class="section-title">${plural(tools.length, 'tool')} in this category</h2>
    <ul class="tool-grid">${tools.map((t) => toolCard(t)).join('')}</ul>
  </section>
  <section class="content-box prose" aria-labelledby="intro-h"><h2 id="intro-h">About these tools</h2><p>${esc(category.intro)}</p></section>
  <section class="content-box" aria-labelledby="others-h">
    <h2 id="others-h" class="section-title">Other tool categories</h2>
    <ul class="tool-grid">${others}</ul>
    <p class="section-footer">Looking for something specific? <a href="/tools/">Search all ${TOOLS.length} tools</a>.</p>
  </section>
</main>
${footer()}`;
  return layout({
    headHtml: head({ title, description: category.description, path, siteUrl, modules: ['components/navigation.js'], jsonLd: jsonLdGraph({ siteUrl, path, name: title, description: category.description, crumbItems, extra: [itemList] }) }),
    body,
    scripts: navScript(),
  });
}

export function renderToolsIndex(siteUrl) {
  const path = '/tools/';
  const crumbItems = [{ name: 'Home', href: '/' }, { name: 'All tools', href: path }];
  const desc = `Browse and search all ${TOOLS.length} Checker Tools: website, SEO, security, DNS and network, developer and AI crawler checkers that return real results.`;
  const sections = ACTIVE_CATEGORIES.map((c) => `<section class="content-box" aria-labelledby="idx-${c.id}-h" data-group>
    <h2 id="idx-${c.id}-h" class="section-title"><a href="${hubUrl(c)}">${esc(c.title)}</a></h2>
    <ul class="tool-grid">${toolsInCategory(c.id).map((t) => toolCard(t, searchAttr(t, c))).join('')}</ul>
  </section>`).join('\n  ');
  const jump = `\n    <nav aria-label="Jump to a category"><ul class="chip-list">${ACTIVE_CATEGORIES.map((c) => `<li><a class="chip" href="#idx-${c.id}-h">${esc(c.title)} (${toolsInCategory(c.id).length})</a></li>`).join('')}</ul></nav>`;
  const body = `${nav(null, 'tools')}
<main id="main" class="site-container page-layout" tabindex="-1">
  <header class="page-header">
    ${crumbs(crumbItems)}
    <h1 class="page-title">${icon('list-check')}<span>All tools</span></h1>
    <p class="page-description">${esc(desc)}</p>
  </header>
  ${searchBox(jump)}
  ${sections}
</main>
${footer()}`;
  return layout({
    headHtml: head({ title: `All ${TOOLS.length} tools | ${SITE.name}`, description: desc, path, siteUrl, modules: ['components/navigation.js', 'components/tool-filter.js'], jsonLd: jsonLdGraph({ siteUrl, path, name: `All tools | ${SITE.name}`, description: desc, crumbItems }) }),
    body,
    scripts: `${navScript()}\n<script type="module" src="${assets.base}/js/components/tool-filter.js"></script>`,
  });
}

export function renderHome(siteUrl) {
  const sections = ACTIVE_CATEGORIES.map((c) => `<section class="content-box" aria-labelledby="${c.id}-h" id="${c.id}" data-group>
    <h2 id="${c.id}-h" class="section-title"><a href="${hubUrl(c)}">${esc(c.title)}</a></h2>
    <p class="section-intro">${esc(c.summary)}</p>
    <ul class="tool-grid">${toolsInCategory(c.id).map((t) => toolCard(t, searchAttr(t, c))).join('')}</ul>
  </section>`).join('\n  ');
  const categories = `<section class="content-box" aria-labelledby="categories-h">
    <h2 id="categories-h" class="section-title">Browse by category</h2>
    <ul class="tool-grid">${ACTIVE_CATEGORIES.map(categoryCard).join('')}</ul>
  </section>`;
  const desc = `${SITE.description} Every result comes from a live query.`;
  const body = `${nav(null)}
<main id="main" class="site-container page-layout" tabindex="-1">
  <header class="page-header">
    <h1 class="page-title">Website, DNS, security and SEO checker tools</h1>
    <p class="page-description">${esc(SITE.description)} ${TOOLS.length} tools, and every result comes from a live query to a public DNS resolver, RDAP registry, named data provider or the target server. Nothing is simulated, and when a service is unavailable you see the actual failure. <a href="/tools/">Search all tools</a>.</p>
  </header>
  ${searchBox()}
  ${categories}
  ${sections}
  <section class="content-box prose" aria-labelledby="how-h">
    <h2 id="how-h">How results are produced</h2>
    <ul>
      <li>DNS tools query public resolvers over DNS-over-HTTPS and name the resolver in every result.</li>
      <li>WHOIS / RDAP finds the registry through the IANA bootstrap file, so each TLD is queried at its own server.</li>
      <li>Website, SEO and security checks request the page server-side from Cloudflare with SSRF protection. Private and internal addresses are blocked.</li>
      <li>Developer tools run in your browser, so tokens and code you paste are never uploaded.</li>
      <li>Third-party data (geolocation, reputation, subdomains) names its provider, and tools that need an API key say so instead of returning made-up data.</li>
    </ul>
    <p>Developers can use the same engine through the <a href="/docs/">API documentation</a>. Read how queries are handled in <a href="/privacy/">privacy and data handling</a>.</p>
  </section>
</main>
${footer()}`;
  return layout({
    headHtml: head({ title: `${SITE.name}: website, DNS, security and SEO checkers`, description: desc, path: '/', siteUrl, modules: ['components/navigation.js', 'components/tool-filter.js'], jsonLd: jsonLdGraph({ siteUrl, path: '/', name: SITE.name, description: desc }) }),
    body,
    scripts: `${navScript()}\n<script type="module" src="${assets.base}/js/components/tool-filter.js"></script>`,
  });
}

/** A code example with a copy button (enhanced by components/copy-buttons.js; hidden without JavaScript). */
const codeExample = (text, label) => `<div class="code-example"><pre class="code-block"><code>${esc(text)}</code></pre><button type="button" class="btn" data-copy="${esc(text)}" aria-label="${esc(`Copy ${label}`)}" hidden>${icon('copy')}<span>Copy</span></button></div>`;

function endpointDoc(a) {
  const tool = toolById(a.tool);
  const params = table(['Parameter', 'Required', 'Description', 'Values'], a.params.map((p) => [`<code>${esc(p.name)}</code>`, p.required ? 'Yes' : 'No', esc(p.description), p.enum ? `${p.enum.map((v) => `<code>${esc(v)}</code>`).join(', ')}${p.default ? `<br>Default: <code>${esc(p.default)}</code>` : ''}` : (p.example ? `Example: <code>${esc(p.example)}</code>` : '')]));
  return `<section class="content-box doc-entry" aria-labelledby="${a.id}-h" id="${a.id}">
    <h3 id="${a.id}-h"><code>GET ${esc(a.path)}</code></h3>
    <p>${esc(a.summary)}. ${esc(a.description)} Used by the <a href="${toolUrl(tool)}">${esc(tool.title)}</a>.</p>
    ${params}
    <p>Example:</p>
    ${codeExample(a.example, `${a.path} example`)}
    <p>Rate limit: ${a.limit} requests per minute per client (best effort). ${a.cacheSeconds ? `Responses may be cached for ${a.cacheSeconds} s.` : 'Responses are not cached.'}</p>
  </section>`;
}

export function renderDocs(siteUrl) {
  const path = '/docs/';
  const crumbItems = [{ name: 'Home', href: '/' }, { name: 'API documentation', href: path }];
  const desc = 'Reference for the Checker Tools HTTP API: endpoints, parameters, response format, error codes, supported DNS record types, data sources and limits.';
  const errors = table(['Code', 'HTTP status', 'Meaning'], Object.entries(ERROR_CODES).map(([c, [s, m]]) => [`<code>${c}</code>`, String(s), esc(m)]));
  const providers = table(['Value', 'Resolver', 'Endpoint'], Object.entries(DOH_PROVIDERS).map(([k, p]) => [`<code>${k}</code>`, esc(p.label), `<code>${esc(p.url)}</code>`]));
  const toc = [['overview-h', 'Overview'], ['endpoints-h', 'Endpoints'], ['checks', 'Checker endpoints'], ['errors-h', 'Error codes'], ['types-h', 'DNS record types'], ['limits-h', 'Data sources and limits']];
  const body = `${nav(null, 'docs')}
<main id="main" class="site-container page-layout" tabindex="-1">
  <header class="page-header">
  ${crumbs(crumbItems)}
  <h1 class="page-title">${icon('book')}<span>API documentation</span></h1>
  <p class="page-description">The tools on this site are backed by a small, read-only JSON API. It exists to serve this website and is provided without any uptime guarantee. Machine-readable descriptions: <a href="/openapi.json">OpenAPI 3.1 (JSON)</a> and <a href="/llms.txt">llms.txt</a>.</p>
  </header>
  <nav class="content-box doc-nav" aria-labelledby="toc-h">
    <h2 id="toc-h" class="section-title">On this page</h2>
    <ul class="chip-list">${toc.map(([id, label]) => `<li><a class="chip" href="#${id}">${label}</a></li>`).join('')}</ul>
  </nav>
  <section class="content-box prose" aria-labelledby="overview-h">
    <h2 id="overview-h">Overview</h2>
    <ul>
      <li>All endpoints use <code>GET</code> and return <code>application/json; charset=utf-8</code>.</li>
      <li>The API is same-origin only. It sends no CORS headers, and cross-origin or cross-site browser requests are rejected with <code>CROSS_ORIGIN</code>.</li>
      <li>Responses to probing endpoints are <code>no-store</code>. Pages under <code>/api/</code> are excluded from search indexing.</li>
      <li>Please be considerate: limits are enforced per client and abusive traffic may be blocked.</li>
    </ul>
    <h3>Response format</h3>
    <p>Success: <code>{"ok": true, ...}</code> with endpoint-specific fields. Failure: <code>{"ok": false, "error": {"code": "...", "message": "...", "details": {}}}</code> with a matching HTTP status. Upstream failures that still allow partial output (for example one resolver timing out) are reported per item as <code>status: "TIMEOUT"</code> or <code>"ERROR"</code>, never as a fabricated success.</p>
  </section>
  <section class="content-box" aria-labelledby="endpoints-h">
    <h2 id="endpoints-h" class="section-title">Endpoints</h2>
    <div class="content-grid">
    ${API_LEGACY.map(endpointDoc).join('\n    ')}
    </div>
  </section>
  <section class="content-box prose" aria-labelledby="checks-h" id="checks">
    <h2 id="checks-h">Checker endpoints</h2>
    <p>Every other server-side tool uses one route, <code>GET /api/check/{id}</code>, and returns the shared report format: <code>status</code> (<code>pass</code>, <code>warn</code>, <code>fail</code> or <code>info</code>), <code>headline</code>, <code>findings</code> (severity, evidence, remediation), <code>sections</code>, <code>providers</code>, <code>unavailable</code> and <code>checkedAt</code>. Parameters are listed per tool below and in the <a href="/openapi.json">OpenAPI specification</a>. Developer tools run in the browser and have no endpoint.</p>
    ${table(['Tool', 'Endpoint', 'Parameters', 'Per minute'], API_CHECKS.map((a) => [`<a href="${toolUrl(toolById(a.tool))}">${esc(toolById(a.tool).title)}</a>`, `<code>${esc(a.path)}</code>`, a.params.map((p) => `<code>${esc(p.name)}${p.required ? '*' : ''}</code>`).join(', '), String(a.limit)]))}
    <p>Parameters marked with * are required. Example:</p>
    ${codeExample('/api/check/redirect-checker?url=http://github.com', 'checker endpoint example')}
  </section>
  <section class="content-box prose" aria-labelledby="errors-h"><h2 id="errors-h">Error codes</h2>${errors}</section>
  <section class="content-box prose" aria-labelledby="types-h">
    <h2 id="types-h">Supported DNS record types</h2>
    <p>${DNS_TYPE_LIST.map((t) => `<code>${t}</code>`).join(', ')}. Propagation supports A, AAAA, CNAME, MX, NS and TXT.</p>
    <h3>DNS-over-HTTPS resolvers</h3>
    ${providers}
    <p>Resolvers are recursive and cache answers. Their locations are not verified, so none are reported.</p>
  </section>
  <section class="content-box prose" aria-labelledby="limits-h">
    <h2 id="limits-h">Data sources and limits</h2>
    <ul>
      <li><strong>RDAP:</strong> the server is found in the <a href="https://data.iana.org/rdap/dns.json" rel="noopener">IANA bootstrap registry</a>, cached for 24 hours per instance. Only HTTPS endpoints are used. TLDs missing from the registry return <code>UNSUPPORTED_TLD</code>.</li>
      <li><strong>HTTP tools:</strong> only <code>http</code> and <code>https</code> on ports 80, 443, 8080 and 8443. Private, loopback, link-local and reserved destinations are blocked and every redirect hop is revalidated. Timeout ${LIMITS.httpTimeoutMs / 1000} s, at most ${LIMITS.maxRedirects} redirects, response bodies are not read.</li>
      <li><strong>IP lookup:</strong> ASN data comes from Team Cymru's DNS service and network data from RDAP. There is no geolocation database.</li>
      <li><strong>SSL:</strong> a TLS 1.2 handshake only. Signatures and revocation are not verified, and Cloudflare-proxied hosts usually cannot be inspected.</li>
    </ul>
    <p>See <a href="/privacy/">privacy and data handling</a> for how requests are processed.</p>
  </section>
</main>
${footer()}`;
  return layout({
    headHtml: head({ title: `API documentation | ${SITE.name}`, description: desc, path, siteUrl, modules: ['components/navigation.js', 'components/copy-buttons.js', 'components/notifications.js', 'core/dom.js'], jsonLd: jsonLdGraph({ siteUrl, path, name: `API documentation | ${SITE.name}`, description: desc, crumbItems }) }),
    body,
    scripts: `${navScript()}\n<script type="module" src="${assets.base}/js/components/copy-buttons.js"></script>`,
  });
}

export function renderPrivacy(siteUrl) {
  const path = '/privacy/';
  const crumbItems = [{ name: 'Home', href: '/' }, { name: 'Privacy and data handling', href: path }];
  const desc = 'What happens to the domains, URLs and IP addresses you enter in Checker Tools, which third parties receive them, and what this site does not do.';
  const body = `${nav(null)}
<main id="main" class="site-container page-layout" tabindex="-1">
  <header class="page-header">
  ${crumbs(crumbItems)}
  <h1 class="page-title">${icon('shield-halved')}<span>Privacy and data handling</span></h1>
  <p class="page-description">A plain description of how queries are handled. It is not legal advice, and it describes this software, not the policies of the third parties named below.</p>
  </header>
  <div class="content-grid">
  <section class="content-box prose" aria-labelledby="stores-h">
    <h2 id="stores-h">What this site stores</h2>
    <ul>
      <li>There is no database, no user accounts, no cookies set by this site and no advertising scripts. The hosting account has Cloudflare Web Analytics enabled: Cloudflare adds its beacon script to pages, which reports page views and performance timings to Cloudflare without cookies. The Content Security Policy allows only that beacon and this site's own scripts. Nothing you type into a tool is sent to it.</li>
      <li>Rate limiting keeps a short-lived counter per client address in memory of the serving instance only.</li>
      <li>After a successful check, the page puts your input in its own address (for example <code>?name=example.com</code>) so you can share or reload the result. That address is visible in your browser history.</li>
    </ul>
  </section>
  <section class="content-box prose" aria-labelledby="third-h">
    <h2 id="third-h">Who receives what you enter</h2>
    <ul>
      <li><strong>DNS tools:</strong> the domain name goes to the DNS-over-HTTPS resolver you select (Cloudflare, Google, AdGuard, NextDNS or DNS.SB). Propagation sends it to all five.</li>
      <li><strong>WHOIS / RDAP:</strong> the domain goes to IANA (bootstrap file, which contains no query), then to the registry and, where applicable, the registrar RDAP server.</li>
      <li><strong>IP lookup:</strong> the address goes to a DNS resolver (reverse DNS and Team Cymru ASN data) and to the regional internet registry's RDAP server.</li>
      <li><strong>HTTP and SSL tools:</strong> the target server receives a request from Cloudflare's network. It sees a Cloudflare address and the user agent <code>CheckerTools/1.0</code>, not your address.</li>
      <li><strong>Hosting:</strong> the site and API run on Cloudflare Pages, which processes standard request metadata under Cloudflare's own policies.</li>
    </ul>
  </section>
  <section class="content-box prose span-full" aria-labelledby="care-h">
    <h2 id="care-h">Things to be aware of</h2>
    <ul>
      <li>Do not enter secrets in URLs. A URL you check is sent to its server, including any query string.</li>
      <li>"Your own IP" in the IP tool uses the address Cloudflare sees for your connection. City and region come from Cloudflare's request metadata and appear only for your own address.</li>
      <li>Security issues can be reported privately through GitHub Security Advisories on the <a href="${SITE.repo}" rel="noopener">project repository</a>.</li>
    </ul>
    <p>Back to the <a href="/docs/">API documentation</a> or <a href="/">all tools</a>.</p>
  </section>
  </div>
</main>
${footer()}`;
  return layout({
    headHtml: head({ title: `Privacy and data handling | ${SITE.name}`, description: desc, path, siteUrl, modules: ['components/navigation.js'], jsonLd: jsonLdGraph({ siteUrl, path, name: `Privacy and data handling | ${SITE.name}`, description: desc, crumbItems }) }),
    body,
    scripts: navScript(),
  });
}

export function render404(siteUrl) {
  const body = `${nav(null)}
<main id="main" class="site-container page-layout" tabindex="-1"><header class="page-header"><h1 class="page-title">Page not found</h1><p class="page-description">That page does not exist. Choose a tool from the Tools menu or go to the <a href="/">home page</a>.</p></header></main>
${footer()}`;
  return layout({
    headHtml: head({ title: `Page not found | ${SITE.name}`, description: 'The requested page does not exist. Use the menu to open one of the DNS, RDAP, HTTP, SSL or IP checker tools.', path: '/404.html', siteUrl, noindex: true }),
    body,
    scripts: navScript(),
  });
}

/* ---------- machine-readable files ---------- */

/** @param {{path:string, lastmod:string|null}[]} pages */
export function renderSitemap(siteUrl, pages) {
  const urls = pages.map((p) => `  <url><loc>${siteUrl}${p.path}</loc>${p.lastmod ? `<lastmod>${p.lastmod}</lastmod>` : ''}</url>`).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;
}

export const renderRobots = (siteUrl) => `User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: ${siteUrl}/sitemap.xml\n`;

export function renderLlms(siteUrl) {
  const tools = ACTIVE_CATEGORIES.map((c) => `### ${c.title}\n${toolsInCategory(c.id).map((t) => `- [${t.title}](${siteUrl}${toolUrl(t)}): ${t.description}`).join('\n')}`).join('\n\n');
  const endpoints = API_LEGACY.map((a) => `- \`GET ${a.path}\` (${a.params.map((p) => `${p.name}${p.required ? '' : '?'}`).join(', ')}): ${a.summary}. Example: ${siteUrl}${a.example}`).join('\n');
  return `# ${SITE.name}

> ${SITE.description} Every result comes from a live query to a public DNS resolver, RDAP registry or the target server. Nothing is simulated. This file is generated from the site's source at build time.

Site: ${siteUrl}/
Source code: ${SITE.repo}

## Tools

${tools}

## Documentation

- [API documentation](${siteUrl}/docs/): endpoints, parameters, response format, error codes.
- [OpenAPI 3.1 specification](${siteUrl}/openapi.json): machine-readable API description.
- [Privacy and data handling](${siteUrl}/privacy/): which third parties receive entered values.
- [Sitemap](${siteUrl}/sitemap.xml)

## API endpoints

Tool categories: ${ACTIVE_CATEGORIES.map((c) => `[${c.title}](${siteUrl}${hubUrl(c)})`).join(', ')}. All tools with search: ${siteUrl}/tools/

All endpoints are \`GET\`, return JSON of the form \`{"ok":true,...}\` or \`{"ok":false,"error":{"code","message"}}\`, are same-origin (no CORS headers) and rate limited. The API serves this website; use it considerately.

${endpoints}
- \`GET /api/check/{id}\`: one route for the ${API_CHECKS.length} other server-side tools; \`id\` is the tool's URL slug (for example \`redirect-checker\`). Returns the shared report format. Parameters per tool are in ${siteUrl}/openapi.json. Example: ${siteUrl}/api/check/redirect-checker?url=http://github.com. Developer tools run in the browser and have no endpoint.

## Capabilities and behaviour

- DNS record types: ${DNS_TYPE_LIST.join(', ')}. Queries use DNS-over-HTTPS resolvers: ${Object.values(DOH_PROVIDERS).map((p) => p.label).join('; ')}. Answers come from recursive resolvers and include their caches.
- RDAP: the server is discovered from the IANA bootstrap registry (https://data.iana.org/rdap/dns.json, cached 24 hours). For thin registries such as .com the registrar's RDAP server is queried too. Only HTTPS is used. Redacted fields are shown as published and never filled in. TLDs missing from the bootstrap registry (for example .io) are reported as unsupported.
- HTTP tools: server-side GET/HEAD from Cloudflare's network. Redirects are followed manually (maximum ${LIMITS.maxRedirects}) and each hop is validated. Only response headers are read.
- IP lookup: IPv4 and IPv6 classification, reverse DNS, ASN (Team Cymru DNS service) and network registration data (RDAP). There is no geolocation database; the country is the registration country.
- Propagation: compares answers from five public resolvers queried from Cloudflare's network. It is not a geographic measurement.

## Limitations

- SSL certificate inspection uses a TLS 1.2 handshake only; TLS 1.3-only servers cannot be read. Signatures and revocation are not verified. Cloudflare-proxied hosts usually cannot be inspected because Workers cannot open sockets to Cloudflare's own network.
- Some websites block or vary responses for automated clients, so HTTP results may differ from what a browser sees.
- Results depend on third-party services (resolvers, RDAP servers, Team Cymru) and can be rate limited or unavailable; such failures are reported as errors.

## Security and privacy

- Outbound requests are limited to public internet destinations: http/https only, ports 80, 443, 8080 and 8443, private/loopback/link-local/reserved addresses blocked, redirects revalidated.
- No accounts, cookies or database. The hosting account runs Cloudflare Web Analytics (cookieless page-view and performance reporting); see the privacy page for details.
- Adding this file does not guarantee that any AI system will index or cite this site.
`;
}

export function renderOpenApi(siteUrl) {
  const paths = {};
  for (const a of API) {
    paths[a.path] = {
      get: {
        operationId: `get_${a.id}`, summary: a.summary, description: a.description, tags: [toolById(a.tool).category],
        externalDocs: { url: `${siteUrl}/docs/#${a.id}` },
        parameters: a.params.map((p) => ({ name: p.name, in: 'query', required: p.required, description: p.description, schema: { type: 'string', ...(p.enum ? { enum: p.enum } : {}), ...(p.default ? { default: p.default } : {}) }, ...(p.example ? { example: p.example } : {}) })),
        responses: {
          200: { description: 'Success. The body always contains ok: true plus endpoint-specific fields.', content: { 'application/json': { schema: { $ref: '#/components/schemas/Success' } } } },
          default: { description: 'Error. HTTP status matches the error code (400, 403, 404, 429, 502, 504 or 500).', content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } }, headers: { 'Retry-After': { description: 'Seconds to wait, on 429 responses.', schema: { type: 'integer' } } } },
        },
      },
    };
  }
  return JSON.stringify({
    openapi: '3.1.0',
    info: { title: `${SITE.name} API`, version: '1.0.0', description: `${SITE.description} Same-origin JSON API that backs the website. No guarantees of availability.`, license: { name: 'MIT', identifier: 'MIT' } },
    servers: [{ url: siteUrl }],
    paths,
    components: {
      schemas: {
        Success: { type: 'object', required: ['ok'], properties: { ok: { const: true } }, additionalProperties: true },
        Error: { type: 'object', required: ['ok', 'error'], properties: { ok: { const: false }, error: { type: 'object', required: ['code', 'message'], properties: { code: { type: 'string', enum: Object.keys(ERROR_CODES) }, message: { type: 'string' }, details: { type: 'object', additionalProperties: true } } } } },
      },
    },
  }, null, 2);
}

/**
 * Cloudflare Pages `_headers`. Rules are disjoint on purpose: when several rules match one URL, Pages joins duplicate
 * headers with commas, which turns most security headers into invalid values. Each URL therefore matches exactly one
 * block. `!` detaches a header Pages would otherwise add (Access-Control-Allow-Origin: * on static files).
 * Function (API) responses are not touched by this file; they get their headers from src/core/response.js.
 */
export function renderHeaders() {
  const block = (path, headers, detach = []) => `${path}\n${[...detach.map((h) => `  ! ${h}`), ...Object.entries(headers).map(([k, v]) => `  ${k}: ${v}`)].join('\n')}\n`;
  const documentHeaders = {
    // Cloudflare Web Analytics is enabled on the hosting account, so its two origins are allowed (see security-headers.js).
    'Content-Security-Policy': documentCsp([BOOT_HASH]),
    ...COMMON_HEADERS,
    ...DOCUMENT_HEADERS,
  };
  const html = (path, cache) => block(path, { ...documentHeaders, 'Cache-Control': cache }, ['Access-Control-Allow-Origin']);
  const file = (path, { cors = false, corp = 'cross-origin', cache = 'public, max-age=3600, must-revalidate', type } = {}) => block(path, {
    'Content-Security-Policy': RESOURCE_CSP,
    ...COMMON_HEADERS,
    'Cross-Origin-Resource-Policy': corp,
    ...(type ? { 'Content-Type': type } : {}),
    ...(cors ? { 'Access-Control-Allow-Origin': '*' } : {}),
    'Cache-Control': cache,
  }, cors ? [] : ['Access-Control-Allow-Origin']);
  return [
    '# Generated by scripts/build.js from src/core/security-headers.js. Do not edit by hand.',
    html('/', 'public, max-age=300, must-revalidate'),
    html('/*/', 'public, max-age=300, must-revalidate'),
    html('/404.html', 'no-store'),
    // Content-hashed build output: immutable, same-origin only.
    block('/assets/*', { 'X-Content-Type-Options': 'nosniff', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cache-Control': 'public, max-age=31536000, immutable' }, ['Access-Control-Allow-Origin']),
    // Public machine-readable files: readable by any site or agent (CORS *), never executable.
    file('/llms.txt', { cors: true, type: 'text/plain; charset=utf-8' }),
    file('/openapi.json', { cors: true, type: 'application/json; charset=utf-8' }),
    file('/robots.txt', { type: 'text/plain; charset=utf-8' }),
    file('/sitemap.xml'),
    // Fixed URLs referenced by other sites (link previews, browsers): embeddable cross-origin, short cache so header changes propagate.
    file('/og-image.png'),
    file('/favicon.svg'),
  ].join('\n');
}

export { apiById };
