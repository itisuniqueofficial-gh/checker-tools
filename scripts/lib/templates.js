// Build-time HTML templates. Output is plain static HTML; no runtime rendering is needed for SEO.
import { TOOLS, TOOL_NOTES } from '../../src/core/tools.js';
import { SITE, DOH_PROVIDERS, DEFAULT_PROVIDER } from '../../src/core/constants.js';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export const toolUrl = (t) => `/${t.path}/`;

function nav(activeId) {
  const links = TOOLS.map((t) => `<li><a href="${toolUrl(t)}"${t.id === activeId ? ' aria-current="page"' : ''}><i class="fa-solid ${t.icon}" aria-hidden="true"></i><span>${esc(t.title)}</span></a></li>`).join('');
  return `<header class="site-header">
  <div class="container header-bar">
    <a class="brand" href="/"><i class="fa-solid fa-stethoscope" aria-hidden="true"></i><span>${esc(SITE.name)}</span></a>
    <button class="nav-toggle btn" type="button" aria-expanded="false" aria-controls="site-nav"><i class="fa-solid fa-bars" aria-hidden="true"></i><span>Tools</span></button>
  </div>
  <nav id="site-nav" class="site-nav" aria-label="Tools"><div class="container"><ul>${links}</ul></div></nav>
</header>`;
}

function footer() {
  return `<footer class="site-footer"><div class="container">
  <p>${esc(SITE.name)} runs real queries against public DNS, RDAP and HTTP services. Results reflect what those services return when you check.</p>
  <p><a href="${SITE.repo}" rel="noopener">Source on GitHub</a> · <a href="/sitemap.xml">Sitemap</a></p>
</div></footer>`;
}

function head({ title, description, canonical, siteUrl, jsonLd }) {
  const url = `${siteUrl}${canonical}`;
  return `<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta name="theme-color" content="#ffffff">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${esc(SITE.name)}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:url" content="${esc(url)}">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}">
<link rel="stylesheet" href="/assets/vendor/fontawesome/css/fontawesome.min.css">
<link rel="stylesheet" href="/assets/vendor/fontawesome/css/solid.min.css">
<link rel="stylesheet" href="/assets/css/site.css">
${jsonLd ? `<script type="application/ld+json">${JSON.stringify(jsonLd).replace(/</g, '\\u003c')}</script>` : ''}`;
}

function field(f) {
  const id = `f-${f.name}`;
  const hint = f.hint ? `<p class="hint" id="${id}-hint">${esc(f.hint)}</p>` : '';
  const described = f.hint ? ` aria-describedby="${id}-hint"` : '';
  if (f.type === 'checkboxes') {
    const boxes = f.options.map((o) => `<label class="check"><input type="checkbox" name="${f.name}" value="${o}"${f.defaults?.includes(o) ? ' checked' : ''}><span>${o}</span></label>`).join('');
    return `<fieldset class="field"><legend>${esc(f.label)}</legend><div class="checks">${boxes}</div><div class="mini-actions"><button type="button" class="link-btn" data-check-all="${f.name}">Select all</button><button type="button" class="link-btn" data-check-none="${f.name}">Select none</button></div></fieldset>`;
  }
  if (f.type === 'provider') {
    const opts = Object.entries(DOH_PROVIDERS).map(([k, p]) => `<option value="${k}"${k === DEFAULT_PROVIDER ? ' selected' : ''}>${esc(p.label)}</option>`).join('');
    return `<div class="field"><label for="${id}">${esc(f.label)}</label><select id="${id}" name="${f.name}">${opts}</select></div>`;
  }
  if (f.type === 'select') {
    const opts = f.options.map((o) => `<option value="${o}"${f.defaults?.includes(o) ? ' selected' : ''}>${o}</option>`).join('');
    return `<div class="field field-narrow"><label for="${id}">${esc(f.label)}</label><select id="${id}" name="${f.name}">${opts}</select></div>`;
  }
  const inputType = f.type === 'url' ? 'url' : f.type === 'number' ? 'number' : 'text';
  const extra = f.type === 'number' ? ' min="1" max="65535" inputmode="numeric"' : f.type === 'url' ? ' inputmode="url"' : ' inputmode="text"';
  const value = f.defaults?.[0] ? ` value="${esc(f.defaults[0])}"` : '';
  return `<div class="field field-grow${f.type === 'number' ? ' field-narrow' : ''}"><label for="${id}">${esc(f.label)}</label><input id="${id}" name="${f.name}" type="${inputType}"${extra}${value} placeholder="${esc(f.placeholder || '')}" autocomplete="off" autocapitalize="off" spellcheck="false"${f.required ? ' required' : ''}${described}>${hint}</div>`;
}

const layout = ({ headHtml, body, scripts, bodyClass = '' }) => `<!doctype html>
<html lang="en">
<head>
${headHtml}
</head>
<body class="${bodyClass}">
<a class="skip-link" href="#main">Skip to content</a>
${body}
${scripts}
</body>
</html>
`;

export function renderToolPage(tool, siteUrl) {
  const notes = TOOL_NOTES[tool.id];
  const others = TOOLS.filter((t) => t.id !== tool.id).map((t) => `<li><a href="${toolUrl(t)}">${esc(t.title)}</a></li>`).join('');
  const title = `${tool.title} | ${SITE.name}`;
  const ld = {
    '@context': 'https://schema.org', '@type': 'WebApplication', name: tool.title, description: tool.description,
    url: `${siteUrl}${toolUrl(tool)}`, applicationCategory: 'DeveloperApplication', operatingSystem: 'Any', offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
  };
  const body = `${nav(tool.id)}
<main id="main" class="container" data-tool="${tool.id}">
  <nav class="crumbs" aria-label="Breadcrumb"><a href="/">Home</a> / <span>${esc(tool.title)}</span></nav>
  <h1><i class="fa-solid ${tool.icon}" aria-hidden="true"></i> ${esc(tool.title)}</h1>
  <p class="lead">${esc(tool.description)}</p>
  <section class="panel" aria-label="${esc(tool.title)} form">
    <form id="tool-form" novalidate>
      ${tool.fields.map((f) => field(f)).join('\n      ')}
      <div class="actions">
        <button type="submit" class="btn primary" id="submit-btn"><i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i><span>Check</span></button>
        <button type="button" class="btn" id="cancel-btn" hidden><i class="fa-solid fa-xmark" aria-hidden="true"></i><span>Cancel</span></button>
        <button type="reset" class="btn" id="clear-btn"><i class="fa-solid fa-eraser" aria-hidden="true"></i><span>Clear</span></button>
      </div>
      <p class="form-error" id="form-error" role="alert" hidden></p>
    </form>
    <noscript><p class="form-error">This tool needs JavaScript enabled to run queries.</p></noscript>
  </section>
  <section id="results" class="results" aria-live="polite" aria-label="Results" data-state="empty">
    <div class="state state-empty"><i class="fa-regular fa-circle" aria-hidden="true"></i><p>Enter a value above and press Check. Results appear here.</p></div>
  </section>
  <section class="prose" aria-labelledby="about-h">
    <h2 id="about-h">About this tool</h2>
    <p>${esc(notes.about)}</p>
    <h3>Limitations</h3>
    <ul>${notes.limits.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>
  </section>
  <section class="prose" aria-labelledby="more-h"><h2 id="more-h">More tools</h2><ul class="inline-list">${others}</ul></section>
</main>
${footer()}
<div id="toasts" class="toasts" role="status" aria-live="polite"></div>`;
  return layout({
    headHtml: head({ title, description: tool.description, canonical: toolUrl(tool), siteUrl, jsonLd: ld }),
    body,
    scripts: `<script type="module" src="/assets/js/tools/${tool.id}/index.js"></script>`,
  });
}

export function renderHome(siteUrl) {
  const cards = TOOLS.map((t) => `<li class="card"><a href="${toolUrl(t)}"><i class="fa-solid ${t.icon}" aria-hidden="true"></i><h3>${esc(t.title)}</h3><p>${esc(t.summary)}</p></a></li>`).join('');
  const ld = {
    '@context': 'https://schema.org', '@type': 'WebSite', name: SITE.name, url: siteUrl, description: SITE.description,
  };
  const body = `${nav(null)}
<main id="main" class="container">
  <h1>Network and domain checker tools</h1>
  <p class="lead">${esc(SITE.description)} Every result comes from a live query to a public DNS resolver, RDAP registry or the target server. Nothing is simulated.</p>
  <section aria-labelledby="tools-h"><h2 id="tools-h" class="sr-only">All tools</h2><ul class="cards">${cards}</ul></section>
  <section class="prose" aria-labelledby="how-h">
    <h2 id="how-h">How results are produced</h2>
    <ul>
      <li>DNS tools query public resolvers over DNS-over-HTTPS and name the resolver in every result.</li>
      <li>WHOIS / RDAP finds the registry through the IANA bootstrap file, so each TLD is queried at its own server.</li>
      <li>HTTP tools make server-side requests from Cloudflare with strict SSRF protection. Private and internal addresses are blocked.</li>
      <li>When a service is unavailable you see the actual failure, not a placeholder.</li>
    </ul>
  </section>
</main>
${footer()}`;
  return layout({
    headHtml: head({ title: `${SITE.name}: DNS, RDAP, HTTP, SSL and IP checkers`, description: SITE.description, canonical: '/', siteUrl, jsonLd: ld }),
    body,
    scripts: '<script type="module" src="/assets/js/components/navigation.js"></script>',
  });
}

export function render404(siteUrl) {
  const body = `${nav(null)}
<main id="main" class="container"><h1>Page not found</h1><p class="lead">That page does not exist. Pick a tool from the menu or go to the <a href="/">home page</a>.</p></main>
${footer()}`;
  return layout({
    headHtml: `${head({ title: `Page not found | ${SITE.name}`, description: 'Page not found.', canonical: '/404.html', siteUrl })}\n<meta name="robots" content="noindex">`,
    body,
    scripts: '<script type="module" src="/assets/js/components/navigation.js"></script>',
  });
}

export function renderSitemap(siteUrl, lastmod) {
  const urls = ['/', ...TOOLS.map(toolUrl)].map((p) => `  <url><loc>${siteUrl}${p}</loc><lastmod>${lastmod}</lastmod></url>`).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;
}

export function renderHeaders() {
  const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
  return `/*
  Content-Security-Policy: ${csp}
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin
  Strict-Transport-Security: max-age=31536000
/assets/*
  Cache-Control: public, max-age=3600, must-revalidate
/
  Cache-Control: public, max-age=300, must-revalidate
/*/
  Cache-Control: public, max-age=300, must-revalidate
`;
}
