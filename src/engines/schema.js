// Structured-data (JSON-LD) extraction and checks. It validates structure and the properties Google documents as required or
// recommended for a set of common types. It is not a complete schema.org validator and does not decide rich-result eligibility.

const T = (required, recommended = [], note = '') => ({ required, recommended, note });
// Each required entry may be an array meaning "at least one of".
export const TYPE_RULES = {
  Article: T([], ['headline', 'image', 'datePublished', 'dateModified', 'author']),
  NewsArticle: T([], ['headline', 'image', 'datePublished', 'dateModified', 'author']),
  BlogPosting: T([], ['headline', 'image', 'datePublished', 'dateModified', 'author']),
  Product: T(['name', ['offers', 'review', 'aggregateRating']], ['image', 'description', 'sku', 'brand']),
  Organization: T([], ['name', 'url', 'logo', 'sameAs']),
  LocalBusiness: T(['name', 'address'], ['telephone', 'openingHoursSpecification', 'geo', 'url', 'image']),
  Person: T([], ['name', 'url', 'sameAs']),
  WebSite: T([], ['name', 'url', 'potentialAction']),
  WebPage: T([], ['name', 'description']),
  FAQPage: T(['mainEntity'], []),
  BreadcrumbList: T(['itemListElement'], []),
  Event: T(['name', 'startDate', 'location'], ['endDate', 'description', 'image', 'offers', 'eventStatus']),
  Recipe: T(['name', 'image'], ['author', 'datePublished', 'description', 'recipeIngredient', 'recipeInstructions', 'aggregateRating']),
  VideoObject: T(['name', 'thumbnailUrl', 'uploadDate'], ['description', 'contentUrl', 'embedUrl', 'duration']),
  JobPosting: T(['title', 'description', 'datePosted', 'hiringOrganization', ['jobLocation', 'applicantLocationRequirements']], ['validThrough', 'baseSalary', 'employmentType']),
  Review: T(['itemReviewed', 'reviewRating', 'author'], ['datePublished', 'reviewBody']),
  SoftwareApplication: T(['name', ['offers', 'aggregateRating', 'review']], ['operatingSystem', 'applicationCategory']),
  ImageObject: T(['contentUrl'], ['license', 'creator']),
  Course: T(['name', 'description'], ['provider']),
  Question: T(['name', 'acceptedAnswer'], []),
  ListItem: T(['position'], ['name', 'item']),
};

const typesOf = (node) => [].concat(node['@type'] ?? []).map(String);
const present = (v) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0);

/** Extract all JSON-LD blocks from a parsed page; returns { blocks:[{ok,error?,data?,index,bytes}] }. */
export function extractJsonLd(page) {
  return page.scripts.filter((s) => (s.type || '').toLowerCase().split(';')[0].trim() === 'application/ld+json').map((s, index) => {
    const text = (s.text || '').trim();
    try { return { index, ok: true, data: JSON.parse(text), bytes: text.length }; } catch (e) { return { index, ok: false, error: String(e.message).slice(0, 200), bytes: text.length, snippet: text.slice(0, 120) }; }
  });
}

/** Nesting deeper than this is not structured data anyone consumes; stopping there keeps hostile input from exhausting the stack. */
export const MAX_GRAPH_DEPTH = 32;

/** Flatten @graph and top-level arrays into a node list (iteratively, at most MAX_GRAPH_DEPTH levels). */
export function flattenNodes(data) {
  const out = [];
  const stack = [[data, 0]];
  while (stack.length) {
    const [n, depth] = stack.pop();
    if (depth > MAX_GRAPH_DEPTH) continue;
    if (Array.isArray(n)) { for (let i = n.length - 1; i >= 0; i--) stack.push([n[i], depth + 1]); continue; }
    if (!n || typeof n !== 'object') continue;
    if (n['@type']) out.push(n);
    if (n['@graph']) stack.push([n['@graph'], depth + 1]);
  }
  return out;
}

/** Validate a JSON-LD root; returns node summaries plus findings-like issues {severity,title,evidence,remediation}. */
export function validateJsonLd(data, label = 'JSON-LD') {
  const issues = [];
  const nodes = [];
  const roots = Array.isArray(data) ? data : [data];
  const ctxOk = (c) => [].concat(c ?? []).some((x) => typeof x === 'string' ? /^https?:\/\/schema\.org\/?$/.test(x) : typeof x === 'object' && x && /schema\.org/.test(String(x['@vocab'] ?? '')));
  for (const root of roots) {
    if (!root || typeof root !== 'object') { issues.push({ severity: 'medium', title: `${label}: root is not an object`, evidence: String(root).slice(0, 80), remediation: 'JSON-LD must be an object or an array of objects.' }); continue; }
    if (!ctxOk(root['@context'])) issues.push({ severity: 'medium', title: `${label}: missing or unusual @context`, evidence: `@context: ${JSON.stringify(root['@context'] ?? null)}`, remediation: 'Set "@context": "https://schema.org".' });
    for (const node of flattenNodes(root)) {
      const types = typesOf(node);
      for (const type of types) {
        const rule = TYPE_RULES[type];
        const known = Boolean(rule);
        const missingRequired = [];
        const missingRecommended = [];
        if (rule) {
          for (const req of rule.required) {
            const opts = [].concat(req);
            if (!opts.some((k) => present(node[k]))) missingRequired.push(opts.join(' or '));
          }
          for (const rec of rule.recommended) if (!present(node[rec])) missingRecommended.push(rec);
        }
        // nested checks for the most common rich types
        if (type === 'FAQPage') for (const q of [].concat(node.mainEntity ?? [])) {
          if (!typesOf(q).includes('Question') || !present(q.name)) missingRequired.push('mainEntity Question with name');
          else if (!present(q.acceptedAnswer?.text)) missingRequired.push(`acceptedAnswer.text for "${String(q.name).slice(0, 40)}"`);
        }
        if (type === 'BreadcrumbList') [].concat(node.itemListElement ?? []).forEach((li, i) => { if (!present(li?.position)) missingRequired.push(`itemListElement[${i}].position`); if (!present(li?.name) && !present(li?.item?.name)) missingRequired.push(`itemListElement[${i}].name`); });
        nodes.push({ type, known, name: typeof node.name === 'string' ? node.name : typeof node.headline === 'string' ? node.headline : '', id: node['@id'] || '', missingRequired, missingRecommended });
        if (missingRequired.length) issues.push({ severity: 'high', title: `${type}: missing required ${missingRequired.length === 1 ? 'property' : 'properties'}`, evidence: missingRequired.join(', '), remediation: `Add ${missingRequired.join(', ')} to the ${type} markup (Google's structured data documentation lists these as required for rich results).` });
        if (missingRecommended.length) issues.push({ severity: 'low', title: `${type}: recommended properties missing`, evidence: missingRecommended.join(', '), remediation: 'Adding these properties makes the markup more complete.' });
        if (!known) issues.push({ severity: 'info', title: `${type}: no property checks available`, evidence: 'This type is outside the set this tool checks.', remediation: 'Validate it with the Schema Markup Validator at validator.schema.org.' });
      }
    }
  }
  return { nodes, issues };
}
