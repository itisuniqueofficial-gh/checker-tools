// The six tool categories. Each has a hub page (/<path>/) generated at build time.
export const CATEGORIES = [
  {
    id: 'website', path: 'website-tools', title: 'Website Tools', short: 'Website', icon: 'earth-europe',
    summary: 'Check redirects, caching, compression, protocol support, response time and availability.',
    description: 'Website diagnostics that make real requests: redirect chains, broken links, HTTP/2 and HTTP/3, caching, compression, CORS, TTFB and uptime.',
    intro: 'These tools request your URL from Cloudflare\'s network and report exactly what the server returned: status codes, headers, timings and protocol details.',
  },
  {
    id: 'seo', path: 'seo-tools', title: 'SEO Tools', short: 'SEO', icon: 'magnifying-glass-chart',
    summary: 'Inspect meta tags, canonicals, sitemaps, headings, links, images and structured data on real pages.',
    description: 'SEO checkers that analyze the real HTML and metadata of a page: meta tags, canonical URLs, robots.txt, sitemaps, hreflang, schema, headings and links.',
    intro: 'Each tool fetches the live page and reports objective findings from its markup. There are no invented scores: every issue shows the evidence it was based on.',
  },
  {
    id: 'security', path: 'security-tools', title: 'Security Tools', short: 'Security', icon: 'shield-halved',
    summary: 'Audit security headers, CSP, HSTS, cookies, TLS, DNSSEC and email authentication.',
    description: 'Website and domain security checks with severity, evidence and remediation: CSP, security headers, HSTS, cookies, TLS, DNSSEC, SPF, DMARC and DKIM.',
    intro: 'Findings include the severity, the evidence that was observed and a recommended fix. Checks are passive and limited to what a normal visitor can request.',
  },
  {
    id: 'network', path: 'dns-network-tools', title: 'DNS & Network Tools', short: 'DNS & Network', icon: 'network-wired',
    summary: 'Look up DNS records, domains, nameservers, IP addresses, ASNs, subdomains and open ports.',
    description: 'DNS, domain and network lookups from real resolvers and registries: DNS records, WHOIS/RDAP, nameservers, ASN, IP geolocation, subdomains and ports.',
    intro: 'Data comes from public DNS resolvers, RDAP registries and named third-party datasets. Each result names its source and when it was retrieved.',
  },
  {
    id: 'developer', path: 'developer-tools', title: 'Developer Tools', short: 'Developer', icon: 'screwdriver-wrench',
    summary: 'Validate and convert code and data in your browser: JSON, YAML, XML, JWT, hashes, regex and more.',
    description: 'Developer utilities that run entirely in your browser: JSON, YAML, XML, HTML, CSS and JavaScript validators, JWT decoder, hashes, UUIDs, regex and cron.',
    intro: 'These tools process your input locally in your browser. Nothing you paste is uploaded, which matters for tokens, keys and source code.',
  },
  {
    id: 'crawler', path: 'ai-crawler-tools', title: 'AI & Crawler Tools', short: 'AI & Crawler', icon: 'robot',
    summary: 'See how search engines and AI crawlers are allowed to access a site, and what they receive.',
    description: 'Check robots.txt rules, llms.txt, structured data, indexability and how Googlebot, Bingbot and AI crawlers are treated by a real website.',
    intro: 'These tools compare what robots.txt allows with what the server actually returns to each crawler user agent. Accessibility is not the same as being indexed.',
  },
];

export const categoryById = (id) => CATEGORIES.find((c) => c.id === id);
