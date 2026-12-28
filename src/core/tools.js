// Single registry describing every published tool. The build script generates
// pages, navigation, sitemap and structured data from it.
import { DNS_TYPE_LIST, PROPAGATION_TYPES } from './constants.js';

export const TOOLS = [
  {
    id: 'dns', path: 'dns-checker', short: 'DNS', category: 'dns', icon: 'fa-server', title: 'DNS Checker',
    summary: 'Query A, AAAA, MX, TXT, CAA, DNSKEY and other record types over DNS-over-HTTPS.',
    description: 'Look up real DNS records for any domain over DNS-over-HTTPS. Choose record types and resolver, and see TTL and response status.',
    fields: [
      { name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true, hint: 'For PTR, an IPv4 or IPv6 address is converted to its reverse name.' },
      { name: 'types', label: 'Record types', type: 'checkboxes', options: DNS_TYPE_LIST, defaults: ['A', 'AAAA', 'MX', 'NS', 'TXT'] },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'rdap', path: 'whois-rdap-lookup', short: 'WHOIS / RDAP', category: 'domain', icon: 'fa-id-card', title: 'WHOIS / RDAP Lookup',
    summary: 'Registry data from the authoritative RDAP server for the domain\'s TLD.',
    description: 'Look up domain registration data using RDAP. The server is discovered from the IANA bootstrap registry, so each TLD uses its own registry.',
    fields: [{ name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true }],
  },
  {
    id: 'records', path: 'dns-records-checker', short: 'DNS Records', category: 'dns', icon: 'fa-list', title: 'DNS Records Checker',
    summary: 'Inspect every record for a hostname, or a single type, in one table.',
    description: 'Inspect all common DNS records for a hostname in one table, with type, value, TTL and priority, or filter to a single record type.',
    fields: [
      { name: 'name', label: 'Hostname', type: 'text', placeholder: 'www.example.com', required: true },
      { name: 'type', label: 'Record type', type: 'select', options: ['ALL', ...DNS_TYPE_LIST], defaults: ['ALL'] },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'headers', path: 'http-headers-checker', short: 'HTTP Headers', category: 'http', icon: 'fa-code', title: 'HTTP Headers Checker',
    summary: 'Fetch the real response headers of a URL, grouped into cache, security and CORS.',
    description: 'Inspect the response headers a server returns for a URL, including cache, security and CORS headers and the redirect chain.',
    fields: [
      { name: 'url', label: 'URL', type: 'url', placeholder: 'https://example.com', required: true },
      { name: 'method', label: 'Method', type: 'select', options: ['GET', 'HEAD'], defaults: ['GET'] },
    ],
  },
  {
    id: 'status', path: 'http-status-checker', short: 'HTTP Status', category: 'http', icon: 'fa-signal', title: 'HTTP Status Checker',
    summary: 'Check availability, status code, response time and the full redirect chain.',
    description: 'Check whether a URL is reachable and see its HTTP status, response time, final URL and redirect chain. Failures are classified.',
    fields: [{ name: 'url', label: 'URL', type: 'url', placeholder: 'https://example.com', required: true }],
  },
  {
    id: 'ssl', path: 'ssl-certificate-checker', short: 'SSL Certificate', category: 'security', icon: 'fa-lock', title: 'SSL Certificate Checker',
    summary: 'Read the certificate chain a server presents during a TLS 1.2 handshake.',
    description: 'Inspect the certificate a server presents over TLS: subject, issuer, validity, hostname match and chain. Uses a real TLS 1.2 handshake.',
    fields: [
      { name: 'host', label: 'Hostname', type: 'text', placeholder: 'example.com', required: true },
      { name: 'port', label: 'Port', type: 'number', placeholder: '443', defaults: ['443'] },
    ],
  },
  {
    id: 'nameservers', path: 'nameserver-checker', short: 'Nameservers', category: 'dns', icon: 'fa-network-wired', title: 'Nameserver Checker',
    summary: 'List authoritative nameservers, their IPs, and compare DNS with registry delegation.',
    description: 'Find the authoritative nameservers for a domain, resolve their addresses, read the SOA record and compare with the registry delegation from RDAP.',
    fields: [
      { name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'ip', path: 'ip-lookup', short: 'IP Lookup', category: 'network', icon: 'fa-location-dot', title: 'IP Lookup',
    summary: 'Classify an IPv4 or IPv6 address and show reverse DNS, ASN and registry network data.',
    description: 'Look up an IPv4 or IPv6 address: public or private classification, reverse DNS, ASN from Team Cymru and network data from RDAP.',
    fields: [{ name: 'ip', label: 'IP address', type: 'text', placeholder: '8.8.8.8 or 2001:4860:4860::8888', required: true, hint: 'Leave empty and press Lookup to inspect your own address.' }],
  },
  {
    id: 'cname', path: 'cname-checker', short: 'CNAME', category: 'dns', icon: 'fa-link', title: 'CNAME Checker',
    summary: 'Follow a CNAME chain to its target and show TTL and the final addresses.',
    description: 'Inspect CNAME records for a hostname, follow the full chain to the final target and see the resolved addresses and TTL at each step.',
    fields: [
      { name: 'name', label: 'Hostname', type: 'text', placeholder: 'www.example.com', required: true },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'propagation', path: 'dns-propagation-checker', short: 'Propagation', category: 'dns', icon: 'fa-globe', title: 'DNS Propagation Checker',
    summary: 'Compare answers from several independent public resolvers.',
    description: 'Compare DNS answers from several independent public DNS resolvers. This compares resolver answers, it is not a geographic measurement.',
    fields: [
      { name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true },
      { name: 'type', label: 'Record type', type: 'select', options: PROPAGATION_TYPES, defaults: ['A'] },
    ],
  },
];

export const CATEGORIES = [
  { id: 'dns', title: 'DNS Tools', summary: 'Look up records, follow CNAME chains, check nameservers and compare resolvers.' },
  { id: 'domain', title: 'Domain Tools', summary: 'Registration data from the authoritative registry.' },
  { id: 'http', title: 'HTTP Tools', summary: 'Request a URL and inspect the status, redirects and headers it returns.' },
  { id: 'security', title: 'SSL & Security Tools', summary: 'Read the certificate a server presents over TLS.' },
  { id: 'network', title: 'IP & Network Tools', summary: 'Classify an address and find its network, ASN and reverse DNS.' },
];

export const toolsInCategory = (id) => TOOLS.filter((t) => t.category === id);

// Deliberate internal-linking paths. `text` is the descriptive anchor text.
export const TOOL_RELATED = {
  dns: [
    { id: 'propagation', text: 'Compare these answers across five public resolvers' },
    { id: 'nameservers', text: 'Inspect the domain\'s authoritative nameservers' },
    { id: 'records', text: 'See every record type for a hostname in one table' },
  ],
  propagation: [
    { id: 'dns', text: 'Look up individual DNS record types in detail' },
    { id: 'nameservers', text: 'Verify nameserver delegation after a DNS change' },
    { id: 'rdap', text: 'Check the registry\'s nameserver data in WHOIS / RDAP' },
  ],
  nameservers: [
    { id: 'rdap', text: 'Read the registry\'s delegation in the WHOIS / RDAP lookup' },
    { id: 'propagation', text: 'Check whether resolvers agree on a DNS change' },
    { id: 'dns', text: 'Query NS and SOA records with the DNS Checker' },
  ],
  rdap: [
    { id: 'dns', text: 'Query the domain\'s DNS records' },
    { id: 'nameservers', text: 'Compare registry delegation with live nameservers' },
    { id: 'ssl', text: 'Check the domain\'s SSL certificate expiry' },
  ],
  records: [
    { id: 'dns', text: 'Choose resolvers and record types in the DNS Checker' },
    { id: 'cname', text: 'Follow a CNAME chain to its final target' },
    { id: 'propagation', text: 'Compare record answers across public resolvers' },
  ],
  cname: [
    { id: 'dns', text: 'Look up the target\'s A, AAAA and other records' },
    { id: 'records', text: 'List all records for the hostname' },
    { id: 'status', text: 'Confirm the hostname responds over HTTP' },
  ],
  headers: [
    { id: 'status', text: 'Check the HTTP status code and redirect chain' },
    { id: 'ssl', text: 'Inspect the site\'s SSL certificate' },
    { id: 'dns', text: 'Check the hostname\'s DNS records' },
  ],
  status: [
    { id: 'headers', text: 'Inspect the full HTTP response headers' },
    { id: 'ssl', text: 'Inspect the SSL certificate if the connection fails with a TLS error' },
    { id: 'dns', text: 'Check DNS if the hostname does not resolve' },
  ],
  ssl: [
    { id: 'headers', text: 'Check security headers such as HSTS' },
    { id: 'status', text: 'Check the HTTP status and redirects' },
    { id: 'rdap', text: 'Check when the domain registration expires' },
  ],
  ip: [
    { id: 'dns', text: 'Run a PTR (reverse DNS) query for an address in the DNS Checker' },
    { id: 'nameservers', text: 'Find the IP addresses of a domain\'s nameservers' },
    { id: 'headers', text: 'Inspect the HTTP headers of a site on this address' },
  ],
};

export const toolById = (id) => TOOLS.find((t) => t.id === id);

// Long-form notes rendered on each tool page: what it does and what it cannot do.
export const TOOL_NOTES = {
  dns: {
    about: 'Queries are sent from Cloudflare\'s network to the selected public resolver over DNS-over-HTTPS. The result is what that resolver returned at that moment, including its cache. TTLs are the remaining cache time reported by the resolver.',
    limits: ['Answers come from recursive resolvers, not directly from authoritative servers.', 'Some resolvers do not support every record type; an empty NOERROR answer means the name exists but has no record of that type.'],
  },
  rdap: {
    about: 'RDAP is the modern replacement for WHOIS. The authoritative server for the TLD is read from the IANA bootstrap registry. For thin registries such as .com, the registrar\'s own RDAP server is queried as well, and each value is labelled with its source.',
    limits: ['Not every TLD publishes RDAP. Country-code TLDs such as .io are often missing from the IANA registry.', 'Personal data is frequently redacted by registrars. Redacted values are shown as published and never filled in.', 'Registries rate limit requests; a rate-limit response is shown as such.'],
  },
  records: {
    about: 'Shows every common record type for a hostname in one table. It uses the same DNS engine as the DNS Checker.',
    limits: ['ALL mode sends one query per record type (14 queries).', 'DNS does not offer a "list all records" query, so types outside the supported list are not shown.'],
  },
  headers: {
    about: 'The request is made server-side from Cloudflare. Only response headers are read; the body is discarded. Redirects are followed manually and every destination is validated before it is requested.',
    limits: ['Some sites reject or alter responses for automated clients, so headers may differ from what a browser sees.', 'Headers the server does not send are not visible. A missing security header is reported as "not present", not as a security grade.', 'Only ports 80, 443, 8080 and 8443 are allowed. Private, loopback and link-local destinations are blocked.'],
  },
  status: {
    about: 'Sends a real GET request from Cloudflare\'s network and reports the status line, response time to headers, redirect chain and final URL. Failures are classified as DNS, connection, timeout or TLS errors.',
    limits: ['Response time is measured from the Cloudflare location serving your request, not from your device.', 'A site that blocks automated clients may return 403 or 429 even though it works in a browser.'],
  },
  ssl: {
    about: 'Opens a TLS connection and reads the certificate chain the server sends during a TLS 1.2 handshake. Subject, issuer, validity, SANs and key details are parsed from the certificate itself.',
    limits: ['Only TLS 1.2 is probed. Servers that accept TLS 1.3 only cannot be inspected.', 'Cloudflare Workers cannot open sockets to Cloudflare\'s own network, so sites proxied by Cloudflare usually fail here.', 'Signatures and revocation are not verified by this tool. "Platform trust" reports whether the Cloudflare runtime accepted the chain on an HTTPS request.', 'Allowed ports: 443, 8443, 465, 993, 995, 636, 853.'],
  },
  nameservers: {
    about: 'Reads NS and SOA records through the chosen resolver, resolves each nameserver\'s IPv4 and IPv6 addresses, and compares the result with the delegation the registry publishes through RDAP.',
    limits: ['DNS answers come from a recursive resolver. Querying each authoritative server directly is not possible over DNS-over-HTTPS.', 'Registry delegation requires RDAP support for the TLD.'],
  },
  ip: {
    about: 'Classifies the address locally, then looks up reverse DNS (PTR), the origin ASN from Team Cymru\'s DNS service and the registered network from the regional internet registry\'s RDAP service.',
    limits: ['The country shown is the registration country, not a verified physical location. No geolocation database is used.', 'City and region are shown only for your own connection, from Cloudflare\'s request metadata.', 'Private, loopback and reserved addresses have no public ASN or registry data.'],
  },
  cname: {
    about: 'Follows CNAME records one hop at a time until it reaches a name without a CNAME, then resolves that name\'s addresses. Loops and chains over 10 hops are reported.',
    limits: ['A CNAME cannot coexist with other records at the same name, so apex domains normally have none.'],
  },
  propagation: {
    about: 'Sends the same query to five independent public DNS resolvers (Cloudflare, Google, AdGuard, NextDNS, DNS.SB) and compares their answers.',
    limits: ['This measures resolver agreement, not geographic propagation. All queries originate from Cloudflare\'s network, and resolver locations are not verified, so none are shown.', 'Differences usually reflect cache expiry (TTL), not a failed update.'],
  },
};
