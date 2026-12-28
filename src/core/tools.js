// Single registry describing every published tool. The build script generates
// pages, navigation, sitemap and structured data from it.
import { DNS_TYPE_LIST, PROPAGATION_TYPES } from './constants.js';

export const TOOLS = [
  {
    id: 'dns', path: 'dns-checker', icon: 'fa-server', title: 'DNS Checker',
    summary: 'Query A, AAAA, MX, TXT, CAA, DNSKEY and other record types over DNS-over-HTTPS.',
    description: 'Look up real DNS records for any domain over DNS-over-HTTPS. Choose record types and resolver, and see TTL and response status.',
    fields: [
      { name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true, hint: 'For PTR, an IPv4 or IPv6 address is converted to its reverse name.' },
      { name: 'types', label: 'Record types', type: 'checkboxes', options: DNS_TYPE_LIST, defaults: ['A', 'AAAA', 'MX', 'NS', 'TXT'] },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'rdap', path: 'whois-rdap-lookup', icon: 'fa-id-card', title: 'WHOIS / RDAP Lookup',
    summary: 'Registry data from the authoritative RDAP server for the domain\'s TLD.',
    description: 'Look up domain registration data using RDAP. The server is discovered from the IANA bootstrap registry, so each TLD uses its own registry.',
    fields: [{ name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true }],
  },
  {
    id: 'records', path: 'dns-records-checker', icon: 'fa-list', title: 'DNS Records Checker',
    summary: 'Inspect every record for a hostname, or a single type, in one table.',
    description: 'Inspect all common DNS records for a hostname in one table, with type, value, TTL and priority, or filter to a single record type.',
    fields: [
      { name: 'name', label: 'Hostname', type: 'text', placeholder: 'www.example.com', required: true },
      { name: 'type', label: 'Record type', type: 'select', options: ['ALL', ...DNS_TYPE_LIST], defaults: ['ALL'] },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'headers', path: 'http-headers-checker', icon: 'fa-code', title: 'HTTP Headers Checker',
    summary: 'Fetch the real response headers of a URL, grouped into cache, security and CORS.',
    description: 'Inspect the response headers a server returns for a URL, including cache, security and CORS headers and the redirect chain.',
    fields: [
      { name: 'url', label: 'URL', type: 'url', placeholder: 'https://example.com', required: true },
      { name: 'method', label: 'Method', type: 'select', options: ['GET', 'HEAD'], defaults: ['GET'] },
    ],
  },
  {
    id: 'status', path: 'http-status-checker', icon: 'fa-signal', title: 'HTTP Status Checker',
    summary: 'Check availability, status code, response time and the full redirect chain.',
    description: 'Check whether a URL is reachable and see its HTTP status, response time, final URL and redirect chain. Failures are classified.',
    fields: [{ name: 'url', label: 'URL', type: 'url', placeholder: 'https://example.com', required: true }],
  },
  {
    id: 'ssl', path: 'ssl-certificate-checker', icon: 'fa-lock', title: 'SSL Certificate Checker',
    summary: 'Read the certificate chain a server presents during a TLS 1.2 handshake.',
    description: 'Inspect the certificate a server presents over TLS: subject, issuer, validity, hostname match and chain. Uses a real TLS 1.2 handshake.',
    fields: [
      { name: 'host', label: 'Hostname', type: 'text', placeholder: 'example.com', required: true },
      { name: 'port', label: 'Port', type: 'number', placeholder: '443', defaults: ['443'] },
    ],
  },
  {
    id: 'nameservers', path: 'nameserver-checker', icon: 'fa-network-wired', title: 'Nameserver Checker',
    summary: 'List authoritative nameservers, their IPs, and compare DNS with registry delegation.',
    description: 'Find the authoritative nameservers for a domain, resolve their addresses, read the SOA record and compare with the registry delegation from RDAP.',
    fields: [
      { name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'ip', path: 'ip-lookup', icon: 'fa-location-dot', title: 'IP Lookup',
    summary: 'Classify an IPv4 or IPv6 address and show reverse DNS, ASN and registry network data.',
    description: 'Look up an IPv4 or IPv6 address: public or private classification, reverse DNS, ASN from Team Cymru and network data from RDAP.',
    fields: [{ name: 'ip', label: 'IP address', type: 'text', placeholder: '8.8.8.8 or 2001:4860:4860::8888', required: true, hint: 'Leave empty and press Lookup to inspect your own address.' }],
  },
  {
    id: 'cname', path: 'cname-checker', icon: 'fa-link', title: 'CNAME Checker',
    summary: 'Follow a CNAME chain to its target and show TTL and the final addresses.',
    description: 'Inspect CNAME records for a hostname, follow the full chain to the final target and see the resolved addresses and TTL at each step.',
    fields: [
      { name: 'name', label: 'Hostname', type: 'text', placeholder: 'www.example.com', required: true },
      { name: 'provider', label: 'Resolver', type: 'provider' },
    ],
  },
  {
    id: 'propagation', path: 'dns-propagation-checker', icon: 'fa-globe', title: 'DNS Propagation Checker',
    summary: 'Compare answers from several independent public resolvers.',
    description: 'Compare DNS answers from several independent public DNS resolvers. This compares resolver answers, it is not a geographic measurement.',
    fields: [
      { name: 'name', label: 'Domain name', type: 'text', placeholder: 'example.com', required: true },
      { name: 'type', label: 'Record type', type: 'select', options: PROPAGATION_TYPES, defaults: ['A'] },
    ],
  },
];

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
