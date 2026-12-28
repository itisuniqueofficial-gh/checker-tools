# Verification matrix

Generated from the state of the `tool-reliability` branch (PR #5). Evidence levels:

- **live**: run in GitHub CI (`tests/integration/tools.test.js`, `live.test.js`) against real public services with the catalog example; the run asserts the report shape, the expected content and the absence of placeholders.
- **cross-checked**: additionally compared with the same fact obtained independently of this code (Node's system resolver, Node fetch and TLS, the registry's RDAP server) in `tests/integration/cross-check.test.js`.
- **controlled**: unit tests on the fake internet (`tests/helpers/fake-internet.js`) or, for browser tools, against independent oracles (String.prototype.replace, Date/Intl, node:crypto, BigInt, JSON.parse, Python expat). Controlled results never count as live verification.
- Invalid input and error handling are verified by unit, security and e2e tests (validation messages, upstream failures, SSRF refusals, timeouts, budget exhaustion).

No tool is marked PASS on mocks alone: every server tool also passed live in CI, and every browser tool's checks use an independent oracle.

| Tool | Real implementation | Valid input | Invalid input | Error handling | API integration | Status |
|---|---|---|---|---|---|---|
| HTTP Headers Checker (`headers`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| HTTP Status Checker (`status`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Redirect Checker (`redirect-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| Broken Link Checker (`broken-link-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| HTTP/2 Checker (`http2-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| HTTP/3 Checker (`http3-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| Cache Checker (`cache-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Gzip and Brotli Checker (`gzip-brotli-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| CORS Checker (`cors-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| TTFB Checker (`ttfb-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Website Uptime Checker (`website-uptime-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Website Response Checker (`website-response-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| Meta Tag Checker (`meta-tag-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Canonical URL Checker (`canonical-url-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Robots.txt Checker (`robots-txt-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| XML Sitemap Validator (`xml-sitemap-validator`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Sitemap URL Extractor (`sitemap-url-extractor`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Hreflang Checker (`hreflang-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Schema Markup Validator (`schema-markup-validator`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Heading Structure Checker (`heading-structure-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Image Alt Text Checker (`image-alt-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Internal Link Checker (`internal-link-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Broken Image Checker (`broken-image-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| SERP Snippet Preview (`serp-snippet-preview`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Keyword Density Checker (`keyword-density-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Word Counter (`word-counter`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| SSL Certificate Checker (`ssl`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| CSP Checker (`csp-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| HTTP Security Headers Checker (`http-security-headers-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| HSTS Checker (`hsts-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Cookie Security Checker (`cookie-security-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Mixed Content Checker (`mixed-content-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| DNSSEC Checker (`dnssec-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| CAA Record Checker (`caa-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| SPF Checker (`spf-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| DMARC Checker (`dmarc-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| DKIM Checker (`dkim-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Email Security Checker (`email-security-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Exposed Files Checker (`exposed-files-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| TLS Version Checker (`tls-version-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PARTIAL |
| DNS Checker (`dns`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| WHOIS / RDAP Lookup (`rdap`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| DNS Records Checker (`records`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Nameserver Checker (`nameservers`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| IP Lookup (`ip`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| CNAME Checker (`cname`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| DNS Propagation Checker (`propagation`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Reverse DNS Checker (`reverse-dns-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| ASN Lookup (`asn-lookup`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| IP Geolocation Lookup (`ip-geolocation`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| Subdomain Finder (`subdomain-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| Reverse IP Lookup (`reverse-ip-lookup`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| MX Lookup (`mx-lookup`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| DNSSEC Validator (`dnssec-validator`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| Domain Expiry Checker (`domain-expiry-checker`) | PASS | PASS (live, cross-checked) | PASS (controlled) | PASS (controlled) | PASS (live, cross-checked) | PASS |
| IPv6 Compatibility Checker (`ipv6-compatibility-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| IP Reputation Checker (`ip-reputation-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| Port Availability Checker (`port-availability-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PARTIAL |
| JSON Validator (`json-validator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| YAML Validator (`yaml-validator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PARTIAL |
| XML Validator (`xml-validator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| HTML Structure Validator (`html-validator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| CSS Validator (`css-validator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PARTIAL |
| JavaScript Validator (`js-validator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| JWT Decoder (`jwt-decoder`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| Base64 Encoder / Decoder (`base64`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| URL Encoder / Decoder (`url-encoder`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| Hash Generator (`hash-generator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| UUID Generator (`uuid-generator`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| Regex Tester (`regex-tester`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PARTIAL |
| Timestamp Converter (`timestamp-converter`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| Cron Expression Parser (`cron-parser`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| HTML Entities Encoder / Decoder (`html-entities`) | PASS | PASS (controlled, independent oracle) | PASS (controlled) | PASS (controlled) | N/A (browser only) | PASS |
| AI Crawler Access Checker (`ai-crawler-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Robots.txt AI Rules Checker (`robots-txt-ai-rules-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| llms.txt Checker (`llms-txt-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Structured Data Checker (`structured-data-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Search Indexability Checker (`search-indexability-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Googlebot Access Checker (`googlebot-access-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Bingbot Access Checker (`bingbot-access-checker`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |
| Meta Tags Preview (`meta-tags-preview`) | PASS | PASS (live example + controlled) | PASS (controlled) | PASS (controlled) | PASS (live) | PASS |

## Why a tool is PARTIAL

- **HTTP/2 Checker**: Raw TLS (ALPN) probe cannot reach Cloudflare-proxied hosts from Workers; reported under "unavailable". Socket path verified in Node, not in workerd against such hosts.
- **HTTP/3 Checker**: No QUIC from Workers: shows what is advertised (Alt-Svc, HTTPS record), not a handshake.
- **SSL Certificate Checker**: cloudflare:sockets cannot connect to Cloudflare-proxied addresses; certificate parsing verified live in Node CI only.
- **TLS Version Checker**: Cross-checked against Node TLS in CI; workerd socket behaviour only fake-tested; Cloudflare-proxied hosts unreachable from Workers.
- **Port Availability Checker**: Raw sockets: workerd closed/blocked error text only fake-tested; port 25 and Cloudflare addresses are blocked by the platform.
- **IPv6 Compatibility Checker**: Only the first AAAA address is tested; socket path workerd-unverified.
- **IP Reputation Checker**: AbuseIPDB needs a key (not configured, reported unavailable); Spamhaus refuses public resolvers; DNSBLs and Tor list are IPv4 only.
- **IP Geolocation Lookup**: Free providers (ipapi.co, ipinfo.io) are rate limited; their real payload variants were not all verified.
- **Reverse IP Lookup**: Depends on HackerTarget free quota; results are incomplete by nature.
- **Subdomain Finder**: Certificate Transparency and passive DNS only; Cert Spotter paging limited to 3 pages by the request budget.
- **DNSSEC Validator**: DS digest verified with a real SHA-256 vector; algorithms 10/14/15/16 and SHA-384 digests have no real test vector yet.
- **CSS Validator**: css-tree 3.2.1 cannot parse some CSS Nesting forms (".b &", "> .b"); reported with an explanation, not as valid.
- **YAML Validator**: Merge keys (<<: *a) are not applied (documented).
- **Regex Tester**: Worker start-up handshake verified with a fake Worker only; no real-browser run of a pathological pattern.
