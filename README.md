# Checker Tools

Website, SEO, security, DNS and network, and AI-crawler diagnostic tools that run **real queries** and show the actual result or the actual failure. Built for Cloudflare Pages with Pages Functions. No database, no framework, and no paid API is required (one optional provider key is documented below).

Repository: <https://github.com/itisuniqueofficial-gh/checker-tools>

## Tools

| Tool | Page | API | What it really does |
|---|---|---|---|
| DNS Checker | `/dns-checker/` | `/api/dns` | 14 record types over DNS-over-HTTPS, 5 selectable resolvers, TTL, status, DNSSEC-validated flag |
| WHOIS / RDAP | `/whois-rdap-lookup/` | `/api/rdap` | IANA bootstrap lookup, registry RDAP, plus registrar RDAP for thin registries |
| DNS Records | `/dns-records-checker/` | `/api/dns` | All-records or single-type table, same DNS engine |
| HTTP Headers | `/http-headers-checker/` | `/api/headers` | Real response headers grouped as security, cache, CORS, plus redirect chain |
| HTTP Status | `/http-status-checker/` | `/api/status` | Status, response time, redirect chain, classified failures |
| SSL Certificate | `/ssl-certificate-checker/` | `/api/ssl` | Real TLS 1.2 handshake, parsed X.509 chain, hostname match, expiry |
| Nameservers | `/nameserver-checker/` | `/api/nameservers` | NS, SOA, NS addresses, comparison with registry delegation (RDAP) |
| IP Lookup | `/ip-lookup/` | `/api/ip` | IPv4/IPv6 classification, PTR, ASN (Team Cymru DNS), RDAP network data |
| CNAME Checker | `/cname-checker/` | `/api/cname` | Hop-by-hop chain, loop detection, final addresses |
| DNS Propagation | `/dns-propagation-checker/` | `/api/propagation` | Same query to 5 independent resolvers, answer comparison |

### Checker tools (`/api/check/<id>`)

Every other server tool is defined in `src/catalog/` and served by one route, `GET /api/check/<id>`, with the shared report format (`status`, `headline`, `findings` with severity, evidence and remediation, `sections`, `providers`, `unavailable`, `notes`). The full list with parameters is on `/docs/#checks` and in `/openapi.json`; `/tools/` lists them all.

| Category | Tools | Data source |
|---|---|---|
| Website | Redirect, Broken Link, HTTP/2 (TLS ALPN probe), HTTP/3 (Alt-Svc + HTTPS DNS record), Cache, Gzip/Brotli, CORS, TTFB, Uptime, Response | Live requests from Cloudflare through the SSRF guard; raw TLS socket for HTTP/2 |
| SEO | Meta Tags, Canonical, robots.txt, XML Sitemap Validator, Sitemap URL Extractor, Hreflang, Schema Markup (JSON-LD), Headings, Image Alt, Internal Links, Broken Images, SERP Preview, Keyword Density, Word Counter (browser only) | The live page, robots.txt and sitemap |
| Security | CSP, Security Headers, HSTS (+ hstspreload.org), Cookies, Mixed Content, DNSSEC, CAA, SPF, DMARC, DKIM, Email Security (+ MTA-STS, TLS-RPT, BIMI), Exposed Files (authorization required), TLS Versions | Live responses, DNS-over-HTTPS, raw TLS handshakes |
| DNS & Network | Reverse DNS, ASN (RIPEstat, Team Cymru), IP Geolocation (ipwho.is, ipapi.co, ipinfo.io), Subdomains (Cert Spotter, HackerTarget, crt.sh), Reverse IP (HackerTarget), MX, DNSSEC Validator, Domain Expiry (RDAP), IPv6, IP Reputation (SpamCop, UCEPROTECT, PSBL, S5H, Tor exit list, blocklist.de, optional AbuseIPDB), Port Availability (authorization required) | Named providers, shown in every result |
| AI & Crawler | AI Crawler Access, robots.txt AI Rules, llms.txt, Structured Data, Search Indexability, Googlebot Access, Bingbot Access, Meta Tags (social) Preview | robots.txt, llms.txt, headers and markup |

**Developer tools run only in your browser** (nothing is uploaded or put in the URL): JSON, YAML (js-yaml), XML, HTML structure (own checker: html-validate needs `unsafe-eval`, which the CSP forbids), CSS (css-tree) and JavaScript (acorn, never executed) validators, JWT decoder (signature verified with WebCrypto only when you paste a key), Base64, URL encoder, hashes (SHA via WebCrypto, MD5 labelled legacy), UUID v4/v7, regex tester (runs in a Web Worker with a 1.5 s timeout), timestamp converter, cron parser and HTML entities. Libraries are bundled at build time into same-origin files under `/assets/<hash>/js/vendor/`.

### Configuration (optional)

No variable is required. See `.dev.vars.example`; in production set them as Pages secrets/variables.

| Name | Effect |
|---|---|
| `ABUSEIPDB_API_KEY` (secret) | Adds AbuseIPDB to the IP Reputation Checker. Without it that source is shown as "not configured", never as clean. |
| `SUBREQUEST_BUDGET` | Upstream requests per check (default 45, below the Workers Free limit of 50). On Paid plans raise it so the broken-link, image and sitemap tools cover more per run. |


## Technology

HTML5, ES modules, mobile-first CSS3, Cloudflare Pages Functions, Font Awesome Free icons (inlined as an SVG sprite at build time, no icon font), self-hosted Inter variable font, GitHub Actions. Nothing is shipped as a runtime dependency. Dev tooling: ESLint, Wrangler, `node:test`, Playwright with axe-core, html-validate, stylelint.

## Architecture

```
src/core        shared pure logic (validators, tool registry, errors, cache, x509, response wrapper)
src/services    server logic (dns, rdap, http+SSRF guard, ip, nameservers, tls)
src/components  browser components      src/tools/<id>  one module per tool page
src/styles      modular CSS design system (tokens, layout, components, responsive), bundled to one file at build
functions/api   thin Pages Functions     scripts/        build + checks
public          static files; HTML/sitemap/_headers/js copy generated by the build
tests           unit, security, integration
```

`npm run build` copies `src/` into `public/assets/js` and generates every HTML page, `sitemap.xml`, `robots.txt`, `llms.txt`, `openapi.json` and `_headers` from two registries: `src/core/tools.js` (tools, categories, related links) and `src/core/api-spec.js` (endpoints, limits, error codes). See [AGENTS.md](AGENTS.md) for the full conventions.

## Local development

Requires Node 20+.

```bash
npm ci
npm run dev        # build, then wrangler pages dev on http://localhost:8788
```

| Command | Purpose |
|---|---|
| `npm run build` | Generate `public/` output |
| `npm run check:syntax` | Parse every JS file |
| `npm run lint` | ESLint |
| `npm run test:unit` | Offline unit tests |
| `npm run test:security` | Offline SSRF / redirect / limit tests |
| `npm run test:integration` | Live tests against public DNS, RDAP, HTTP and TLS hosts (needs internet) |
| `npm run check:pages` | Pages compatibility checks on repo and build output (CSP, Node imports, broken references) |
| `npm run check:html` | HTML validation (html-validate) of the built pages |
| `npm run check:css` | CSS validation (stylelint) |
| `npm run check:seo` | Titles, descriptions, canonicals, sitemap, robots, JSON-LD, links, orphans, `llms.txt`, OpenAPI |
| `npm run test:e2e` | Playwright browser tests (needs `npx playwright install chromium` once) |
| `npm run verify` | syntax, lint, unit, security, build, pages, HTML, CSS and SEO checks |
| `npm run audit` | `npm audit --audit-level=high` |

## Quality assurance

| Layer | What it checks |
|---|---|
| Unit and security (offline) | Validators, IP/URL policy, DNS/RDAP parsing, SSRF vectors, per-hop redirect revalidation, rate limiting, registry and spec consistency |
| Integration (live) | Real DNS, RDAP, HTTP, TLS and IP lookups, failure classification |
| Static checks | ESLint, html-validate, stylelint, Pages compatibility, SEO and link graph |
| Browser (Playwright) | No overflow or clipped content at 320, 375, 768, 1024, 1440, 1920 and 2560 px, 200% text size, axe WCAG 2.2 AA audits of every page and every tool state, keyboard-only use and focus visibility, touch-target sizes, failure handling, copy/clear/cancel, link crawling, LCP/CLS/interaction latency on a throttled mobile profile |

Automated checks cover only part of accessibility and SEO. They do not replace manual screen-reader testing or field data, and this project does not claim perfect accessibility, SEO or reliability.

## Discoverability and documentation

- [`/docs/`](https://checker.itisuniqueofficial.com/docs/): API reference. [`/openapi.json`](https://checker.itisuniqueofficial.com/openapi.json): OpenAPI 3.1.
- [`/llms.txt`](https://checker.itisuniqueofficial.com/llms.txt): generated summary for AI assistants (no guarantee of indexing).
- [`/privacy/`](https://checker.itisuniqueofficial.com/privacy/): which third parties receive entered values.
- `sitemap.xml` and `robots.txt` are generated; `lastmod` is included only when git history is complete.

## Frontend design system

The interface uses one shared, token-driven stylesheet architecture in `src/styles/` (see `docs/FRONTEND_AUDIT.md` for the audit of the previous implementation and the root causes fixed). Pages share one skeleton: header with a **Tools** menu, breadcrumb, page heading, tool panel, results, documentation and related tools, footer. Layout is mobile-first and verified at 320, 360, 375, 390, 430, 768, 1024, 1280, 1440, 1920 and 2560 px.

## Deploying to Cloudflare Pages (Git integration)

1. Cloudflare dashboard, Workers & Pages, Create, Pages, Connect to Git, select `itisuniqueofficial-gh/checker-tools`.
2. Settings:
   - **Production branch:** `main`
   - **Build command:** `npm run build`
   - **Build output directory:** `public`
   - **Node version:** 20 or newer (default is fine; optionally set `NODE_VERSION=22`)
3. The canonical origin defaults to `https://checker.itisuniqueofficial.com` (`SITE.url` in `src/core/constants.js`). To serve under another domain, set the build variable `SITE_URL` and update the `Sitemap:` line in `public/robots.txt`.
4. Every push to `main` then deploys automatically; pull requests get preview deployments.
5. Recommended: add a WAF **Rate limiting rule** for `/api/*` (for example 60 requests per minute per IP). The in-code limiter is per isolate and best effort.

`wrangler.toml` supplies `pages_build_output_dir` and `compatibility_date`. No secrets or bindings are used.

> Deployment status (checked via the Cloudflare API on 2026-12-28): Pages project `checker-tools` is connected to this repository with Git integration, production branch `main`. The first production deployment of commit `27c531f` succeeded, and `https://checker.itisuniqueofficial.com` is an active custom domain (proxied CNAME to `checker-tools.pages.dev`). Re-check the dashboard for the current state.

## API

All routes are `GET`, return JSON, are same-origin only (no CORS headers), and are rate limited. Success: `{"ok":true,...}`. Failure: `{"ok":false,"error":{"code","message"}}`.

| Route | Parameters | Notes |
|---|---|---|
| `/api/dns` | `name`, `type` (comma list or `ALL`), `provider` (`cloudflare`,`google`,`adguard`,`nextdns`,`dnssb`) | An IP with `type=PTR` is converted to its reverse name |
| `/api/rdap` | `name` | 404-like result is `{found:false}`; unsupported TLD is `UNSUPPORTED_TLD` |
| `/api/headers` | `url`, `method` (`GET`/`HEAD`) | SSRF guarded |
| `/api/status` | `url` | SSRF guarded |
| `/api/ssl` | `host`, `port` (443, 8443, 465, 993, 995, 636, 853) | Needs `cloudflare:sockets` |
| `/api/nameservers` | `name`, `provider` | |
| `/api/ip` | `ip` (empty = caller) | |
| `/api/cname` | `name`, `provider` | |
| `/api/propagation` | `name`, `type` (`A`,`AAAA`,`CNAME`,`MX`,`NS`,`TXT`) | |

Error codes include `INVALID_INPUT`, `URL_BLOCKED`, `HOST_NOT_FOUND`, `UNSUPPORTED_TLD`, `RDAP_RATE_LIMITED`, `RATE_LIMITED` (429 with `Retry-After`), `CROSS_ORIGIN`, `TLS_*`.

## External services and their limits

| Service | Used for | Limits |
|---|---|---|
| DoH JSON: Cloudflare, Google, AdGuard, NextDNS, DNS.SB | DNS and propagation | Recursive resolvers, so answers include their caches. Their rate limits apply. Resolvers needing RFC 8484 wire format only (for example Quad9) are not supported |
| IANA RDAP bootstrap (`data.iana.org/rdap`) | Finding RDAP servers | Cached 24 h per isolate, stale copy used if IANA is unreachable |
| Registry/registrar RDAP servers | Domain and IP registration data | Some TLDs (for example `.io`) are not in the IANA bootstrap. Registries rate limit and redact data |
| Team Cymru IP-to-ASN DNS | ASN and prefix | Free public DNS service |
| Cloudflare request metadata | City/region for the caller's own IP only | Available only on Cloudflare |

## Security

- SSRF defence on all outbound HTTP: scheme and port allow-list, credentials rejected, name and IP-literal blocking (loopback, private, link-local incl. `169.254.169.254`, CGNAT, multicast, reserved, IPv4-mapped/NAT64/6to4 IPv6 forms), DNS resolution with every address checked, per-hop redirect revalidation, 10-redirect cap, 8 s timeout, bodies never read, self-requests refused.
- Strict, hash-based CSP (`default-src 'none'`, no `unsafe-inline`/`unsafe-eval`, no wildcards or `data:`), `nosniff`, frame denial (`frame-ancestors 'none'` plus `X-Frame-Options: DENY`), `Referrer-Policy: same-origin`, a restrictive `Permissions-Policy`, COOP/CORP, HSTS. One module (`src/core/security-headers.js`) defines them for both the static files and the API; `public/_headers` is generated. See AGENTS.md section 5.1. The zone's own header settings (managed security headers, HSTS, minimum TLS) are owned by the account owner and are documented there.
- API: GET only, same-origin only, input validation, per-IP rate limit, `no-store` on probing endpoints, generic 500 errors.
- Output is rendered with `textContent`; no `innerHTML`.
- Residual risk: DNS rebinding between our validation and the runtime's own connection cannot be eliminated in Workers. Mitigations are the all-addresses check and Cloudflare refusing private-range connections.

Report vulnerabilities privately through GitHub Security Advisories on this repository.

## Known limitations

- **SSL checker:** Workers `fetch()` cannot expose certificates, so the tool performs its own TLS 1.2 handshake over `cloudflare:sockets` and reads the plaintext Certificate message. It only probes TLS 1.2 (TLS 1.3-only servers cannot be read), does not verify signatures or revocation, and Workers cannot open sockets to Cloudflare's own network, so Cloudflare-proxied sites may fail in production. "Platform trust" comes from a separate HTTPS request by the runtime. On the deployed edge, `github.com` is read correctly, while the Cloudflare-proxied `example.org` fails with `TLS_CONNECT_FAILED` as described.
- **Propagation** compares public resolvers queried from Cloudflare's network. It is not a geographic measurement and shows no resolver locations.
- **IP lookup** has no geolocation database. Country is the registration country; city/region exist only for your own connection.
- **HTTP tools** see what the target returns to an automated client from Cloudflare. Some sites block or vary responses.
- **Cloudflare-injected scripts:** Web Analytics is enabled on the hosting account and the CSP allows only its beacon. Cloudflare's JavaScript Detections (zone bot protection) also injects an inline script that changes per request; the strict CSP blocks it and browsers log one console message. Silencing it means disabling that Cloudflare setting for the zone, which is the account owner's decision.
- **Rate limiting** in code is per isolate. Use a WAF rule for hard limits.
- **Checker tools** see what a target returns to Cloudflare's network. Workers cannot open raw sockets to Cloudflare's own addresses or to port 25, so the TLS, HTTP/2, IPv6 and port tools report those cases as "could not be determined". QUIC (HTTP/3) cannot be tested, only its advertisement. Crawler user agents are sent from Cloudflare, not from Google or Microsoft, so sites that verify crawler IPs answer differently. Free providers (geolocation, subdomains, reverse IP, reputation) have rate limits and incomplete data; Spamhaus refuses public resolvers and is not used.
- **No guarantees:** SEO and AI tools report technical signals. They cannot show or guarantee indexing, ranking, AI training use or citations.
- Live integration tests depend on third-party services and can fail when they are down or slow.

## Contributing

Read [AGENTS.md](AGENTS.md). Open an issue first for new tools. Work on a branch, run `npm run verify`, add tests, and open a pull request. All CI checks must pass.

## License

MIT, see [LICENSE](LICENSE). Font Awesome Free is licensed separately (icons CC BY 4.0, fonts SIL OFL 1.1, code MIT).
