// DNS & network category handlers (the original ten tools keep their own routes in functions/api/).
import { AppError } from '../../core/error-handler.js';
import { cell, finding, kvSection, listSection, makeReport, tableSection } from '../../core/report.js';
import { classifyIp, ipToBytes, ipVersion } from '../../core/validators.js';
import { parseAsn } from '../../core/field-validation.js';
import { daysUntil, formatDate } from '../../core/formatters.js';
import { queryDns, reverseName } from '../../services/dns-service.js';
import { lookupIp } from '../../services/ip-service.js';
import { lookupDomain } from '../../services/rdap-service.js';
import { assertPublicTarget } from '../../services/tls-service.js';
import { probeHandshake } from '../../services/tls-probe.js';
import { geolocate } from '../../providers/ipgeo.js';
import { announcedPrefixes, asOverview, RIPESTAT } from '../../providers/ripestat.js';
import { certspotter, crtsh, hackertarget, normalizeNames } from '../../providers/subdomains.js';
import { reverseIp } from '../../providers/hackertarget.js';
import { abuseIpdb, blocklistDe, checkDnsbls, ipKey, torExitCheck } from '../../providers/reputation.js';
import { dnssecValidator } from './security.js';
import { pluralize } from '../helpers.js';

const worst = (fs) => (fs.some((f) => ['critical', 'high'].includes(f.severity)) ? 'fail' : fs.some((f) => ['medium', 'low'].includes(f.severity)) ? 'warn' : 'pass');
const q = (ctx, name, type, provider) => queryDns({ name, type, provider, fetchFn: ctx.fetchFn, signal: ctx.signal });
const values = (r, type) => r.answers.filter((a) => a.type === type).map((a) => a.value);
const answered = (r) => r.status === 'NOERROR' || r.status === 'NXDOMAIN';

/** Canonical text of an IP literal: IPv4-mapped IPv6 becomes dotted IPv4, other IPv6 is lower case and zero-compressed (RFC 5952). */
export function canonicalIp(ip) {
  const b = ipToBytes(ip);
  if (!b) return ip;
  if (b.length === 4) return b.join('.');
  if (b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) return b.slice(12).join('.');
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push((b[i] << 8) | b[i + 1]);
  let best = { at: -1, len: 0 };
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > best.len) best = { at: i, len: j - i };
    i = j;
  }
  const hex = (arr) => arr.map((x) => x.toString(16)).join(':');
  if (best.len < 2) return hex(g);
  return `${hex(g.slice(0, best.at))}::${hex(g.slice(best.at + best.len))}`;
}
// A dotted quad with a leading zero (01.1.1.1) means octal to some resolvers and decimal to others, so it is refused, not guessed.
const hasLeadingZeroOctet = (ip) => ip.includes('.') && ip.slice(ip.lastIndexOf(':') + 1).split('.').some((o) => o.length > 1 && o.startsWith('0'));

/** Reserved and special-purpose AS numbers (RFC 6996, 5398, 7300, 6793, 1930). */
export function asnNote(n) {
  if (n === 0) return 'AS0 is reserved and means "no origin" (RFC 7607).';
  if (n === 23456) return 'AS23456 is AS_TRANS, a placeholder for 4-byte ASNs (RFC 6793), not a real network.';
  if (n >= 64496 && n <= 64511) return 'This AS number is reserved for documentation (RFC 5398).';
  if (n >= 64512 && n <= 65534) return 'This is a private-use AS number (RFC 6996); it is not routed on the public internet.';
  if (n === 65535 || n === 4294967295) return 'This AS number is reserved (RFC 7300).';
  if (n >= 65536 && n <= 65551) return 'This AS number is reserved for documentation (RFC 5398).';
  if (n >= 4200000000 && n <= 4294967294) return 'This is a private-use 4-byte AS number (RFC 6996); it is not routed on the public internet.';
  return null;
}

/* ------------------------------------------------------------------ Reverse DNS */
async function reverseDnsChecker(v, ctx) {
  if (hasLeadingZeroOctet(v.ip)) throw new AppError('INVALID_INPUT', `${v.ip} has an octet with a leading zero, which is ambiguous (octal or decimal). Write the address without leading zeros.`, 400, { field: 'ip' });
  // Compare addresses by value, not by spelling: 2606:4700:4700:0:0:0:0:1111 and ::ffff:1.1.1.1 are the same addresses as their short forms.
  const ip = canonicalIp(v.ip);
  const cls = classifyIp(ip);
  if (!cls?.public) return makeReport({ status: 'warn', target: ip, headline: `${ip} is not a public address (${cls?.category}), so it has no public reverse DNS.`, findings: [finding('info', 'Private or reserved address', { evidence: cls?.category, remediation: 'Enter a public IP address.' })] });
  const ptr = await q(ctx, reverseName(ip), 'PTR');
  const names = values(ptr, 'PTR');
  const findings = [];
  const unavailable = [];
  const rows = [];
  const wanted = ipKey(ip);
  const type = ipVersion(ip) === 4 ? 'A' : 'AAAA';
  for (const name of names.slice(0, 5)) {
    const fwd = await q(ctx, name, type);
    const addrs = values(fwd, type);
    if (!answered(fwd)) {
      // A failed forward lookup shows nothing about the record, so it is neither a match nor a mismatch.
      rows.push({ name, forward: fwd.status, confirmed: cell('Could not check', 'unknown') });
      unavailable.push({ what: `Forward lookup of ${name}`, reason: `${fwd.status}${fwd.error ? `: ${fwd.error}` : ''}` });
      continue;
    }
    const confirmed = addrs.some((a) => ipKey(a) === wanted);
    rows.push({ name, forward: addrs.join(', ') || fwd.status, confirmed: confirmed ? cell('Yes (forward-confirmed)', 'ok') : cell('No', 'err') });
    if (!confirmed) findings.push(finding('medium', `PTR ${name} does not resolve back to ${ip}`, { evidence: `${name} resolves to ${addrs.join(', ') || fwd.status}.`, remediation: 'Make the forward (A/AAAA) record for the PTR name point to the same IP. Mail servers and some services require forward-confirmed reverse DNS.' }));
  }
  if (names.length > 1) findings.push(finding('low', `${names.length} PTR records`, { evidence: names.join(', '), remediation: 'Use a single PTR record; some software only reads the first.' }));
  const ptrOk = answered(ptr);
  if (!names.length && ptrOk) findings.push(finding('low', 'No PTR record', { evidence: reverseName(ip), remediation: 'Ask the owner of the IP block (your hosting provider or ISP) to set a PTR record. Mail servers need one to avoid rejection.' }));
  if (!names.length && !ptrOk) {
    findings.push(finding('medium', `PTR lookup failed (${ptr.status})`, { evidence: `${reverseName(ip)}${ptr.error ? `: ${ptr.error}` : ''}`, remediation: 'Retry. A failed lookup does not show whether a PTR record exists.' }));
    unavailable.push({ what: 'PTR lookup', reason: `${ptr.status}${ptr.error ? `: ${ptr.error}` : ''}` });
  }
  const allConfirmed = rows.length > 0 && rows.every((r) => r.confirmed.text.startsWith('Yes'));
  return makeReport({
    target: ip, findings, unavailable, status: findings.length ? worst(findings) : unavailable.length ? 'warn' : 'pass',
    headline: names.length ? `${ip} reverse-resolves to ${names[0]}${names.length > 1 ? ` (+${names.length - 1} more)` : ''}${allConfirmed ? ', forward-confirmed' : ''}.` : ptrOk ? `${ip} has no PTR record.` : `The PTR lookup for ${ip} failed (${ptr.status}); it is not known whether a PTR record exists.`,
    sections: [kvSection('Lookup', [['Address (canonical form)', ip, true], ['Reverse name', reverseName(ip), true], ['Resolver', ptr.resolver]]), ...(rows.length ? [tableSection('PTR records', [{ key: 'name', label: 'PTR hostname', mono: true }, { key: 'forward', label: 'Forward lookup', mono: true }, { key: 'confirmed', label: 'Matches IP' }], rows)] : [])],
    providers: [{ name: ptr.resolver, status: ptr.status }],
  });
}

/* ------------------------------------------------------------------ ASN */
async function asnLookup(v, ctx) {
  const asnNumber = parseAsn(v.query);
  if (asnNumber === null) {
    const ip = v.query;
    const info = await lookupIp(ip, ctx.net);
    if (!info.public) return makeReport({ status: 'warn', target: ip, headline: `${ip} is not a public address (${info.classification}).`, findings: [finding('info', 'No ASN for private addresses', { evidence: info.classification })] });
    const providers = [{ name: 'Team Cymru IP-to-ASN (DNS)', status: info.asn?.available ? 'ok' : 'unavailable', note: info.asn?.reason }, { name: 'RDAP (IANA bootstrap)', status: info.network?.available ? 'ok' : 'unavailable', note: info.network?.reason }];
    const unavailable = [];
    if (!info.asn?.available) unavailable.push({ what: 'Origin AS', reason: info.asn?.reason || 'No answer.' });
    if (!info.network?.available) unavailable.push({ what: 'Registry network record', reason: info.network?.reason || 'No answer.' });
    return makeReport({
      status: info.asn?.available ? 'info' : 'warn', target: ip, providers, unavailable,
      headline: info.asn?.available ? `${ip} is announced by AS${info.asn.asn}${info.asn.name ? ` (${info.asn.name})` : ''} in ${info.asn.prefix}.` : `No origin AS found for ${ip}.`,
      sections: [kvSection('Routing (Team Cymru)', [['Origin AS', info.asn?.available ? `AS${info.asn.asn}` : undefined], ['Other origin ASNs', info.asn?.allAsns?.length > 1 ? info.asn.allAsns.map((a) => `AS${a}`).join(', ') : undefined], ['AS name', info.asn?.name], ['Announced prefix', info.asn?.prefix, true], ['Registry', info.asn?.registry], ['Registration country', info.asn?.country], ['Allocated', info.asn?.allocated]]),
        kvSection('Network registration (RDAP)', [['Name', info.network?.name], ['Handle', info.network?.handle], ['Range', info.network?.range, true], ['CIDR', info.network?.cidr?.join(', '), true], ['Organization', info.network?.organization], ['Country', info.network?.country], ['Type', info.network?.type]]),
        kvSection('Reverse DNS', [['PTR', info.reverseDns?.hostnames?.join(', '), true]])],
      notes: ['Country values describe where the address block is registered, not the physical location of a device.'],
    });
  }
  const [ov, pre, nameRes] = await Promise.all([asOverview(asnNumber, ctx), announcedPrefixes(asnNumber, ctx), q(ctx, `AS${asnNumber}.asn.cymru.com`, 'TXT')]);
  const cymru = (values(nameRes, 'TXT')[0] || '').split('|').map((s) => s.trim());
  const providers = [{ ...RIPESTAT, status: ov.ok ? 'ok' : 'unavailable', note: ov.error }, { name: 'Team Cymru ASN names (DNS)', status: cymru[4] ? 'ok' : 'unavailable' }];
  const unavailable = [];
  if (!pre.ok) unavailable.push({ what: 'Announced prefixes', reason: pre.error });
  if (!ov.ok) unavailable.push({ what: 'AS overview', reason: ov.error });
  if (!ov.ok && !cymru[4]) return makeReport({ status: 'fail', target: `AS${asnNumber}`, headline: `No data was available for AS${asnNumber}.`, providers, unavailable, findings: [finding('medium', 'AS not found or sources unavailable', { evidence: ov.error || 'Team Cymru has no name for this AS.', remediation: 'Check the AS number, or retry later.' })] });
  const holder = ov.holder || cymru[4];
  const special = asnNote(asnNumber);
  return makeReport({
    status: 'info', target: `AS${asnNumber}`, providers, unavailable,
    findings: special ? [finding('info', 'Reserved or special-purpose AS number', { evidence: special, remediation: 'Registry and routing data below may be empty or not meaningful for this number.' })] : [],
    headline: `AS${asnNumber}${holder ? ` is ${holder}` : ''}${ov.ok ? (ov.announced ? ', currently announced' : ', not currently announced') : ''}${pre.ok ? `, ${pre.v4.length} IPv4 and ${pre.v6.length} IPv6 prefix(es)` : ''}.`,
    sections: [kvSection('Autonomous system', [['AS number', `AS${asnNumber}`], ['Holder', holder], ['Announced', ov.ok ? (ov.announced ? 'Yes' : 'No') : undefined], ['Registry', cymru[2] ? cymru[2].toUpperCase() : undefined], ['Country', cymru[1]], ['Allocated', cymru[3]], ['Block', ov.block ? `${ov.block.resource} (${ov.block.name})` : undefined]]),
      ...(pre.ok ? [tableSection(`Announced prefixes (${pre.prefixes.length}${pre.prefixes.length > 500 ? ', first 500 shown' : ''})`, [{ key: 'prefix', label: 'Prefix', mono: true }, { key: 'family', label: 'Family', nowrap: true }], pre.prefixes.slice(0, 500).map((p) => ({ prefix: p, family: p.includes(':') ? 'IPv6' : 'IPv4' })))] : [])],
  });
}

/* ------------------------------------------------------------------ IP geolocation */
async function ipGeolocation(v, ctx) {
  const ip = v.ip;
  const cls = classifyIp(ip);
  if (!cls?.public) return makeReport({ status: 'warn', target: ip, headline: `${ip} is not a public address (${cls?.category}).`, findings: [finding('info', 'No geolocation for private addresses', { evidence: cls?.category })] });
  const g = await geolocate(ip, ctx);
  if (!g.data) return makeReport({ status: 'fail', target: ip, headline: `No geolocation provider could answer for ${ip}.`, providers: g.attempts, findings: [finding('high', 'All geolocation providers failed', { evidence: g.attempts.map((a) => `${a.name}: ${a.note || a.status}`).join('; '), remediation: 'These are free services with rate limits. Try again in a few minutes.' })] });
  const d = g.data;
  const place = [d.city, d.region, d.country || d.countryCode].filter(Boolean).join(', ');
  return makeReport({
    status: 'info', target: ip, providers: g.attempts,
    headline: `${ip} is located near ${place || 'an unknown place'} according to ${g.source}.`,
    sections: [kvSection('Location', [['Country', d.country ? `${d.country}${d.countryCode ? ` (${d.countryCode})` : ''}` : d.countryCode], ['Region', d.region], ['City', d.city], ['Postal code', d.postal], ['Coordinates', d.latitude !== null && d.longitude !== null ? `${d.latitude}, ${d.longitude}` : undefined, true], ['Timezone', d.timezone ? `${d.timezone}${d.utcOffset ? ` (UTC${d.utcOffset})` : ''}` : undefined]]),
      kvSection('Network', [['ASN', d.asn ? `AS${d.asn}` : undefined], ['Organization', d.org], ['ISP', d.isp], ['Domain', d.domain], ['Connection type', d.connectionType], ['Hostname', d.hostname, true]])],
    notes: ['IP geolocation is approximate. It comes from commercial datasets, is often accurate only to the country or city level, and shows where an address block is assigned, not where a person is. VPNs, mobile networks and CDNs make it less reliable.'],
  });
}

/* ------------------------------------------------------------------ Subdomains */
async function subdomainChecker(v, ctx) {
  const domain = v.domain;
  const providers = [];
  const unavailable = [];
  const raw = [];
  const sources = { 'Cert Spotter (SSLMate)': 0, 'crt.sh (Sectigo)': 0, 'HackerTarget host search': 0 };
  const run = async (fn) => {
    const r = await fn(domain, ctx);
    providers.push(r.provider);
    if (r.ok) { raw.push(...r.names); sources[r.provider.name] = r.names.length; }
    return r;
  };
  const first = await run(certspotter);
  if (!first.ok || first.names.length === 0) await run(hackertarget);
  if (!raw.length && ctx.budget.remaining > 8) await run(crtsh);
  if (!providers.some((p) => p.status === 'ok')) {
    return makeReport({ status: 'fail', target: domain, headline: `No subdomain data source answered for ${domain}.`, providers, findings: [finding('high', 'All data sources failed', { evidence: providers.map((p) => `${p.name}: ${p.note || p.status}`).join('; '), remediation: 'These are free public datasets with rate limits. Try again later.' })] });
  }
  const { hosts, wildcards } = normalizeNames(raw, domain);
  const rows = hosts.map((h) => ({ host: h, state: cell('Not checked', 'unknown'), records: '-' }));
  let checked = 0;
  const dangling = [];
  if (v.resolve) {
    // each name costs one DNS-over-HTTPS request; leave headroom for providers already used
    const room = Math.max(0, ctx.budget.remaining - 2);
    let cursor = 0;
    const worker = async () => {
      while (cursor < rows.length && checked < room) {
        const row = rows[cursor++];
        checked++;
        try {
          const r = await q(ctx, row.host, 'A');
          const cname = values(r, 'CNAME')[0];
          let a = values(r, 'A');
          let aaaa = [];
          // An IPv6-only host has no A record; ask for AAAA before saying it does not resolve.
          if (!a.length && !cname && r.status === 'NOERROR' && ctx.budget.remaining > 3) aaaa = values(await q(ctx, row.host, 'AAAA'), 'AAAA');
          const addrs = [...a, ...aaaa];
          if (cname && r.status === 'NXDOMAIN') {
            // The alias points at a name that does not exist: a takeover candidate, not a working host.
            row.state = cell('Dangling CNAME', 'err');
            dangling.push({ host: row.host, target: cname });
          } else if (addrs.length && r.status === 'NOERROR') row.state = cell('Resolves', 'ok');
          else if (cname && r.status === 'NOERROR') row.state = cell('CNAME without address', 'warn');
          else if (r.status === 'NXDOMAIN') row.state = cell('No DNS record', 'err');
          else if (r.status === 'NOERROR') row.state = cell('No A or AAAA record', 'warn');
          else row.state = cell(`Lookup ${r.status}`, 'unknown');
          a = addrs;
          row.records = [cname ? `CNAME ${cname}` : '', ...a.slice(0, 3)].filter(Boolean).join(', ') || '-';
        } catch (err) {
          if (err?.code !== 'SUBREQUEST_BUDGET') throw err;
          row.state = cell('Not checked', 'unknown'); // the request budget ran out mid-way
        }
      }
    };
    await Promise.all([worker(), worker(), worker(), worker()]);
  }
  const resolving = rows.filter((r) => r.state.text === 'Resolves').length;
  const notes = ['Names come from Certificate Transparency logs and passive DNS datasets. The list is never complete: subdomains without a public certificate (and wildcard-covered names) are not shown.'];
  const findings = dangling.map((d) => finding('medium', `Dangling CNAME: ${d.host}`, { evidence: `${d.host} is an alias for ${d.target}, which does not exist (NXDOMAIN).`, remediation: 'Remove the record, or re-create the target. A dangling alias to a third-party service can allow subdomain takeover if someone else can claim the target name.' }));
  const truncatedSource = providers.find((p) => p.name === 'Cert Spotter (SSLMate)' && /first \d+ page/.test(p.note || ''));
  if (truncatedSource) notes.push(`Cert Spotter returns 100 certificates per page, oldest first. Only ${truncatedSource.note.match(/first (\d+) page/)[1]} page(s) were read to stay within the upstream request limit, so names that appear only on newer certificates may be missing.`);
  if (v.resolve && checked < rows.length) notes.push(`DNS resolution was checked for the first ${checked} of ${rows.length} names because each lookup is a real upstream request; the rest show “Not checked”.`);
  if (!v.resolve) notes.push('Resolution checks were skipped because the resolve option is off.');
  return makeReport({
    status: findings.length ? worst(findings) : 'info', target: domain, providers, unavailable, findings,
    headline: `${hosts.length} subdomain name(s) found for ${domain}${v.resolve ? `, ${resolving} of ${checked} checked resolve now` : ''}${wildcards.length ? `; ${wildcards.length} wildcard certificate name(s)` : ''}.`,
    sections: [tableSection('Subdomains', [{ key: 'host', label: 'Hostname', mono: true }, { key: 'state', label: 'DNS now' }, { key: 'records', label: 'Records', mono: true }], rows), ...(wildcards.length ? [listSection('Wildcard names seen in certificates', wildcards)] : [])],
    notes,
  });
}

/* ------------------------------------------------------------------ Reverse IP */
async function reverseIpLookup(v, ctx) {
  let ip = v.target;
  const notes = [];
  if (!ipVersion(ip)) {
    const [a, aaaa] = await Promise.all([q(ctx, ip, 'A'), q(ctx, ip, 'AAAA')]);
    const addr = values(a, 'A')[0] || values(aaaa, 'AAAA')[0];
    if (!addr) return makeReport({ status: 'fail', target: ip, headline: `${ip} does not resolve to an IP address.`, findings: [finding('high', 'Domain does not resolve', { evidence: `A: ${a.status}, AAAA: ${aaaa.status}`, remediation: 'Check the spelling or enter an IP address.' })] });
    notes.push(`${ip} resolves to ${addr}; the lookup uses that address.`);
    ip = addr;
  }
  const cls = classifyIp(ip);
  if (!cls?.public) return makeReport({ status: 'warn', target: ip, headline: `${ip} is not a public address.`, findings: [finding('info', 'Private or reserved address', { evidence: cls?.category })] });
  const r = await reverseIp(ip, ctx);
  if (!r.ok) return makeReport({ status: 'fail', target: ip, headline: `The reverse IP provider could not answer: ${r.error}`, providers: [r.provider], findings: [finding('medium', 'Provider unavailable', { evidence: r.error, remediation: 'The data source is a free service with a daily quota. Try again later.' })] });
  return makeReport({
    status: 'info', target: ip, providers: [r.provider],
    headline: r.names.length ? `${r.names.length} domain name(s) observed on ${ip}.` : `No domain names were found for ${ip} in this dataset.`,
    sections: [tableSection('Domains on this IP', [{ key: 'domain', label: 'Domain', mono: true }], r.names.map((domain) => ({ domain })))],
    notes: [...notes, 'The list comes from a passive DNS dataset (HackerTarget) and is incomplete: it only contains names that were observed resolving to this address. Shared hosting and CDNs can put thousands of unrelated sites on one IP, and sites that moved away can still appear.'],
  });
}

/* ------------------------------------------------------------------ MX */
const MAIL_PROVIDERS = [[/(^|\.)google(mail)?\.com$|(^|\.)googlemail\.com$/, 'Google Workspace / Gmail'], [/mail\.protection\.outlook\.com$|outlook\.com$/, 'Microsoft 365 / Exchange Online'], [/zoho\.(com|eu|in)$/, 'Zoho Mail'], [/protonmail\.ch$|proton\.me$/, 'Proton Mail'], [/mimecast\.com$/, 'Mimecast'], [/pphosted\.com$/, 'Proofpoint'], [/messagelabs\.com$/, 'Symantec/Broadcom Email Security'], [/mailgun\.org$/, 'Mailgun'], [/secureserver\.net$/, 'GoDaddy'], [/icloud\.com$/, 'iCloud Mail'], [/fastmail\.com$|messagingengine\.com$/, 'Fastmail'], [/ovh\.net$/, 'OVH'], [/yandex\.net$|yandex\.ru$/, 'Yandex Mail'], [/improvmx\.com$/, 'ImprovMX (forwarding)'], [/cloudflare\.net$/, 'Cloudflare Email Routing']];
async function mxLookup(v, ctx) {
  const domain = v.domain;
  const mx = await q(ctx, domain, 'MX');
  if (!['NOERROR', 'NXDOMAIN'].includes(mx.status)) return makeReport({ status: 'fail', target: domain, headline: `MX lookup failed: ${mx.status}.`, findings: [finding('high', 'DNS lookup failed', { evidence: mx.error || mx.status, remediation: 'Retry; check the domain\'s nameservers.' })] });
  const recs = mx.answers.filter((a) => a.type === 'MX').sort((a, b) => a.priority - b.priority);
  const findings = [];
  if (mx.status === 'NXDOMAIN') findings.push(finding('high', 'Domain does not exist', { evidence: 'NXDOMAIN', remediation: 'Check the spelling.' }));
  const isNull = (r) => r.value === '' || r.value === '.';
  const nullMx = recs.length === 1 && isNull(recs[0]);
  // RFC 7505: a null MX must be the only MX record.
  if (recs.length > 1 && recs.some(isNull)) findings.push(finding('high', 'Null MX is mixed with other MX records', { evidence: recs.map((r) => `${r.priority} ${r.value || '.'}`).join(', '), remediation: 'A null MX (priority 0, target ".") states that the domain accepts no mail and must be the only MX record. Remove either the null MX or the others.' }));
  if (!recs.length && mx.status !== 'NXDOMAIN') {
    // RFC 5321 section 5.1: without MX, mail goes to the domain's address records, A or AAAA.
    const [a, aaaa] = await Promise.all([q(ctx, domain, 'A'), q(ctx, domain, 'AAAA')]);
    const implicit = values(a, 'A').length + values(aaaa, 'AAAA').length > 0;
    const lookupFailed = !answered(a) || !answered(aaaa);
    findings.push(finding(implicit ? 'medium' : lookupFailed ? 'medium' : 'high', 'No MX records', { evidence: implicit ? 'Mail is delivered to the A or AAAA record (implicit MX), which is fragile and unusual.' : lookupFailed ? `The fallback address lookup failed (A: ${a.status}, AAAA: ${aaaa.status}), so it is unknown whether mail can be delivered.` : 'Nothing will accept mail for this domain.', remediation: 'Publish MX records for your mail provider. If the domain should not receive mail, publish a null MX (priority 0, target ".").' }));
  }
  const rows = [];
  if (!nullMx) {
    for (const r of recs.filter((x) => !isNull(x)).slice(0, 8)) {
      const [a, aaaa, cn] = ctx.budget.remaining > 4 ? await Promise.all([q(ctx, r.value, 'A'), q(ctx, r.value, 'AAAA'), q(ctx, r.value, 'CNAME')]) : [{ answers: [], status: 'skipped' }, { answers: [], status: 'skipped' }, { answers: [], status: 'skipped' }];
      const v4 = values(a, 'A'); const v6 = values(aaaa, 'AAAA');
      const isCname = cn.answers.some((x) => x.type === 'CNAME');
      const provider = MAIL_PROVIDERS.find(([re]) => re.test(r.value.toLowerCase()))?.[1];
      rows.push({ priority: r.priority, host: r.value, v4: v4.join(', ') || '-', v6: v6.join(', ') || '-', provider: provider || '-' });
      if (ipVersion(r.value)) findings.push(finding('high', `MX target ${r.value} is an IP address`, { evidence: `MX ${r.priority} ${r.value}`, remediation: 'MX records must point to hostnames, not IP addresses.' }));
      else if (isCname) findings.push(finding('high', `MX target ${r.value} is a CNAME`, { evidence: `${r.value} → ${cn.answers.find((x) => x.type === 'CNAME').value}`, remediation: 'RFC 2181 forbids MX targets that are aliases. Point the MX at the canonical host.' }));
      else if (a.status !== 'skipped' && !v4.length && !v6.length) findings.push(finding('high', `MX host ${r.value} has no address`, { evidence: `A: ${a.status}, AAAA: ${aaaa.status}`, remediation: 'The mail server name does not resolve, so mail to it fails. Fix the hostname or its A/AAAA records.' }));
    }
    if (recs.length === 1 && !nullMx) findings.push(finding('info', 'Single MX record', { evidence: recs[0].value, remediation: 'A second MX at a different priority gives redundancy (many hosted providers already provide it behind one name).' }));
    if (recs.length > 8) findings.push(finding('info', `${recs.length} MX records`, { evidence: 'Only the first 8 are resolved.' }));
  }
  const providers = [...new Set(rows.map((r) => r.provider).filter((p) => p !== '-'))];
  return makeReport({
    target: domain, findings, status: findings.length ? worst(findings) : recs.length ? 'pass' : 'warn',
    headline: nullMx ? `${domain} publishes a null MX: it does not accept mail.` : recs.length ? `${pluralize(recs.length, 'MX record')}; best priority ${recs[0].priority} → ${recs[0].value}${providers.length ? ` (${providers.join(', ')})` : ''}.` : `${domain} has no MX records.`,
    sections: rows.length ? [tableSection('Mail servers', [{ key: 'priority', label: 'Priority', num: true }, { key: 'host', label: 'Mail server', mono: true }, { key: 'v4', label: 'IPv4', mono: true }, { key: 'v6', label: 'IPv6', mono: true }, { key: 'provider', label: 'Provider (by name)' }], rows)] : [],
    providers: [{ name: mx.resolver, status: mx.status }],
    unavailable: [{ what: 'SMTP connection test', reason: 'Cloudflare Workers cannot open outbound connections on port 25, so mail servers cannot be contacted. Only DNS is checked.' }],
    notes: ['Lower priority numbers are tried first. The provider column is inferred from the hostname only.'],
  });
}

/* ------------------------------------------------------------------ Domain expiry */
async function domainExpiryChecker(v, ctx) {
  let res;
  try {
    res = await lookupDomain(v.domain, ctx.net);
  } catch (err) {
    if (err instanceof AppError) return makeReport({ status: 'warn', target: v.domain, headline: `Expiry could not be determined: ${err.message}`, unavailable: [{ what: 'Domain expiry date', reason: err.message }], findings: [finding('medium', 'RDAP lookup failed', { evidence: err.message, remediation: err.code === 'UNSUPPORTED_TLD' ? 'This TLD has not published an RDAP service. Check the registrar or the registry\'s website; classic WHOIS (port 43) cannot be queried from this service.' : 'Retry later.' })] });
    throw err;
  }
  if (!res.found) return makeReport({ status: 'warn', target: v.domain, headline: `${v.domain} is not registered: the registry has no record for ${(res.tried || [v.domain]).join(', ')}.`, findings: [finding('info', 'Domain appears unregistered', { evidence: res.message, remediation: 'If you expected it to be registered, check the spelling or whether it has been deleted.' })] });
  const m = res.merged || res.registry;
  const expRaw = m.expiration || res.registry.expiration;
  // A date with no UTC offset would be read in the server's local zone; RDAP dates are UTC, so say so explicitly.
  const asUtc = (d) => (typeof d === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(d) ? `${d}Z` : d);
  const exp = expRaw ? asUtc(expRaw) : null;
  const days = exp ? daysUntil(exp) : null;
  const findings = [];
  const queriedNote = res.queried && res.queried !== v.domain ? `${v.domain} is not itself registered, so the registry was asked about ${res.queried} instead.` : null;
  if (queriedNote) findings.push(finding('info', `Registry data is for ${res.queried}`, { evidence: queriedNote, remediation: 'Subdomains have no registration of their own. The dates and status below belong to the registrable domain that was queried.' }));
  if (!expRaw) findings.push(finding('info', 'No expiration date published', { evidence: 'The RDAP response contains no expiration event.', remediation: 'Some registries do not publish it. Check your registrar account.' }));
  else if (days === null) findings.push(finding('info', 'Expiration date not published', { evidence: `The registry returned "${expRaw}", which is not a date.`, remediation: 'Some registries redact or hide the expiration date. Check your registrar account.' }));
  else if (days < 0) findings.push(finding('critical', `Expired ${-days} day(s) ago`, { evidence: formatDate(exp), remediation: 'Renew immediately; most registrars allow a short grace period before deletion.' }));
  else if (days <= 14) findings.push(finding('high', `Expires in ${days} day(s)`, { evidence: formatDate(exp), remediation: 'Renew now and enable auto-renew.' }));
  else if (days <= 45) findings.push(finding('medium', `Expires in ${days} days`, { evidence: formatDate(exp), remediation: 'Renew soon and enable auto-renew.' }));
  const st = m.status || [];
  for (const s of st) if (/pending ?delete|redemption|hold/i.test(s)) findings.push(finding('high', `Domain status: ${s}`, { evidence: st.join(', '), remediation: 'The domain is in a lapsing or suspended state. Contact your registrar.' }));
  // A registry that publishes no EPP status values at all says nothing about the lock, so it is not "no lock".
  if (!st.length) findings.push(finding('info', 'No domain status published', { evidence: 'The RDAP response lists no status values, so the transfer lock cannot be judged.', remediation: 'Check the lock in your registrar account.' }));
  else if (!st.some((s) => /transfer ?prohibited/i.test(s))) findings.push(finding('low', 'No transfer lock', { evidence: `Statuses: ${st.join(', ')}`, remediation: 'Enable the registrar transfer lock (clientTransferProhibited) to prevent unauthorized transfers.' }));
  const known = days !== null;
  return makeReport({
    target: v.domain, findings, status: findings.length ? worst(findings) : 'pass',
    headline: known ? `${v.domain} ${days < 0 ? 'expired' : 'expires'} on ${formatDate(exp)} (${days < 0 ? `${-days} days ago` : `in ${days} days`})${queriedNote ? `, according to the record for ${res.queried}` : ''}.` : `${v.domain} is registered${queriedNote ? ` (registry record: ${res.queried})` : ''}; the expiration date is not published${expRaw ? ` (the registry returned "${expRaw}")` : ''}.`,
    sections: [kvSection('Registration (RDAP)', [['Name queried', res.queried], ['Expires', known ? `${formatDate(exp)} (${days < 0 ? `${-days} days ago` : `in ${days} days`})` : undefined], ['Registered', m.registration ? formatDate(m.registration) : undefined], ['Last changed', m.lastChanged ? formatDate(m.lastChanged) : undefined], ['Registrar', m.registrar?.name], ['Status', st.join(', ')], ['Nameservers', (m.nameservers || []).map((n) => n.name).join(', '), true]])],
    providers: [{ name: `RDAP registry for .${v.domain.split('.').pop()}`, url: res.sources?.registry?.url, status: 'ok' }],
    notes: ['The expiration date is what the registry or registrar publishes through RDAP. Some registries hide or round it, and a registrar renewal that has not synced yet will not appear. WHOIS (port 43) is not queried.', 'RDAP only knows registered domains. For a name with more than two labels that the registry does not know, the same lookup is repeated with one label removed (up to two labels) and the result names the domain that was actually queried. There is no public-suffix list, so for suffixes such as co.uk the registrable domain may not be the one queried.'],
  });
}

/* ------------------------------------------------------------------ IPv6 */
async function ipv6Compatibility(v, ctx) {
  const domain = v.domain;
  const www = `www.${domain}`;
  const [aApex, aaaaApex, aaaaWww, ns, mx] = await Promise.all([q(ctx, domain, 'A'), q(ctx, domain, 'AAAA'), q(ctx, www, 'AAAA'), q(ctx, domain, 'NS'), q(ctx, domain, 'MX')]);
  const findings = [];
  const rows = [];
  const v6 = values(aaaaApex, 'AAAA');
  rows.push({ component: `${domain} (website)`, v4: values(aApex, 'A').join(', ') || '-', v6: v6.join(', ') || '-', state: v6.length ? cell('IPv6 address published', 'ok') : cell('No AAAA record', 'warn') });
  const wv6 = values(aaaaWww, 'AAAA');
  rows.push({ component: `${www}`, v4: '-', v6: wv6.join(', ') || '-', state: wv6.length ? cell('IPv6 address published', 'ok') : cell(aaaaWww.status === 'NXDOMAIN' ? 'Name does not exist' : 'No AAAA record', 'unknown') });
  const nsNames = values(ns, 'NS').slice(0, 4);
  let nsWith = 0;
  for (const n of nsNames) { const r = await q(ctx, n, 'AAAA'); const a = values(r, 'AAAA'); if (a.length) nsWith++; rows.push({ component: `Nameserver ${n}`, v4: '-', v6: a.join(', ') || '-', state: a.length ? cell('IPv6 address published', 'ok') : cell('No AAAA record', 'warn') }); }
  const mxNames = mx.answers.filter((a) => a.type === 'MX').slice(0, 3).map((a) => a.value).filter(Boolean);
  let mxWith = 0;
  for (const n of mxNames) { if (ctx.budget.remaining < 4) break; const r = await q(ctx, n, 'AAAA'); const a = values(r, 'AAAA'); if (a.length) mxWith++; rows.push({ component: `Mail server ${n}`, v4: '-', v6: a.join(', ') || '-', state: a.length ? cell('IPv6 address published', 'ok') : cell('No AAAA record', 'unknown') }); }
  const unavailable = [];
  let reach = null;
  if (v6.length && ctx.connect) {
    reach = await probeHandshake({ host: domain, address: v6[0], port: 443, connect: ctx.connect, version: 'TLS 1.2', resolver: ctx.resolver, timeoutMs: 6000 });
    if (reach.outcome === 'hello') rows.push({ component: `HTTPS over IPv6 (${v6[0]})`, v4: '-', v6: v6[0], state: cell('TLS handshake succeeded', 'ok') });
    else if (reach.outcome === 'alert' || reach.outcome === 'closed') rows.push({ component: `HTTPS over IPv6 (${v6[0]})`, v4: '-', v6: v6[0], state: cell(reach.outcome === 'alert' ? `Reachable; server answered with a TLS alert (${reach.alert})` : 'Reachable; server closed the connection before a TLS handshake completed', 'unknown') });
    else unavailable.push({ what: 'IPv6 reachability on port 443', reason: `${reach.message || reach.outcome}. This runtime or the target network may have no IPv6 route to the host, or the host is behind Cloudflare's proxy which Workers cannot reach by raw connection. This is not proof that IPv6 is broken.` });
  } else if (v6.length) unavailable.push({ what: 'IPv6 reachability on port 443', reason: 'Raw connections are not available in this runtime.' });
  if (!v6.length) findings.push(finding('medium', 'The website has no IPv6 address', { evidence: `No AAAA record for ${domain}.`, remediation: 'Add an AAAA record (or enable IPv6 at your CDN or host). IPv6-only networks reach IPv4-only sites through translation, which adds latency.' }));
  if (v6.length && !wv6.length && aaaaWww.status === 'NOERROR') findings.push(finding('low', 'www has no AAAA while the apex has one', { evidence: `${www} has no AAAA record.`, remediation: 'Give www the same IPv6 address (or a CNAME to the apex).' }));
  if (nsNames.length && nsWith === 0) findings.push(finding('medium', 'No nameserver has an IPv6 address', { evidence: nsNames.join(', '), remediation: 'IPv6-only resolvers cannot reach your DNS. Use nameservers with AAAA records.' }));
  else if (nsNames.length && nsWith < nsNames.length) findings.push(finding('low', `${nsNames.length - nsWith} of ${nsNames.length} nameservers lack IPv6`, { evidence: nsNames.join(', '), remediation: 'Add AAAA records for every nameserver.' }));
  if (mxNames.length && mxWith === 0) findings.push(finding('info', 'Mail servers have no IPv6 addresses', { evidence: mxNames.join(', '), remediation: 'Optional: IPv4 is still universal for mail.' }));
  if (reach && !['hello', 'alert', 'closed'].includes(reach.outcome)) findings.push(finding('info', 'IPv6 connectivity could not be confirmed', { evidence: reach.message || reach.outcome, remediation: 'Test from an IPv6-enabled network if you suspect a problem.' }));
  return makeReport({
    target: domain, findings, unavailable, status: findings.length ? worst(findings) : 'pass',
    headline: v6.length ? `${domain} publishes ${pluralize(v6.length, 'IPv6 address')}${reach?.outcome === 'hello' ? ' and answers TLS over IPv6' : ''}; ${nsWith} of ${nsNames.length} nameservers have IPv6.` : `${domain} is IPv4-only (no AAAA record).`,
    sections: [tableSection('IPv6 readiness', [{ key: 'component', label: 'Component' }, { key: 'v6', label: 'IPv6 address', mono: true }, { key: 'state', label: 'Result' }], rows)],
    notes: ['DNS records are read from Cloudflare\'s resolver. The connectivity test opens a TLS connection to the first AAAA address on port 443 from Cloudflare\'s network.'],
  });
}

/* ------------------------------------------------------------------ IP reputation */
async function ipReputationChecker(v, ctx) {
  const ip = canonicalIp(v.ip); // ::ffff:1.2.3.4 is the IPv4 address 1.2.3.4 for every source below
  const cls = classifyIp(ip);
  if (!cls?.public) return makeReport({ status: 'warn', target: ip, headline: `${ip} is not a public address (${cls?.category}).`, findings: [finding('info', 'Reputation applies to public addresses', { evidence: cls?.category })] });
  const providers = [];
  const unavailable = [];
  const rows = [];
  const findings = [];
  if (cls.version === 4) {
    for (const r of await checkDnsbls(ip, ctx)) {
      rows.push({ source: r.name, type: 'DNS blocklist', result: r.state === 'listed' ? cell('Listed', 'err') : r.state === 'clear' ? cell('Not listed', 'ok') : cell(r.state === 'skipped' ? 'Skipped' : 'Unavailable', 'unknown'), detail: r.note || r.about });
      if (r.state === 'listed') findings.push(finding('high', `Listed on ${r.name}`, { evidence: `${r.zone} answered ${r.note}. ${r.about}`, remediation: `Find out why the IP sends spam or abuse (compromised host, open relay, shared hosting neighbour), fix it, then follow the delisting process at ${r.url}.` }));
      if (r.state === 'unavailable') unavailable.push({ what: r.name, reason: r.note });
      providers.push({ name: r.name, url: r.url, status: r.state === 'unavailable' || r.state === 'skipped' ? 'unavailable' : 'ok' });
    }
    unavailable.push({ what: 'Spamhaus ZEN / SBL / XBL', reason: 'Spamhaus does not answer queries that arrive through public DNS resolvers, so it cannot be checked here. Query it from your own resolver or at check.spamhaus.org.' });
  } else unavailable.push({ what: 'DNS blocklists', reason: 'The blocklists used here only support IPv4 addresses.' });
  const tor = ctx.budget.remaining >= 3 ? await torExitCheck(ip, ctx) : null;
  if (tor) { providers.push(tor.provider); if (tor.ok) { rows.push({ source: 'Tor Project exit list', type: 'Anonymity network', result: tor.listed ? cell('Tor exit node', 'warn') : cell('Not a Tor exit', 'ok'), detail: `${tor.count} exit addresses in the current list` }); if (tor.listed) findings.push(finding('low', 'Address is a Tor exit node', { evidence: 'Listed in the Tor Project bulk exit list.', remediation: 'Some sites block or challenge Tor traffic. This is not malicious by itself.' })); } else unavailable.push({ what: 'Tor exit list', reason: tor.error }); }
  const bl = ctx.budget.remaining >= 3 ? await blocklistDe(ip, ctx) : null;
  if (bl) { providers.push(bl.provider); if (bl.ok) { rows.push({ source: 'blocklist.de', type: 'Attack reports', result: bl.attacks > 0 ? cell('Reported', 'err') : bl.reports > 0 ? cell('Reports only', 'warn') : cell('No reports', 'ok'), detail: `${bl.attacks} attack(s), ${bl.reports} report(s)` }); if (bl.attacks > 0) findings.push(finding('high', `blocklist.de has ${bl.attacks} attack report(s)`, { evidence: `${bl.attacks} attacks, ${bl.reports} reports.`, remediation: 'The IP was seen attacking other servers (SSH, mail, web). Investigate the host and clean it up.' }));
      else if (bl.reports > 0) findings.push(finding('low', `blocklist.de has ${bl.reports} report(s)`, { evidence: `${bl.reports} reports, 0 attacks.`, remediation: 'The address was reported but no attack was counted. Check the host for abuse.' })); } else unavailable.push({ what: 'blocklist.de', reason: bl.error }); }
  if (ctx.env?.ABUSEIPDB_API_KEY) {
    const ab = await abuseIpdb(ip, ctx);
    providers.push(ab.provider);
    if (ab.ok) { rows.push({ source: 'AbuseIPDB', type: 'Community reports', result: ab.score >= 50 ? cell(`${ab.score}% confidence`, 'err') : ab.score > 0 ? cell(`${ab.score}% confidence`, 'warn') : cell('0% confidence', 'ok'), detail: `${ab.reports} report(s) in 90 days${ab.usageType ? `, ${ab.usageType}` : ''}${ab.isp ? `, ${ab.isp}` : ''}` }); if (ab.score >= 25) findings.push(finding(ab.score >= 75 ? 'high' : 'medium', `AbuseIPDB abuse confidence ${ab.score}%`, { evidence: `${ab.reports} reports in the last 90 days.`, remediation: 'Review the reports at abuseipdb.com and investigate the host.' })); } else unavailable.push({ what: 'AbuseIPDB', reason: ab.error });
  } else unavailable.push({ what: 'AbuseIPDB', reason: 'Not configured on this deployment (needs the ABUSEIPDB_API_KEY secret). It is skipped, not counted as clean.' });
  const checked = rows.filter((r) => !['Unavailable', 'Skipped'].includes(r.result.text)).length;
  const listed = findings.filter((f) => ['high', 'critical'].includes(f.severity)).length;
  return makeReport({
    target: ip, findings, providers, unavailable, status: checked === 0 ? 'warn' : findings.length ? worst(findings) : 'pass',
    headline: checked === 0 ? 'No reputation source could be queried.' : listed ? `${ip} appears on ${listed} blocklist or report source(s) out of ${checked} checked.` : `${ip} is not listed by ${checked} source(s) that answered; ${unavailable.length} source(s) were unavailable or not configured.`,
    sections: [tableSection('Sources', [{ key: 'source', label: 'Source' }, { key: 'type', label: 'Type' }, { key: 'result', label: 'Result' }, { key: 'detail', label: 'Detail' }], rows)],
    notes: ['“Not listed” means not listed by the sources that answered here, not that the address is trustworthy. Reputation changes quickly and different providers use different criteria.'],
  });
}

/* ------------------------------------------------------------------ Port availability */
export const PORT_LABELS = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 465: 'SMTPS', 587: 'SMTP submission', 993: 'IMAPS', 995: 'POP3S', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP alternate', 8443: 'HTTPS alternate', 9200: 'Elasticsearch', 27017: 'MongoDB' };
async function portAvailabilityChecker(v, ctx) {
  if (v.confirm !== true) throw new AppError('INVALID_INPUT', 'You must confirm that you own this host or are authorized to test it.', 400, { field: 'confirm' });
  const host = v.host.replace(/^\[|\]$/g, ''); // connect() needs a bare IPv6 literal
  const port = Number(v.port);
  if (!PORT_LABELS[port]) throw new AppError('INVALID_INPUT', 'That port is not in the list of allowed ports.', 400, { field: 'port' });
  if (!ctx.connect) return makeReport({ status: 'info', target: `${host}:${port}`, headline: 'Raw connections are not available in this runtime.', unavailable: [{ what: 'Port check', reason: 'Needs socket access.' }] });
  const started = Date.now();
  if (port === 25) return makeReport({ status: 'info', target: `${host}:25`, headline: 'Port 25 cannot be tested from Cloudflare Workers.', unavailable: [{ what: 'SMTP port 25', reason: 'Cloudflare blocks outbound connections on port 25 from Workers, so the result would say nothing about your server.' }] });
  await assertPublicTarget(host, ctx.resolver);
  let socket;
  let outcome;
  let detail;
  try {
    socket = ctx.connect({ hostname: host, port }, { secureTransport: 'off', allowHalfOpen: false });
    let timer;
    const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('TIMEOUT')), 5000); });
    try { await Promise.race([socket.opened, timeout]); outcome = 'open'; } finally { clearTimeout(timer); }
  } catch (err) {
    const msg = String(err?.message || err);
    if (/TIMEOUT/.test(msg)) { outcome = 'filtered'; detail = 'No answer within 5 seconds.'; }
    else if (/proxy request failed|cannot connect to the specified address/i.test(msg)) { outcome = 'blocked'; detail = 'The platform refused to connect to this address (for example Cloudflare-owned addresses, which Workers cannot reach by raw connection).'; }
    else if (/refused|ECONNREFUSED|reset|ECONNRESET/i.test(msg)) { outcome = 'closed'; detail = msg; }
    else { outcome = 'error'; detail = msg; }
  } finally { try { await socket?.close(); } catch { /* already closed */ } }
  const ms = Date.now() - started;
  const label = `${host}:${port} (${PORT_LABELS[port]})`;
  const text = { open: `Port ${port} is OPEN on ${host}: a TCP connection was accepted in ${ms} ms.`, closed: `Port ${port} on ${host} is CLOSED: the connection was refused.`, filtered: `Port ${port} on ${host} did not answer within 5 seconds: it is filtered or the host is unreachable.`, blocked: `This check could not run for ${host}: the platform blocks connections to that address.`, error: `Port ${port} on ${host}: the connection failed.` }[outcome];
  const findings = [];
  if (outcome === 'open' && [21, 23, 3306, 3389, 5432, 5900, 6379, 9200, 27017, 1433].includes(port)) findings.push(finding(port === 23 || port === 21 ? 'high' : 'medium', `${PORT_LABELS[port]} is reachable from the internet`, { evidence: `${label} accepted a connection from Cloudflare's network.`, remediation: port === 23 || port === 21 ? `${PORT_LABELS[port]} sends credentials in clear text. Use ${port === 23 ? 'SSH' : 'SFTP'} and close this port.` : `Database, remote-desktop and cache services should not be exposed to the whole internet. Restrict access with a firewall, VPN or private network.` }));
  return makeReport({
    target: `${host}:${port}`, findings, status: outcome === 'open' ? (findings.length ? worst(findings) : 'info') : outcome === 'closed' ? 'info' : 'warn',
    headline: text,
    sections: [kvSection('Result', [['Host', host, true], ['Port', `${port} (${PORT_LABELS[port]})`], ['State', { open: 'Open', closed: 'Closed', filtered: 'Filtered / no answer', blocked: 'Not testable', error: 'Failed' }[outcome]], ['Detail', detail], ['Time', `${ms} ms`]])],
    unavailable: outcome === 'blocked' ? [{ what: 'Port state', reason: detail }] : [],
    notes: ['A single TCP connection attempt from one Cloudflare location. A firewall may allow some networks and block others, so the result applies to Cloudflare\'s network only. No data is sent after the connection opens. Use this only on hosts you own or are authorized to test.'],
  });
}

export const networkChecks = {
  'reverse-dns-checker': reverseDnsChecker,
  'asn-lookup': asnLookup,
  'ip-geolocation': ipGeolocation,
  'subdomain-checker': subdomainChecker,
  'reverse-ip-lookup': reverseIpLookup,
  'mx-lookup': mxLookup,
  'dnssec-validator': dnssecValidator,
  'domain-expiry-checker': domainExpiryChecker,
  'ipv6-compatibility-checker': ipv6Compatibility,
  'ip-reputation-checker': ipReputationChecker,
  'port-availability-checker': portAvailabilityChecker,
};
