// DNS-backed email authentication analysis (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI). Each function returns plain facts and
// findings; the tool handlers decide how to present them.
import { queryDns } from '../services/dns-service.js';
import { finding } from '../core/report.js';
import { COMMON_DKIM_SELECTORS, parseDkim, parseDmarc, parseMailtoList, parseSpf, rsaKeyBits, SPF_LOOKUP_TYPES, spfQualifierName } from '../engines/email-auth.js';
import { http } from './helpers.js';

export async function txt(name, ctx) {
  const r = await queryDns({ name, type: 'TXT', fetchFn: ctx.fetchFn, signal: ctx.signal });
  return { status: r.status, error: r.error, records: r.answers.filter((a) => a.type === 'TXT').map((a) => a.value), authenticated: r.authenticated };
}

/* ------------------------------------------------------------------ SPF */
export async function analyzeSpf(domain, ctx) {
  const findings = [];
  const t = await txt(domain, ctx);
  if (t.status !== 'NOERROR' && t.status !== 'NXDOMAIN') return { error: `DNS ${t.status}${t.error ? `: ${t.error}` : ''}`, findings, rows: [] };
  const spfs = t.records.filter((r) => /^v=spf1(\s|$)/i.test(r));
  if (t.status === 'NXDOMAIN') findings.push(finding('high', 'Domain does not exist', { evidence: `${domain} returned NXDOMAIN.`, remediation: 'Check the spelling of the domain.' }));
  else if (!spfs.length) findings.push(finding('high', 'No SPF record', { evidence: `No TXT record starting with v=spf1 at ${domain}.`, remediation: 'Publish an SPF record listing your mail senders, for example "v=spf1 include:_spf.example.net -all". If the domain sends no mail, publish "v=spf1 -all".' }));
  if (spfs.length > 1) findings.push(finding('critical', `${spfs.length} SPF records`, { evidence: spfs.join('\n'), remediation: 'A domain may have only one SPF record; with several, SPF evaluation fails with a permanent error. Merge them into one.' }));
  if (!spfs.length) return { record: null, findings, rows: [], lookups: 0 };
  const record = spfs[0];
  const parsed = parseSpf(record);
  for (const e of parsed.errors) findings.push(finding('high', 'SPF syntax error', { evidence: e, remediation: 'Fix or remove the term; receivers treat a syntax error as a permanent error.' }));
  const rows = [];
  let lookups = 0;
  let voidLookups = 0;
  const visited = new Set([domain]);
  const walk = async (dom, rec, depth, via) => {
    const p = depth === 0 ? parsed : parseSpf(rec);
    for (const m of p.mechanisms) {
      rows.push({ depth, domain: dom, qualifier: `${m.qualifier} (${spfQualifierName(m.qualifier)})`, mechanism: m.raw, lookup: SPF_LOOKUP_TYPES.has(m.type) ? 'Yes' : '-' });
      if (SPF_LOOKUP_TYPES.has(m.type)) lookups++;
      if (m.type === 'include' && m.arg && depth < 6) {
        const target = m.arg.toLowerCase();
        if (visited.has(target)) { findings.push(finding('high', 'SPF include loop', { evidence: `${dom} includes ${target} again.`, remediation: 'Remove the circular include.' })); continue; }
        visited.add(target);
        if (ctx.budget.remaining < 6) { rows.push({ depth: depth + 1, domain: target, qualifier: '-', mechanism: '(not resolved: upstream request limit)', lookup: '-' }); continue; }
        const sub = await txt(target, ctx);
        const rec2 = sub.records.find((r) => /^v=spf1(\s|$)/i.test(r));
        if (!rec2) { voidLookups++; findings.push(finding('high', `Include has no SPF record: ${target}`, { evidence: `${target} → ${sub.status}`, remediation: 'An include that has no SPF record causes a permanent error. Remove or fix it.' })); continue; }
        await walk(target, rec2, depth + 1, dom);
      }
    }
    for (const mod of p.modifiers.filter((x) => x.name === 'redirect')) {
      lookups++;
      rows.push({ depth, domain: dom, qualifier: '-', mechanism: `redirect=${mod.value}`, lookup: 'Yes' });
      if (visited.has(mod.value) || depth >= 6 || ctx.budget.remaining < 6) continue;
      visited.add(mod.value);
      const sub = await txt(mod.value, ctx);
      const rec2 = sub.records.find((r) => /^v=spf1(\s|$)/i.test(r));
      if (!rec2) { findings.push(finding('high', `Redirect target has no SPF record: ${mod.value}`, { evidence: sub.status, remediation: 'Fix the redirect target.' })); continue; }
      await walk(mod.value, rec2, depth + 1, dom);
    }
    void via;
  };
  await walk(domain, record, 0, null);
  const all = parsed.mechanisms.find((m) => m.type === 'all');
  const redirect = parsed.modifiers.find((m) => m.name === 'redirect');
  if (all) {
    if (all.qualifier === '+') findings.push(finding('critical', 'SPF allows every server (+all)', { evidence: all.raw, remediation: 'Replace with -all (or ~all while rolling out). +all lets anyone send mail as this domain.' }));
    else if (all.qualifier === '?') findings.push(finding('high', 'SPF ends with ?all (neutral)', { evidence: all.raw, remediation: 'Use -all or ~all; ?all asserts nothing.' }));
    else if (all.qualifier === '~') findings.push(finding('low', 'SPF ends with ~all (softfail)', { evidence: all.raw, remediation: 'Fine while testing or when DMARC enforces policy; use -all for strict rejection once all senders are listed.' }));
  } else if (!redirect) findings.push(finding('medium', 'SPF has no "all" mechanism', { evidence: record, remediation: 'End the record with -all or ~all so unlisted servers do not fall through to neutral.' }));
  if (all && parsed.mechanisms.indexOf(all) !== parsed.mechanisms.length - 1) findings.push(finding('low', 'Terms after "all" are ignored', { evidence: record, remediation: 'Move "all" to the end.' }));
  if (lookups > 10) findings.push(finding('high', `${lookups} DNS lookups (limit 10)`, { evidence: 'SPF evaluation fails with a permanent error above 10 lookups.', remediation: 'Remove unused includes, replace includes with ip4/ip6 ranges, or use an SPF flattening service.' }));
  else if (lookups >= 8) findings.push(finding('low', `${lookups} of 10 allowed DNS lookups used`, { evidence: 'Close to the limit.', remediation: 'Adding another include may break SPF.' }));
  if (voidLookups > 2) findings.push(finding('medium', `${voidLookups} void lookups (limit 2)`, { evidence: 'Includes that return nothing.', remediation: 'Remove the dead includes.' }));
  if (parsed.mechanisms.some((m) => m.type === 'ptr')) findings.push(finding('medium', 'ptr mechanism is used', { evidence: 'The ptr mechanism is deprecated (RFC 7208).', remediation: 'Replace with ip4/ip6, a or mx.' }));
  for (const m of parsed.mechanisms.filter((x) => x.type === 'ip4' && x.cidr !== undefined && Number(x.cidr) < 16)) findings.push(finding('medium', `Very large IPv4 range ${m.raw}`, { evidence: `/${m.cidr} authorizes a huge address space.`, remediation: 'Authorize only the ranges you control.' }));
  if (record.length > 450) findings.push(finding('info', `SPF record is ${record.length} characters`, { evidence: 'Long records risk exceeding UDP DNS size limits.', remediation: 'Keep the record short.' }));
  return { record, parsed, lookups, voidLookups, rows, findings, qualifier: all?.qualifier ?? null };
}

/* ------------------------------------------------------------------ DMARC */
export async function analyzeDmarc(domain, ctx) {
  const findings = [];
  let host = domain;
  let t = await txt(`_dmarc.${host}`, ctx);
  let records = t.records.filter((r) => /^v=DMARC1/i.test(r.trim()));
  let inheritedFrom = null;
  // Without a public-suffix list the organizational domain is approximated by removing labels while more than two remain.
  while (!records.length && host.split('.').length > 2) {
    host = host.split('.').slice(1).join('.');
    t = await txt(`_dmarc.${host}`, ctx);
    records = t.records.filter((r) => /^v=DMARC1/i.test(r.trim()));
    if (records.length) inheritedFrom = host;
  }
  if (!records.length) {
    findings.push(finding('high', 'No DMARC record', { evidence: `No v=DMARC1 TXT record at _dmarc.${domain}${host !== domain ? ` or _dmarc.${host}` : ''}.`, remediation: 'Publish a DMARC record, starting with "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain" to receive reports, then move to quarantine and reject.' }));
    return { record: null, findings, tags: {} };
  }
  if (records.length > 1) findings.push(finding('high', `${records.length} DMARC records`, { evidence: records.join('\n'), remediation: 'Publish exactly one DMARC record; with several, DMARC is ignored.' }));
  const record = records[0];
  const { tags, errors } = parseDmarc(record);
  for (const e of errors) findings.push(finding('medium', 'DMARC syntax problem', { evidence: e, remediation: 'Fix the tag list.' }));
  const keys = record.split(';').map((s) => s.trim().split('=')[0].toLowerCase());
  if (keys[0] !== 'v') findings.push(finding('high', 'v=DMARC1 is not the first tag', { evidence: record, remediation: 'v must be the first tag or the record is ignored.' }));
  if (keys[1] !== 'p' && !tags.p) findings.push(finding('high', 'Missing p= policy', { evidence: record, remediation: 'Add p=none, p=quarantine or p=reject.' }));
  const p = (tags.p || '').toLowerCase();
  if (p && !['none', 'quarantine', 'reject'].includes(p)) findings.push(finding('high', `Invalid policy p=${tags.p}`, { evidence: record, remediation: 'Use none, quarantine or reject.' }));
  if (p === 'none') findings.push(finding('medium', 'Policy is p=none (monitoring only)', { evidence: record, remediation: 'p=none does not stop spoofed mail. After reviewing reports, move to p=quarantine and then p=reject.' }));
  else if (p === 'quarantine') findings.push(finding('low', 'Policy is p=quarantine', { evidence: record, remediation: 'p=reject gives the strongest protection once legitimate senders pass DMARC.' }));
  const sp = (tags.sp || '').toLowerCase();
  if (sp && !['none', 'quarantine', 'reject'].includes(sp)) findings.push(finding('medium', `Invalid subdomain policy sp=${tags.sp}`, { evidence: record, remediation: 'Use none, quarantine or reject.' }));
  else if (sp === 'none' && p !== 'none') findings.push(finding('medium', 'Subdomains are not protected (sp=none)', { evidence: record, remediation: 'Remove sp=none or set it to match p.' }));
  if (tags.pct !== undefined) {
    const pct = Number(tags.pct);
    if (!Number.isInteger(pct) || pct < 0 || pct > 100) findings.push(finding('medium', `Invalid pct=${tags.pct}`, { evidence: record, remediation: 'pct must be 0–100.' }));
    else if (pct < 100 && p !== 'none') findings.push(finding('low', `Policy applies to only ${pct}% of mail`, { evidence: record, remediation: 'Raise pct to 100 when ready.' }));
  }
  const rua = parseMailtoList(tags.rua);
  if (!tags.rua) findings.push(finding('low', 'No aggregate report address (rua)', { evidence: record, remediation: 'Add rua=mailto:… to receive aggregate reports and see who sends as your domain.' }));
  for (const r of rua) if (r.invalid) findings.push(finding('medium', `Invalid rua entry: ${r.invalid}`, { evidence: record, remediation: 'Use mailto:address@example.com.' }));
  const reportDomains = [...new Set(rua.filter((r) => r.domain).map((r) => r.domain))];
  for (const rd of reportDomains.slice(0, 2)) {
    const d0 = (inheritedFrom ?? domain).toLowerCase();
    if (rd === d0 || rd.endsWith(`.${d0}`) || ctx.budget.remaining < 6) continue;
    const auth = await txt(`${d0}._report._dmarc.${rd}`, ctx);
    if (!auth.records.some((r) => /^v=DMARC1/i.test(r))) findings.push(finding('medium', `External report address ${rd} has not authorized reports`, { evidence: `No v=DMARC1 TXT at ${d0}._report._dmarc.${rd}.`, remediation: `The owner of ${rd} must publish a TXT record at ${d0}._report._dmarc.${rd} with value "v=DMARC1", otherwise reports are not sent.` }));
  }
  if (tags.adkim && !['r', 's'].includes(tags.adkim.toLowerCase())) findings.push(finding('low', `Invalid adkim=${tags.adkim}`, { evidence: record, remediation: 'Use r or s.' }));
  if (tags.aspf && !['r', 's'].includes(tags.aspf.toLowerCase())) findings.push(finding('low', `Invalid aspf=${tags.aspf}`, { evidence: record, remediation: 'Use r or s.' }));
  if (tags.ruf) findings.push(finding('info', 'Forensic reports (ruf) requested', { evidence: tags.ruf, remediation: 'Few receivers send forensic reports because they can contain personal data.' }));
  return { record, tags, findings, inheritedFrom, policy: p, rua };
}

/* ------------------------------------------------------------------ DKIM */
export async function analyzeDkimSelector(domain, selector, ctx) {
  const name = `${selector}._domainkey.${domain}`;
  const t = await queryDns({ name, type: 'TXT', fetchFn: ctx.fetchFn, signal: ctx.signal });
  const recs = t.answers.filter((a) => a.type === 'TXT').map((a) => a.value);
  const cname = t.answers.find((a) => a.type === 'CNAME')?.value;
  if (!recs.length) return { selector, name, found: false, status: t.status, cname };
  const tags = parseDkim(recs.join(''));
  const findings = [];
  const type = (tags.k || 'rsa').toLowerCase();
  let bits = null;
  if (tags.v && tags.v !== 'DKIM1') findings.push(finding('medium', `${selector}: unexpected version v=${tags.v}`, { evidence: name, remediation: 'Use v=DKIM1 or omit v.' }));
  if (!('p' in tags)) findings.push(finding('high', `${selector}: no public key (p=)`, { evidence: name, remediation: 'Publish the public key in the p= tag.' }));
  else if (tags.p === '') findings.push(finding('medium', `${selector}: key is revoked (empty p=)`, { evidence: name, remediation: 'An empty p= revokes the key. Remove the record or publish a new key if this selector is still used.' }));
  else if (type === 'rsa') {
    bits = rsaKeyBits(tags.p);
    if (bits === null) findings.push(finding('high', `${selector}: p= is not a valid RSA public key`, { evidence: name, remediation: 'Re-publish the key exactly as generated; check for truncated or split values.' }));
    else if (bits < 1024) findings.push(finding('critical', `${selector}: ${bits}-bit RSA key`, { evidence: name, remediation: 'Keys under 1024 bits can be factored. Rotate to 2048-bit RSA.' }));
    else if (bits < 2048) findings.push(finding('medium', `${selector}: ${bits}-bit RSA key`, { evidence: name, remediation: 'Rotate to a 2048-bit RSA key (RFC 8301 requires at least 1024; 2048 is the current recommendation).' }));
  }
  if (type === 'ed25519') bits = 256;
  if (/(^|:)y(:|$)/.test(tags.t || '')) findings.push(finding('low', `${selector}: testing mode (t=y)`, { evidence: name, remediation: 'Remove t=y once DKIM is live; some receivers treat signatures leniently in testing mode.' }));
  if (tags.h && /sha1/i.test(tags.h) && !/sha256/i.test(tags.h)) findings.push(finding('medium', `${selector}: only SHA-1 allowed`, { evidence: name, remediation: 'Allow rsa-sha256.' }));
  return { selector, name, found: true, tags, keyType: type, bits, findings, cname, ttl: t.answers.find((a) => a.type === 'TXT')?.ttl };
}

export async function discoverDkim(domain, selectors, ctx) {
  const out = [];
  for (const s of selectors) {
    if (ctx.budget.remaining < 3) return { results: out, stopped: true };
    out.push(await analyzeDkimSelector(domain, s, ctx));
  }
  return { results: out, stopped: false };
}
export const DKIM_PROBE_SELECTORS = COMMON_DKIM_SELECTORS;

/* ------------------------------------------------------------------ MTA-STS, TLS-RPT, BIMI */
export async function analyzeMtaSts(domain, ctx) {
  const t = await txt(`_mta-sts.${domain}`, ctx);
  const rec = t.records.find((r) => /^v=STSv1/i.test(r));
  if (!rec) return { present: false };
  const id = /id=([^;\s]+)/i.exec(rec)?.[1];
  let policy = null;
  let problem = null;
  if (ctx.budget.remaining >= 5) {
    const r = await http(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, ctx, { readBody: { maxBytes: 20000 }, followRedirects: false });
    if (r.status === 200 && r.body) {
      const kv = {}; const mx = [];
      for (const line of r.body.text.split(/\r?\n/)) { const m = /^\s*([a-z_]+)\s*:\s*(.+?)\s*$/i.exec(line); if (!m) continue; if (m[1].toLowerCase() === 'mx') mx.push(m[2]); else kv[m[1].toLowerCase()] = m[2]; }
      policy = { mode: kv.mode, maxAge: Number(kv.max_age), mx, version: kv.version };
    } else problem = r.status ? `Policy file returned HTTP ${r.status}` : `Policy file unreachable: ${r.error?.message}`;
  }
  return { present: true, record: rec, id, policy, problem };
}
