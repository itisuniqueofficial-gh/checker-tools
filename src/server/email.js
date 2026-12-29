// DNS-backed email authentication analysis (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI). Each function returns plain facts and
// findings; the tool handlers decide how to present them.
import { queryDns } from '../services/dns-service.js';
import { finding } from '../core/report.js';
import { COMMON_DKIM_SELECTORS, decodeBase64, parseDkim, parseDmarc, parseMailtoList, parseSpf, rsaKeyBits, SPF_LOOKUP_TYPES, spfQualifierName } from '../engines/email-auth.js';
import { http } from './helpers.js';

export async function txt(name, ctx) {
  const r = await queryDns({ name, type: 'TXT', fetchFn: ctx.fetchFn, signal: ctx.signal });
  return { status: r.status, error: r.error, records: r.answers.filter((a) => a.type === 'TXT').map((a) => a.value), authenticated: r.authenticated };
}

/* ------------------------------------------------------------------ SPF */
// A reply that is neither NOERROR nor NXDOMAIN (timeout, SERVFAIL, HTTP error, exhausted budget) says nothing about whether a
// record exists. Callers must report it as "could not check", never as "no record".
export const answered = (status) => status === 'NOERROR' || status === 'NXDOMAIN';
export const failText = (t) => `${t.status}${t.error ? `: ${t.error}` : ''}`;

const SPF_MAX_DEPTH = 6;
const SPF_WALK_CAP = 100; // evaluation steps; the 10-lookup limit is long exceeded by then and diamonds cannot blow up the work
const isSpf = (r) => /^v=spf1(\s|$)/i.test(r);
const normTarget = (v) => String(v).trim().toLowerCase().replace(/\.$/, '');
const hasMacro = (v) => /%[{%_-]/.test(v);

export async function analyzeSpf(domain, ctx) {
  const findings = [];
  const t = await txt(domain, ctx);
  if (!answered(t.status)) return { error: `DNS ${failText(t)}`, findings, rows: [] };
  const spfs = t.records.filter(isSpf);
  if (t.status === 'NXDOMAIN') findings.push(finding('high', 'Domain does not exist', { evidence: `${domain} returned NXDOMAIN.`, remediation: 'Check the spelling of the domain.' }));
  else if (!spfs.length) findings.push(finding('high', 'No SPF record', { evidence: `No TXT record starting with v=spf1 at ${domain}.`, remediation: 'Publish an SPF record listing your mail senders, for example "v=spf1 include:_spf.example.net -all". If the domain sends no mail, publish "v=spf1 -all".' }));
  if (spfs.length > 1) findings.push(finding('critical', `${spfs.length} SPF records`, { evidence: spfs.join('\n'), remediation: 'A domain may have only one SPF record; with several, SPF evaluation fails with a permanent error. Merge them into one.' }));
  if (!spfs.length) return { record: null, findings, rows: [], lookups: 0, unchecked: [] };
  const record = spfs[0];
  const parsed = parseSpf(record);
  for (const e of parsed.errors) findings.push(finding('high', 'SPF syntax error', { evidence: e, remediation: 'Fix or remove the term; receivers treat a syntax error as a permanent error.' }));
  const rows = [];
  const unchecked = []; // include/redirect targets whose lookup failed: the real lookup count is then a lower bound
  let lookups = 0;
  let voidLookups = 0;
  let steps = 0;
  let truncated = false;
  let capped = false;
  // One DNS answer per target is enough for the whole walk; the lookup COUNT still grows for every evaluation, as receivers count.
  const fetched = new Map();
  const fetchSpf = async (target) => {
    if (!fetched.has(target)) {
      const sub = await txt(target, ctx);
      fetched.set(target, { sub, rec: sub.records.find(isSpf) });
    }
    return fetched.get(target);
  };
  const reported = new Set();
  const once = (key, fn) => { if (!reported.has(key)) { reported.add(key); fn(); } };
  // path = the chain of domains currently being evaluated. Only a target already ON this path is a loop; the same include
  // reached from two different branches is legitimate and is counted for each branch.
  const follow = async (kind, rawTarget, dom, depth, path) => {
    const target = normTarget(rawTarget);
    if (hasMacro(target)) {
      rows.push({ depth: depth + 1, domain: target, qualifier: '-', mechanism: '(macro: not expanded)', lookup: '-' });
      once(`macro:${target}`, () => findings.push(finding('info', `${kind} target uses SPF macros: ${target}`, { evidence: `${dom} → ${target}`, remediation: 'The real target depends on the message (sender, IP, HELO), so it cannot be resolved here. Its lookups are counted once but its own mechanisms are not expanded.' })));
      return;
    }
    if (path.includes(target)) { once(`loop:${path.join('>')}>${target}`, () => findings.push(finding('high', 'SPF include loop', { evidence: `${[...path, target].join(' → ')}`, remediation: 'Remove the circular include.' }))); return; }
    if (depth >= SPF_MAX_DEPTH) {
      truncated = true;
      rows.push({ depth: depth + 1, domain: target, qualifier: '-', mechanism: `(not expanded: depth limit ${SPF_MAX_DEPTH})`, lookup: '-' });
      return;
    }
    if (steps >= SPF_WALK_CAP) { capped = true; return; }
    if (ctx.budget.remaining < 6 && !fetched.has(target)) { unchecked.push({ target, reason: 'upstream request limit reached' }); rows.push({ depth: depth + 1, domain: target, qualifier: '-', mechanism: '(not resolved: upstream request limit)', lookup: '-' }); return; }
    steps++;
    const { sub, rec } = await fetchSpf(target);
    if (!answered(sub.status)) {
      unchecked.push({ target, reason: failText(sub) });
      once(`unchecked:${target}`, () => findings.push(finding('medium', `${kind} could not be checked: ${target}`, { evidence: `${target} → ${failText(sub)}`, remediation: 'The DNS lookup failed, so it is unknown whether this target has an SPF record. Retry; the lookup count below is a lower bound.' })));
      rows.push({ depth: depth + 1, domain: target, qualifier: '-', mechanism: `(lookup failed: ${sub.status})`, lookup: '-' });
      return;
    }
    if (!rec) {
      voidLookups++;
      once(`void:${target}`, () => findings.push(finding('high', `${kind === 'Include' ? 'Include' : 'Redirect target'} has no SPF record: ${target}`, { evidence: `${target} → ${sub.status}`, remediation: 'A target that has no SPF record causes a permanent error. Remove or fix it.' })));
      return;
    }
    await walk(target, rec, depth + 1, path);
  };
  const walk = async (dom, rec, depth, parentPath) => {
    const path = [...parentPath, dom];
    const p = depth === 0 ? parsed : parseSpf(rec);
    if (depth > 0) for (const e of p.errors) once(`err:${dom}:${e}`, () => findings.push(finding('high', `SPF syntax error in ${dom}`, { evidence: e, remediation: 'Fix or remove the term in the included record; receivers treat it as a permanent error.' })));
    for (const m of p.mechanisms) {
      rows.push({ depth, domain: dom, qualifier: `${m.qualifier} (${spfQualifierName(m.qualifier)})`, mechanism: m.raw, lookup: SPF_LOOKUP_TYPES.has(m.type) ? 'Yes' : '-' });
      if (SPF_LOOKUP_TYPES.has(m.type)) lookups++;
      if (m.type === 'include' && m.arg) await follow('Include', m.arg, dom, depth, path);
    }
    // RFC 7208 section 6.1: redirect is ignored when the record has an "all" mechanism.
    const redirect = p.modifiers.find((x) => x.name === 'redirect');
    const hasAll = p.mechanisms.some((m) => m.type === 'all');
    if (redirect && hasAll) once(`redirect-ignored:${dom}`, () => findings.push(finding('low', `redirect is ignored in ${dom}`, { evidence: `${dom} has both an "all" mechanism and redirect=${redirect.value}.`, remediation: 'Receivers ignore redirect when "all" is present. Remove one of them.' })));
    else if (redirect) {
      lookups++;
      rows.push({ depth, domain: dom, qualifier: '-', mechanism: `redirect=${redirect.value}`, lookup: 'Yes' });
      await follow('Redirect', redirect.value, dom, depth, path);
    }
  };
  await walk(domain, record, 0, []);
  if (truncated) findings.push(finding('medium', `SPF include chain deeper than ${SPF_MAX_DEPTH} levels was not followed`, { evidence: 'Includes below that level were counted as one lookup each but not expanded.', remediation: 'Flatten the chain; the real lookup count is higher than shown, and receivers allow only 10 lookups in total.' }));
  if (capped) findings.push(finding('medium', 'SPF evaluation stopped after 100 includes', { evidence: 'The expansion is far beyond the limit of 10 lookups, so the rest was not followed.', remediation: 'Remove includes; receivers fail SPF with a permanent error above 10 lookups.' }));
  const all = parsed.mechanisms.find((m) => m.type === 'all');
  const redirect = parsed.modifiers.find((m) => m.name === 'redirect');
  if (all) {
    if (all.qualifier === '+') findings.push(finding('critical', 'SPF allows every server (+all)', { evidence: all.raw, remediation: 'Replace with -all (or ~all while rolling out). +all lets anyone send mail as this domain.' }));
    else if (all.qualifier === '?') findings.push(finding('high', 'SPF ends with ?all (neutral)', { evidence: all.raw, remediation: 'Use -all or ~all; ?all asserts nothing.' }));
    else if (all.qualifier === '~') findings.push(finding('low', 'SPF ends with ~all (softfail)', { evidence: all.raw, remediation: 'Fine while testing or when DMARC enforces policy; use -all for strict rejection once all senders are listed.' }));
  } else if (!redirect) findings.push(finding('medium', 'SPF has no "all" mechanism', { evidence: record, remediation: 'End the record with -all or ~all so unlisted servers do not fall through to neutral.' }));
  if (all && parsed.mechanisms.indexOf(all) !== parsed.mechanisms.length - 1) findings.push(finding('low', 'Terms after "all" are ignored', { evidence: record, remediation: 'Move "all" to the end.' }));
  const bound = unchecked.length || truncated || capped ? 'at least ' : '';
  if (lookups > 10) findings.push(finding('high', `${bound}${lookups} DNS lookups (limit 10)`, { evidence: 'SPF evaluation fails with a permanent error above 10 lookups.', remediation: 'Remove unused includes, replace includes with ip4/ip6 ranges, or use an SPF flattening service.' }));
  else if (lookups >= 8) findings.push(finding('low', `${bound}${lookups} of 10 allowed DNS lookups used`, { evidence: 'Close to the limit.', remediation: 'Adding another include may break SPF.' }));
  if (voidLookups > 2) findings.push(finding('medium', `${voidLookups} void lookups (limit 2)`, { evidence: 'Includes that return nothing.', remediation: 'Remove the dead includes.' }));
  if (parsed.mechanisms.some((m) => m.type === 'ptr')) findings.push(finding('medium', 'ptr mechanism is used', { evidence: 'The ptr mechanism is deprecated (RFC 7208).', remediation: 'Replace with ip4/ip6, a or mx.' }));
  for (const m of parsed.mechanisms.filter((x) => x.type === 'ip4' && x.cidr !== undefined && Number(x.cidr) < 16)) findings.push(finding('medium', `Very large IPv4 range ${m.raw}`, { evidence: `/${m.cidr} authorizes a huge address space.`, remediation: 'Authorize only the ranges you control.' }));
  if (record.length > 450) findings.push(finding('info', `SPF record is ${record.length} characters`, { evidence: 'Long records risk exceeding UDP DNS size limits.', remediation: 'Keep the record short.' }));
  return { record, parsed, lookups, lookupsLowerBound: Boolean(bound), voidLookups, rows, findings, unchecked, truncated, qualifier: all?.qualifier ?? null };
}

/* ------------------------------------------------------------------ DMARC */
const DMARC_POLICIES = ['none', 'quarantine', 'reject'];

export async function analyzeDmarc(domain, ctx) {
  const findings = [];
  let host = domain;
  let t = await txt(`_dmarc.${host}`, ctx);
  // The tag-list is matched case-insensitively here only so a wrong-case "v=dmarc1" can be reported instead of silently missed.
  const isDmarc = (r) => /^\s*v\s*=\s*DMARC1\s*(;|$)/i.test(r);
  let records = t.records.filter(isDmarc);
  let inheritedFrom = null;
  if (!answered(t.status)) return { error: `DNS ${failText(t)} for _dmarc.${host}`, record: null, findings, tags: {} };
  // Without a public-suffix list the organizational domain is approximated by removing labels while more than two remain.
  while (!records.length && host.split('.').length > 2) {
    host = host.split('.').slice(1).join('.');
    t = await txt(`_dmarc.${host}`, ctx);
    if (!answered(t.status)) return { error: `DNS ${failText(t)} for _dmarc.${host}`, record: null, findings, tags: {} };
    records = t.records.filter(isDmarc);
    if (records.length) inheritedFrom = host;
  }
  if (!records.length) {
    findings.push(finding('high', 'No DMARC record', { evidence: `No v=DMARC1 TXT record at _dmarc.${domain}${host !== domain ? ` or _dmarc.${host}` : ''}.`, remediation: 'Publish a DMARC record, starting with "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain" to receive reports, then move to quarantine and reject.' }));
    return { record: null, findings, tags: {} };
  }
  if (records.length > 1) findings.push(finding('high', `${records.length} DMARC records`, { evidence: records.join('\n'), remediation: 'Publish exactly one DMARC record; with several, DMARC is ignored.' }));
  const record = records[0].trim();
  const { tags, errors } = parseDmarc(record);
  for (const e of errors) findings.push(finding('medium', 'DMARC syntax problem', { evidence: e, remediation: 'Fix the tag list.' }));
  if (!/^v\s*=\s*DMARC1/.test(record)) findings.push(finding('high', 'v=DMARC1 must be written in upper case', { evidence: record, remediation: 'The version value is case-sensitive; receivers ignore a record that says "dmarc1".' }));
  const p = (tags.p || '').toLowerCase();
  const sp = (tags.sp || '').toLowerCase();
  // For a name that inherits the organizational record, the policy that applies to it is sp (when present), not p.
  const effective = inheritedFrom && sp && DMARC_POLICIES.includes(sp) ? sp : p;
  const effectiveTag = effective === sp && inheritedFrom && sp ? 'sp' : 'p';
  const rua = parseMailtoList(tags.rua);
  if (!tags.p) {
    // RFC 7489 section 6.6.3: without p, a record that has a valid rua is treated as p=none (monitoring); without rua it is invalid.
    if (rua.some((r) => !r.invalid)) findings.push(finding('medium', 'Missing p= policy (treated as p=none)', { evidence: record, remediation: 'Add p=none, p=quarantine or p=reject explicitly. Receivers treat a record without p but with a valid rua as p=none.' }));
    else findings.push(finding('high', 'Missing p= policy', { evidence: record, remediation: 'Add p=none, p=quarantine or p=reject. Without p and a valid rua the record is ignored.' }));
  } else if (!DMARC_POLICIES.includes(p)) findings.push(finding('high', `Invalid policy p=${tags.p}`, { evidence: record, remediation: 'Use none, quarantine or reject.' }));
  const origin = inheritedFrom && effectiveTag === 'sp' ? ` (subdomain policy sp of ${inheritedFrom})` : '';
  if (effective === 'none') findings.push(finding('medium', `Policy is ${effectiveTag}=none (monitoring only)`, { evidence: record, remediation: `${effectiveTag}=none does not stop spoofed mail${origin}. After reviewing reports, move to quarantine and then reject.` }));
  else if (effective === 'quarantine') findings.push(finding('low', `Policy is ${effectiveTag}=quarantine`, { evidence: record, remediation: `${effectiveTag}=reject gives the strongest protection once legitimate senders pass DMARC.` }));
  if (sp && !DMARC_POLICIES.includes(sp)) findings.push(finding('medium', `Invalid subdomain policy sp=${tags.sp}`, { evidence: record, remediation: 'Use none, quarantine or reject.' }));
  else if (!inheritedFrom && sp === 'none' && p !== 'none') findings.push(finding('medium', 'Subdomains are not protected (sp=none)', { evidence: record, remediation: 'Remove sp=none or set it to match p.' }));
  if (tags.pct !== undefined) {
    const pct = Number(tags.pct);
    if (!Number.isInteger(pct) || pct < 0 || pct > 100) findings.push(finding('medium', `Invalid pct=${tags.pct}`, { evidence: record, remediation: 'pct must be 0–100.' }));
    else if (pct < 100 && effective !== 'none') findings.push(finding('low', `Policy applies to only ${pct}% of mail`, { evidence: record, remediation: 'Raise pct to 100 when ready.' }));
  }
  if (!tags.rua) findings.push(finding('low', 'No aggregate report address (rua)', { evidence: record, remediation: 'Add rua=mailto:… to receive aggregate reports and see who sends as your domain.' }));
  for (const r of rua) if (r.invalid) findings.push(finding('medium', `Invalid rua entry: ${r.invalid}`, { evidence: record, remediation: 'Use mailto:address@example.com.' }));
  const reportDomains = [...new Set(rua.filter((r) => r.domain).map((r) => r.domain))];
  for (const rd of reportDomains.slice(0, 2)) {
    const d0 = (inheritedFrom ?? domain).toLowerCase();
    if (rd === d0 || rd.endsWith(`.${d0}`) || ctx.budget.remaining < 6) continue;
    const auth = await txt(`${d0}._report._dmarc.${rd}`, ctx);
    if (!answered(auth.status)) { findings.push(finding('low', `External report authorization for ${rd} could not be checked`, { evidence: `${d0}._report._dmarc.${rd} → ${failText(auth)}`, remediation: 'Retry; the lookup failed, so it is unknown whether reports are authorized.' })); continue; }
    if (!auth.records.some((r) => /^v=DMARC1/i.test(r))) findings.push(finding('medium', `External report address ${rd} has not authorized reports`, { evidence: `No v=DMARC1 TXT at ${d0}._report._dmarc.${rd}.`, remediation: `The owner of ${rd} must publish a TXT record at ${d0}._report._dmarc.${rd} with value "v=DMARC1", otherwise reports are not sent.` }));
  }
  if (tags.adkim && !['r', 's'].includes(tags.adkim.toLowerCase())) findings.push(finding('low', `Invalid adkim=${tags.adkim}`, { evidence: record, remediation: 'Use r or s.' }));
  if (tags.aspf && !['r', 's'].includes(tags.aspf.toLowerCase())) findings.push(finding('low', `Invalid aspf=${tags.aspf}`, { evidence: record, remediation: 'Use r or s.' }));
  if (tags.fo !== undefined && !tags.fo.split(':').every((x) => ['0', '1', 'd', 's'].includes(x.trim().toLowerCase()))) findings.push(finding('low', `Invalid fo=${tags.fo}`, { evidence: record, remediation: 'fo takes a colon-separated list of 0, 1, d and s.' }));
  if (tags.ri !== undefined && !/^\d+$/.test(tags.ri)) findings.push(finding('low', `Invalid ri=${tags.ri}`, { evidence: record, remediation: 'ri is the report interval in seconds, a whole number.' }));
  if (tags.rf !== undefined && !tags.rf.split(':').every((x) => ['afrf', 'iodef'].includes(x.trim().toLowerCase()))) findings.push(finding('low', `Invalid rf=${tags.rf}`, { evidence: record, remediation: 'rf is afrf (or iodef).' }));
  if (tags.ruf) findings.push(finding('info', 'Forensic reports (ruf) requested', { evidence: tags.ruf, remediation: 'Few receivers send forensic reports because they can contain personal data.' }));
  return { record, tags, findings, inheritedFrom, policy: effective, policyTag: effectiveTag, ownPolicy: p, rua };
}

/* ------------------------------------------------------------------ DKIM */
export async function analyzeDkimSelector(domain, selector, ctx) {
  const name = `${selector}._domainkey.${domain}`;
  const t = await queryDns({ name, type: 'TXT', fetchFn: ctx.fetchFn, signal: ctx.signal });
  const recs = t.answers.filter((a) => a.type === 'TXT').map((a) => a.value);
  const cname = t.answers.find((a) => a.type === 'CNAME')?.value;
  // A failed lookup is "could not check", not "no key": the caller reports it under unavailable.
  if (!recs.length) return { selector, name, found: false, status: t.status, cname, unavailable: !answered(t.status), error: t.error };
  const tags = parseDkim(recs.join(''));
  const findings = [];
  const type = (tags.k || 'rsa').toLowerCase();
  let bits = null;
  if (tags.v && tags.v !== 'DKIM1') findings.push(finding('medium', `${selector}: unexpected version v=${tags.v}`, { evidence: name, remediation: 'Use v=DKIM1 or omit v.' }));
  if (!('p' in tags)) findings.push(finding('high', `${selector}: no public key (p=)`, { evidence: name, remediation: 'Publish the public key in the p= tag.' }));
  else if (tags.p === '') findings.push(finding('medium', `${selector}: key is revoked (empty p=)`, { evidence: name, remediation: 'An empty p= revokes the key. Remove the record or publish a new key if this selector is still used.' }));
  else if (type === 'rsa') {
    bits = rsaKeyBits(tags.p);
    if (bits === null) findings.push(finding('high', `${selector}: p= is not a valid RSA public key`, { evidence: name, remediation: 'The key is truncated or malformed. A DNS TXT string is limited to 255 characters, so a long key must be split into several quoted strings in one record. Re-publish the key exactly as generated.' }));
    else if (bits < 1024) findings.push(finding('critical', `${selector}: ${bits}-bit RSA key`, { evidence: name, remediation: 'Keys under 1024 bits can be factored. Rotate to 2048-bit RSA.' }));
    else if (bits < 2048) findings.push(finding('medium', `${selector}: ${bits}-bit RSA key`, { evidence: name, remediation: 'Rotate to a 2048-bit RSA key (RFC 8301 requires at least 1024; 2048 is the current recommendation).' }));
  } else if (type === 'ed25519') {
    // RFC 8463: p is the raw 32-byte public key, base64 encoded.
    if (decodeBase64(tags.p)?.length === 32) bits = 256;
    else findings.push(finding('high', `${selector}: p= is not a valid Ed25519 public key`, { evidence: name, remediation: 'An Ed25519 key is exactly 32 bytes (44 base64 characters). Re-publish the key exactly as generated.' }));
  } else findings.push(finding('medium', `${selector}: unsupported key type k=${tags.k}`, { evidence: name, remediation: 'DKIM defines k=rsa and k=ed25519 (RFC 8463). The key cannot be checked, and verifiers will ignore it.' }));
  if (/(^|:)y(:|$)/.test(tags.t || '')) findings.push(finding('low', `${selector}: testing mode (t=y)`, { evidence: name, remediation: 'Remove t=y once DKIM is live; some receivers treat signatures leniently in testing mode.' }));
  if (tags.h && /sha1/i.test(tags.h) && !/sha256/i.test(tags.h)) findings.push(finding('medium', `${selector}: only SHA-1 allowed`, { evidence: name, remediation: 'Allow rsa-sha256.' }));
  return { selector, name, found: true, tags, keyType: type, bits, findings, cname, ttl: t.answers.find((a) => a.type === 'TXT')?.ttl };
}

/** Selector as typed by a user: lower case, with an accidental ._domainkey suffix removed. */
export function normalizeSelector(raw) {
  const sel = String(raw).trim().toLowerCase().replace(/\._domainkey(\..*)?$/, '');
  if (!sel || sel.includes('..') || sel.startsWith('.') || sel.endsWith('.')) return null;
  return sel;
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
  if (!answered(t.status)) return { present: false, error: failText(t) };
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
