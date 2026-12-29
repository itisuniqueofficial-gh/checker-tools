// Regression tests for the DNSSEC, SPF, DMARC, DKIM and email-security audit findings. Exact values throughout.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { runCheck } from '../helpers/run-check.js';
import { netFake } from './net-fake.js';
import { dsDigest, parseDnskey } from '../../src/engines/dnssec.js';
import { parseSpf, rsaKeyBits } from '../../src/engines/email-auth.js';

const run = (id, input, spec, opts = {}) => runCheck(id, input, { baseFetch: netFake(spec), ...opts });
const titles = (r) => r.findings.map((f) => f.title);

/* ---- DNSSEC. Real published records for cloudflare.com, fetched from 1.1.1.1 DNS-over-HTTPS: the DS at .com and the KSK (flags 257). ---- */
const CF_KSK = '257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==';
const CF_ZSK = '256 3 13 oJMRESz5E4gYzS/q6XDrvU1qMPYIjCWzJaOau8XNEZeqCYKD5ar0IRd8KqXXFJkqmVfRvMGPmM1x8fGAa2XhSA==';
const CF_DS = '2371 13 2 32996839a6d808afe3eb4a795a0e6a7a39a76fc52ff228b22b76f6d63826f2b9';

test('DNSSEC: the real cloudflare.com DS digest is reproduced from the published KSK', async () => {
  assert.equal(await dsDigest('cloudflare.com', parseDnskey(CF_KSK), 2), '32996839a6d808afe3eb4a795a0e6a7a39a76fc52ff228b22b76f6d63826f2b9');
  const { report } = await run('dnssec-validator', { domain: 'cloudflare.com' }, { dns: { 'cloudflare.com': { DNSKEY: [CF_KSK, CF_ZSK], DS: [CF_DS], A: ['104.16.132.229'], _ad: true } } });
  assert.match(report.headline, /^DNSSEC is enabled and validates\. 1 of 1 DS record\(s\) verified against DNSKEY\.$/);
  assert.equal(report.status, 'pass');
});

test('DNSSEC: a SERVFAIL on DNSKEY with a DS present is "could not be determined", not "no DNSKEY" or "broken"', async () => {
  const dns = { 'bogus1.test': { DS: [CF_DS], A: ['1.1.1.1'], _DNSKEY: { rcode: 2 } } };
  const { report } = await run('dnssec-checker', { domain: 'bogus1.test' }, { dns });
  assert.match(report.headline, /^DNSSEC could not be determined: DNSKEY: SERVFAIL\./);
  assert.match(report.headline, /may be a validation failure/);
  assert.equal(report.status, 'warn');
  assert.deepEqual(titles(report), ['DNSSEC status could not be determined']);
  assert.deepEqual(report.unavailable.map((u) => u.what), ['DNSKEY lookup']);
  assert.ok(!/broken|not enabled|no DNSKEY/i.test(JSON.stringify(report.headline)));
});

test('DNSSEC: timeouts, HTTP 500 and a failed DS lookup never become "not enabled" or "no DS"', async () => {
  const all = (await run('dnssec-checker', { domain: 'to1.test' }, { dns: { 'to1.test': { _fail: 'timeout' } } })).report;
  assert.match(all.headline, /^DNSSEC could not be determined: DNSKEY: TIMEOUT/);
  assert.equal(all.status, 'warn');
  assert.deepEqual(all.unavailable.map((u) => u.what), ['DNSKEY lookup', 'DS lookup']);
  const http = (await run('dnssec-checker', { domain: 'to2.test' }, { dns: { 'to2.test': { _fail: 'http500' } } })).report;
  assert.match(http.headline, /Resolver returned HTTP 500/);
  const dsOnly = (await run('dnssec-checker', { domain: 'to3.test' }, { dns: { 'to3.test': { DNSKEY: [CF_KSK], A: ['1.1.1.1'], _DS: { fail: 'timeout' } } } })).report;
  assert.match(dsOnly.headline, /^DNSSEC could not be determined: DS: TIMEOUT/);
  assert.ok(!titles(dsOnly).includes('Zone is signed but has no DS record at the parent'));
});

test('DNSSEC: an exhausted request budget is "could not be determined"', async () => {
  const { report } = await run('dnssec-checker', { domain: 'budget1.test' }, { dns: { 'budget1.test': { DNSKEY: [CF_KSK], DS: [CF_DS] } } }, { env: { SUBREQUEST_BUDGET: '1' } });
  assert.match(report.headline, /^DNSSEC could not be determined: DS: BUDGET /);
  assert.equal(report.status, 'warn');
});

test('DNSSEC: a GOST-only DS is "cannot verify", not broken', async () => {
  const dns = { 'gost1.test': { DNSKEY: [CF_KSK], DS: ['2371 13 3 aabbcc'], A: ['1.1.1.1'], _ad: true } };
  const { report } = await run('dnssec-validator', { domain: 'gost1.test' }, { dns });
  assert.match(report.headline, /^DS record present, but its digest type cannot be verified here\. 0 of 1/);
  assert.deepEqual(titles(report), ['DS digest type cannot be verified here', 'DS uses the GOST R 34.11-94 digest only']);
  assert.equal(report.status, 'warn');
  const row = report.sections[0].rows[0];
  assert.equal(row.match.text, 'Cannot compute');
});

test('DNSSEC: a wrong SHA-256 digest is still a critical mismatch', async () => {
  const dns = { 'mismatch1.test': { DNSKEY: [CF_KSK], DS: ['2371 13 2 00996839a6d808afe3eb4a795a0e6a7a39a76fc52ff228b22b76f6d63826f2b9'], A: ['1.1.1.1'], _ad: true } };
  const { report } = await run('dnssec-checker', { domain: 'mismatch1.test' }, { dns });
  assert.equal(report.headline, 'DS does not match any DNSKEY: DNSSEC is broken.');
  assert.equal(report.status, 'fail');
});

test('DNSSEC: status follows the findings (medium finding is warn, not fail)', async () => {
  // RFC 6605 section 6.1 example: example.net, algorithm 13, key tag 55648.
  const dns = { 'example.net': { DNSKEY: ['257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=='], DS: ['55648 13 2 b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17'], A: ['1.1.1.1'], _ad: false } };
  const { report } = await run('dnssec-checker', { domain: 'example.net' }, { dns });
  assert.equal(report.headline, 'DS matches DNSKEY, but resolvers did not confirm validation.');
  assert.deepEqual(report.findings.map((f) => f.severity), ['medium']);
  assert.equal(report.status, 'warn');
  assert.match(report.sections[1].title, /AD flag on the A answer/);
});

/* ---- SPF ---- */
test('SPF: a shared include in two branches is not a loop, and its lookups count for each branch', async () => {
  const dns = {
    'diamond.test': { TXT: ['v=spf1 include:x.diamond.test include:y.diamond.test -all'] },
    'x.diamond.test': { TXT: ['v=spf1 include:common.diamond.test -all'] },
    'y.diamond.test': { TXT: ['v=spf1 include:common.diamond.test -all'] },
    'common.diamond.test': { TXT: ['v=spf1 a mx -all'] },
  };
  const log = [];
  const { report } = await run('spf-checker', { domain: 'diamond.test' }, { dns, log });
  assert.equal(report.headline, 'SPF record found: 8 of 10 DNS lookups, ends with -all.');
  assert.deepEqual(titles(report), ['8 of 10 allowed DNS lookups used']);
  assert.equal(report.status, 'warn');
  assert.equal(log.filter((l) => /name=common\.diamond\.test&type=16/.test(l)).length, 1, 'the shared include is fetched once');
});

test('SPF: a real loop is still reported with its path', async () => {
  const dns = { 'loop1.test': { TXT: ['v=spf1 include:b.loop1.test -all'] }, 'b.loop1.test': { TXT: ['v=spf1 include:loop1.test -all'] } };
  const { report } = await run('spf-checker', { domain: 'loop1.test' }, { dns });
  const loop = report.findings.find((f) => f.title === 'SPF include loop');
  assert.equal(loop.evidence, 'loop1.test → b.loop1.test → loop1.test');
  assert.equal(report.status, 'fail');
});

test('SPF: macros are flagged and never queried literally', async () => {
  const dns = { 'macro1.test': { TXT: ['v=spf1 include:%{d2}.spf.macro1.test -all'] } };
  const log = [];
  const { report } = await run('spf-checker', { domain: 'macro1.test' }, { dns, log });
  assert.ok(!log.some((l) => l.includes('%25%7Bd2%7D') || l.includes('%{')), 'no DNS query contains the macro');
  assert.deepEqual(titles(report), ['Include target uses SPF macros: %{d2}.spf.macro1.test']);
  assert.equal(report.findings[0].severity, 'info');
  assert.equal(report.headline, 'SPF record found: 1 of 10 DNS lookups, ends with -all.');
});

test('SPF: a failed include lookup is "could not be checked", not "no SPF record"', async () => {
  const dns = { 'inc1.test': { TXT: ['v=spf1 include:down.inc1.test -all'] }, 'down.inc1.test': { _fail: 'timeout' } };
  const { report } = await run('spf-checker', { domain: 'inc1.test' }, { dns });
  assert.deepEqual(titles(report), ['Include could not be checked: down.inc1.test']);
  assert.equal(report.findings[0].severity, 'medium');
  assert.match(report.findings[0].evidence, /^down\.inc1\.test → TIMEOUT/);
  assert.deepEqual(report.unavailable.map((u) => u.what), ['SPF include down.inc1.test']);
  assert.equal(report.sections[0].rows.find((r) => r[0] === 'Void lookups (include and redirect targets only)')[1], 0);
  assert.equal(report.headline, 'SPF record found: at least 1 of 10 DNS lookups, ends with -all.');
});

test('SPF: a top-level DNS failure is reported as could not check', async () => {
  const { report } = await run('spf-checker', { domain: 'down2.test' }, { dns: { 'down2.test': { _fail: 'timeout' } } });
  assert.equal(report.status, 'warn');
  assert.match(report.headline, /^SPF could not be checked: DNS TIMEOUT/);
  assert.equal(report.unavailable[0].what, 'SPF record');
});

test('SPF: unknown modifiers are allowed; invalid ip4, ip6 and all arguments are errors', () => {
  assert.deepEqual(parseSpf('v=spf1 foo=bar exp=why.example.com -all').errors, []);
  assert.deepEqual(parseSpf('v=spf1 ip4:1.2.3.4/33 -all').errors, ['"ip4:1.2.3.4/33" has an invalid prefix length /33']);
  assert.deepEqual(parseSpf('v=spf1 ip6:zzz -all').errors, ['"ip6:zzz" is not a valid IPv6 address']);
  assert.deepEqual(parseSpf('v=spf1 ip4:2001:db8::1 -all').errors, ['"ip4:2001:db8::1" is not a valid IPv4 address']);
  assert.deepEqual(parseSpf('v=spf1 all:x').errors, ['"all" takes no argument: "all:x"']);
  assert.deepEqual(parseSpf('v=spf1 ip4:1.2.3.4/8/9 -all').errors, ['"ip4:1.2.3.4/8/9" is not a valid IPv4 address']);
  assert.deepEqual(parseSpf('v=spf1 ip6:2001:db8::/129 -all').errors, ['"ip6:2001:db8::/129" has an invalid prefix length /129']);
  assert.deepEqual(parseSpf('v=spf1 redirect=a.test redirect=b.test').errors, ['The "redirect" modifier appears more than once']);
  assert.deepEqual(parseSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:mail.example.com/24//64 -all').errors, []);
});

test('SPF: an unknown modifier does not raise a syntax error in the report', async () => {
  const { report } = await run('spf-checker', { domain: 'mod1.test' }, { dns: { 'mod1.test': { TXT: ['v=spf1 foo=bar -all'] } } });
  assert.deepEqual(report.findings, []);
  assert.equal(report.status, 'pass');
});

test('SPF: include depth truncation is disclosed and the count is a lower bound', async () => {
  const dns = { 'deep.test': { TXT: ['v=spf1 include:l1.deep.test -all'] } };
  for (let i = 1; i <= 8; i++) dns[`l${i}.deep.test`] = { TXT: [`v=spf1 include:l${i + 1}.deep.test -all`] };
  dns['l9.deep.test'] = { TXT: ['v=spf1 -all'] };
  const { report } = await run('spf-checker', { domain: 'deep.test' }, { dns });
  assert.ok(titles(report).includes('SPF include chain deeper than 6 levels was not followed'));
  assert.equal(report.headline, 'SPF record found: at least 7 of 10 DNS lookups, ends with -all.');
});

test('SPF: include targets are normalised (trailing dot, case)', async () => {
  const dns = { 'norm1.test': { TXT: ['v=spf1 include:UP1.Norm1.TEST. -all'] }, 'up1.norm1.test': { TXT: ['v=spf1 ip4:192.0.2.1 -all'] } };
  const { report } = await run('spf-checker', { domain: 'norm1.test' }, { dns });
  assert.deepEqual(report.findings, []);
});

test('SPF: redirect is ignored (and not counted) when "all" is present', async () => {
  const dns = { 'redir1.test': { TXT: ['v=spf1 redirect=other.redir1.test -all'] }, 'other.redir1.test': { TXT: ['v=spf1 +all'] } };
  const { report } = await run('spf-checker', { domain: 'redir1.test' }, { dns });
  assert.deepEqual(titles(report), ['redirect is ignored in redir1.test']);
  assert.equal(report.headline, 'SPF record found: 0 of 10 DNS lookups, ends with -all.');
});

/* ---- DKIM ---- */
const spki = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' });

test('DKIM: a truncated RSA key is an error, not a healthy 2048-bit key', async () => {
  const der = spki(2048);
  assert.equal(rsaKeyBits(der.toString('base64')), 2048);
  assert.equal(rsaKeyBits(der.subarray(0, der.length - 20).toString('base64')), null);
  assert.equal(rsaKeyBits(der.subarray(0, 100).toString('base64')), null);
  const cut = der.subarray(0, 255).toString('base64'); // what a 255-byte TXT string limit leaves
  const dns = { 'k1._domainkey.dk1.test': { TXT: [`v=DKIM1; k=rsa; p=${cut}`] } };
  const { report } = await run('dkim-checker', { domain: 'dk1.test', selector: 'k1' }, { dns });
  assert.deepEqual(titles(report), ['k1: p= is not a valid RSA public key']);
  assert.equal(report.findings[0].severity, 'high');
  assert.equal(report.status, 'fail');
});

test('DKIM: Ed25519 needs a 32-byte p, and an unknown key type is flagged', async () => {
  const raw = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  const dns = {
    'good._domainkey.dk2.test': { TXT: [`v=DKIM1; k=ed25519; p=${raw}`] },
    'bad._domainkey.dk2.test': { TXT: ['v=DKIM1; k=ed25519; p=AAAA'] },
    'odd._domainkey.dk2.test': { TXT: ['v=DKIM1; k=foo; p=AAAA'] },
  };
  const good = (await run('dkim-checker', { domain: 'dk2.test', selector: 'good' }, { dns })).report;
  assert.deepEqual(good.findings, []);
  assert.equal(good.sections[0].rows[0].bits, 256);
  const bad = (await run('dkim-checker', { domain: 'dk2.test', selector: 'bad' }, { dns })).report;
  assert.deepEqual(titles(bad), ['bad: p= is not a valid Ed25519 public key']);
  assert.equal(bad.sections[0].rows[0].bits, '-');
  const odd = (await run('dkim-checker', { domain: 'dk2.test', selector: 'odd' }, { dns })).report;
  assert.deepEqual(titles(odd), ['odd: unsupported key type k=foo']);
});

test('DKIM: a failed lookup is "could not check", not "no DKIM record"', async () => {
  const { report } = await run('dkim-checker', { domain: 'dk3.test', selector: 'sel' }, { dns: { 'sel._domainkey.dk3.test': { _fail: 'timeout' } } });
  assert.deepEqual(titles(report), ['DKIM lookup for sel._domainkey.dk3.test failed']);
  assert.equal(report.status, 'warn');
  assert.deepEqual(report.unavailable.map((u) => u.what), ['DKIM selector sel']);
});

test('DKIM: discovery reports how many selectors were really tried when the budget runs out', async () => {
  const { report } = await run('dkim-checker', { domain: 'dk4.test' }, { dns: { 'dk4.test': {} } }, { env: { SUBREQUEST_BUDGET: '5' } });
  assert.match(report.notes[0], /^3 of 24 common selector names were tried \(stopped early at the request limit\)/);
  assert.equal(report.status, 'warn');
  assert.ok(report.unavailable.some((u) => u.what === 'Remaining common selectors'));
});

test('DKIM: a selector typed with ._domainkey is not double-suffixed, and empty labels are refused', async () => {
  const log = [];
  await run('dkim-checker', { domain: 'dk5.test', selector: 'abc._domainkey' }, { dns: { 'abc._domainkey.dk5.test': { TXT: ['v=DKIM1; p='] } }, log });
  assert.ok(log.some((l) => l.includes('name=abc._domainkey.dk5.test&')));
  assert.ok(!log.some((l) => l.includes('_domainkey._domainkey')));
  await assert.rejects(run('dkim-checker', { domain: 'dk5.test', selector: 'a..b' }, { dns: {} }), { code: 'INVALID_INPUT' });
});

/* ---- DMARC ---- */
test('DMARC: a failed lookup is "could not check", not "no DMARC record"', async () => {
  const { report } = await run('dmarc-checker', { domain: 'dm1.test' }, { dns: { '_dmarc.dm1.test': { _fail: 'timeout' } } });
  assert.equal(report.status, 'warn');
  assert.match(report.headline, /^DMARC could not be checked: DNS TIMEOUT/);
  assert.deepEqual(titles(report), ['DMARC lookup failed']);
  const http = (await run('dmarc-checker', { domain: 'dm2.test' }, { dns: { '_dmarc.dm2.test': { _fail: 'http500' } } })).report;
  assert.match(http.headline, /HTTP 500/);
});

test('DMARC: an inherited record uses the effective subdomain policy sp', async () => {
  const dns = { '_dmarc.dm3.test': { TXT: ['v=DMARC1; p=none; sp=reject; rua=mailto:r@dm3.test'] } };
  const { report } = await run('dmarc-checker', { domain: 'mail.dm3.test' }, { dns });
  assert.equal(report.headline, 'DMARC policy sp=reject (inherited from dm3.test), aggregate reports enabled.');
  assert.ok(!titles(report).some((t) => /p=none/.test(t)));
  assert.equal(report.status, 'pass');
  const own = (await run('dmarc-checker', { domain: 'dm3.test' }, { dns })).report;
  assert.equal(own.headline, 'DMARC policy p=none, aggregate reports enabled.');
  assert.ok(titles(own).includes('Policy is p=none (monitoring only)'));
});

test('DMARC: a missing p with a valid rua is p=none monitoring (medium), lower-case v is refused, fo/ri/rf are validated', async () => {
  const dns = {
    '_dmarc.dm4.test': { TXT: ['v=DMARC1; rua=mailto:r@dm4.test'] },
    '_dmarc.dm5.test': { TXT: ['v=dmarc1; p=reject; rua=mailto:r@dm5.test; fo=9; ri=x; rf=zz'] },
  };
  const a = (await run('dmarc-checker', { domain: 'dm4.test' }, { dns })).report;
  assert.ok(a.findings.some((f) => f.title === 'Missing p= policy (treated as p=none)' && f.severity === 'medium'));
  const b = (await run('dmarc-checker', { domain: 'dm5.test' }, { dns })).report;
  assert.deepEqual(titles(b), ['v=DMARC1 must be written in upper case', 'Invalid fo=9', 'Invalid ri=x', 'Invalid rf=zz']);
});

/* ---- email-security ---- */
test('email-security: a null MX is recognised as "accepts no mail"', async () => {
  const dns = { 'nullmx.test': { MX: ['0 .'], TXT: ['v=spf1 -all'] }, '_dmarc.nullmx.test': { TXT: ['v=DMARC1; p=reject; rua=mailto:r@nullmx.test'] } };
  const { report } = await run('email-security-checker', { domain: 'nullmx.test' }, { dns });
  const mx = report.sections[0].rows[0];
  assert.equal(mx.state.text, 'Null MX (no mail accepted)');
  assert.ok(!titles(report).includes('No MTA-STS'));
  assert.ok(!titles(report).includes('DKIM not detected for common selectors'));
  assert.match(report.headline, /The domain publishes a null MX and accepts no mail\.$/);
});

test('email-security: failed lookups are "could not check", never "missing"', async () => {
  const { report } = await run('email-security-checker', { domain: 'allfail.test' }, { dns: { 'allfail.test': { _fail: 'timeout' }, '_dmarc.allfail.test': { _fail: 'timeout' } } });
  assert.match(report.headline, /^SPF could not be checked, DMARC could not be checked, DKIM /);
  assert.ok(!/missing/.test(report.headline.split('MTA-STS')[0]));
  assert.ok(titles(report).includes('SPF could not be checked'));
  assert.ok(titles(report).includes('DMARC could not be checked'));
  assert.ok(titles(report).includes('MX records could not be checked'));
  assert.ok(report.unavailable.some((u) => u.what === 'SPF record'));
  const states = report.sections[0].rows.map((r) => r.state.text);
  assert.deepEqual(states.slice(0, 3), ['Could not check', 'Could not check', 'Could not check']);
});
