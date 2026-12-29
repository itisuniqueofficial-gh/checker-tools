import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyIp, normalizeHostname, normalizeDomain, validateHttpUrl, parseIPv6, cidrContains, ipVersion } from '../../src/core/validators.js';

test('IPv4 classification', () => {
  assert.equal(classifyIp('8.8.8.8').public, true);
  for (const ip of ['10.0.0.1', '172.16.5.5', '192.168.1.1', '127.0.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '198.18.0.1', '192.0.2.1']) {
    assert.equal(classifyIp(ip).public, false, ip);
  }
  assert.equal(classifyIp('172.32.0.1').public, true);
});

test('IPv6 classification', () => {
  assert.equal(classifyIp('2606:4700:4700::1111').public, true);
  for (const ip of ['::1', '::', 'fe80::1', 'fd00::1', 'ff02::1', '2001:db8::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::a00:1', '2002:7f00:1::', 'fec0::1']) {
    assert.equal(classifyIp(ip).public, false, ip);
  }
  assert.equal(classifyIp('::ffff:8.8.8.8').public, true);
});

test('IPv6 parser rejects malformed input', () => {
  for (const s of ['1::2::3', '12345::', 'g::1', '1:2:3:4:5:6:7', 'fe80::1%eth0', ':::']) assert.equal(parseIPv6(s), null, s);
  assert.equal(parseIPv6('[::1]').length, 16);
  assert.equal(ipVersion('1.2.3.4'), 4);
  assert.equal(ipVersion('01.2.3.999'), 0);
});

test('hostname normalisation', () => {
  assert.deepEqual(normalizeHostname(' Example.COM. '), { ok: true, value: 'example.com' });
  assert.equal(normalizeHostname('bücher.de').value, 'xn--bcher-kva.de');
  assert.equal(normalizeHostname('_dmarc.example.com').ok, true);
  for (const bad of ['', 'a b.com', 'http://x.com', 'x.com/path', 'user@x.com', 'x.com:80', '-a.com', 'a..com', '8.8.8.8', 'a.123']) {
    assert.equal(normalizeHostname(bad).ok, false, bad);
  }
  assert.equal(normalizeHostname('8.8.8.8', { allowIp: true }).ok, true);
  assert.equal(normalizeDomain('localhost').ok, false);
  assert.equal(normalizeHostname(`${'a'.repeat(64)}.com`).ok, false);
});

test('URL validation', () => {
  assert.equal(validateHttpUrl('https://example.com/a?b=1#x').ok, true);
  assert.equal(validateHttpUrl('https://example.com/#x').url.hash, '');
  for (const bad of ['example.com', 'ftp://example.com', 'file:///etc/passwd', 'javascript:alert(1)', 'http://user:pw@example.com', 'http://example.com:22', 'http://localhost', 'http://foo.local', 'http://127.1', 'http://2130706433', 'http://0x7f.0.0.1', 'http://[::1]', 'http://[::ffff:127.0.0.1]', 'http://169.254.169.254/latest', 'http://metadata.google.internal', 'http://intranet', 'https://exa mple.com']) {
    assert.equal(validateHttpUrl(bad).ok, false, bad);
  }
});

test('cidrContains', () => {
  assert.equal(cidrContains('8.8.8.0/24', '8.8.8.8'), true);
  assert.equal(cidrContains('8.8.8.0/24', '8.8.9.8'), false);
  assert.equal(cidrContains('2606:4700::/32', '2606:4700::1'), true);
  assert.equal(cidrContains('2606:4700::/32', '8.8.8.8'), false);
});

test('parseIPv4 refuses leading zeros (octal ambiguity)', async () => {
  const { parseIPv4 } = await import('../../src/core/validators.js');
  assert.equal(parseIPv4('01.1.1.1'), null);
  assert.equal(parseIPv4('10.0.0.010'), null);
  assert.deepEqual(parseIPv4('10.0.0.0'), [10, 0, 0, 0]);
});

test('an absent checkbox takes its default; an explicit empty or false value is off', async () => {
  const { validateField } = await import('../../src/core/field-validation.js');
  const f = { name: 'resolve', type: 'checkbox', default: true };
  assert.deepEqual([validateField(f, undefined).value, validateField(f, '').value, validateField(f, 'false').value, validateField(f, 'true').value], [true, false, false, true]);
  assert.equal(validateField({ name: 'x', type: 'checkbox' }, undefined).value, false);
});
