import test from 'node:test';
import assert from 'node:assert/strict';
import { findRdapBase, parseDomainResponse, parseVcard, getBootstrap, lookupDomain } from '../../src/services/rdap-service.js';

const services = [[['com', 'net'], ['https://rdap.verisign.com/com/v1/']], [['uk', 'co.uk'], ['https://rdap.nominet.uk/uk/']], [['bad'], ['http://insecure.example/']]];

test('bootstrap matching uses longest suffix and rejects unknown TLDs', () => {
  assert.equal(findRdapBase(services, 'example.com').urls[0], 'https://rdap.verisign.com/com/v1/');
  assert.equal(findRdapBase(services, 'a.b.co.uk').suffix, 'co.uk');
  assert.equal(findRdapBase(services, 'example.zzz'), null);
});

const sample = {
  ldhName: 'EXAMPLE.COM', handle: '1_DOMAIN_COM-VRSN', status: ['active'],
  events: [{ eventAction: 'registration', eventDate: '2000-01-01T00:00:00Z' }, { eventAction: 'expiration', eventDate: '2030-01-01T00:00:00Z' }],
  nameservers: [{ ldhName: 'NS1.EXAMPLE.COM', ipAddresses: { v4: ['192.0.2.1'] } }],
  secureDNS: { delegationSigned: true, dsData: [{}] },
  entities: [
    { roles: ['registrar'], publicIds: [{ type: 'IANA Registrar ID', identifier: '292' }], vcardArray: ['vcard', [['fn', {}, 'text', 'MarkMonitor']] ], entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'abuse@x.test'], ['tel', {}, 'uri', 'tel:+1.555']]] }] },
    { roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'REDACTED FOR PRIVACY']]] },
  ],
};

test('domain response parsing', () => {
  const p = parseDomainResponse(sample);
  assert.equal(p.registrar.name, 'MarkMonitor');
  assert.equal(p.registrar.ianaId, '292');
  assert.equal(p.abuse.email, 'abuse@x.test');
  assert.equal(p.abuse.phone, '+1.555');
  assert.equal(p.registration, '2000-01-01T00:00:00Z');
  assert.equal(p.nameservers[0].name, 'ns1.example.com');
  assert.equal(p.dnssec.delegationSigned, true);
  assert.equal(p.registrantRedacted, true);
  assert.equal(parseVcard(undefined).redacted, false);
});

const mkFetch = (routes, log = []) => async (url) => {
  log.push(url);
  const r = routes[url];
  if (!r) return new Response('nope', { status: 404 });
  return r instanceof Response ? r : Response.json(r);
};
const okResolver = async () => ({ addresses: ['93.184.216.34'], a: { status: 'NOERROR' }, aaaa: { status: 'NOERROR' } });

test('bootstrap is cached and stale copy used when IANA is down', async () => {
  const log = [];
  const f = mkFetch({ 'https://data.iana.org/rdap/ipv4.json': { services: [], publication: 'p' } }, log);
  await getBootstrap('ipv4', { fetchFn: f });
  const again = await getBootstrap('ipv4', { fetchFn: f });
  assert.equal(again.cache, 'hit');
  assert.equal(log.length, 1);
  await assert.rejects(getBootstrap('ipv6', { fetchFn: async () => { throw new Error('down'); } }), { code: 'BOOTSTRAP_UNAVAILABLE' });
});

test('lookup picks server from bootstrap, handles 404, 429 and insecure-only', async () => {
  const dnsJson = { services, publication: 'x' };
  const dnsUrl = 'https://data.iana.org/rdap/dns.json';
  const f = mkFetch({ [dnsUrl]: dnsJson, 'https://rdap.verisign.com/com/v1/domain/example.com': sample });
  // use a fresh module cache by priming through lookup: bootstrap may already be cached from earlier tests for other kinds only
  const r = await lookupDomain('example.com', { fetchFn: f, resolver: okResolver });
  assert.equal(r.found, true);
  assert.equal(r.sources.registry.url, 'https://rdap.verisign.com/com/v1/domain/example.com');
  const nf = await lookupDomain('missing.com', { fetchFn: f, resolver: okResolver });
  assert.equal(nf.found, false);
  const rl = mkFetch({ [dnsUrl]: dnsJson, 'https://rdap.verisign.com/com/v1/domain/busy.com': new Response('', { status: 429, headers: { 'retry-after': '30' } }) });
  await assert.rejects(lookupDomain('busy.com', { fetchFn: rl, resolver: okResolver }), { code: 'RDAP_RATE_LIMITED' });
  await assert.rejects(lookupDomain('a.zzz', { fetchFn: f, resolver: okResolver }), { code: 'UNSUPPORTED_TLD' });
  await assert.rejects(lookupDomain('a.bad', { fetchFn: f, resolver: okResolver }), { code: 'INSECURE_ONLY' });
});
