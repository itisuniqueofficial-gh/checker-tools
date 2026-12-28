import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRecord, reverseName, queryDns, propagate, followCnameChain } from '../../src/services/dns-service.js';

const doh = (map) => async (url) => {
  const u = new URL(url);
  const key = `${u.hostname}|${u.searchParams.get('name')}|${u.searchParams.get('type')}`;
  const body = map[key] ?? map[`*|${u.searchParams.get('name')}|${u.searchParams.get('type')}`];
  if (body instanceof Error) throw body;
  if (!body) return Response.json({ Status: 3 });
  return Response.json(body);
};

test('record parsing', () => {
  assert.deepEqual(parseRecord('MX', '10 mail.example.com.'), { value: 'mail.example.com', priority: 10 });
  assert.equal(parseRecord('TXT', '"v=spf1 " "include:x"').value, 'v=spf1 include:x');
  assert.equal(parseRecord('SRV', '1 2 443 t.example.com.').port, 443);
  assert.equal(parseRecord('SOA', 'ns. host. 5 1 2 3 4').soa.serial, 5);
  assert.equal(parseRecord('CAA', '0 issue "x.org"').value, '0 issue "x.org"');
});

test('reverse names', () => {
  assert.equal(reverseName('1.2.3.4'), '4.3.2.1.in-addr.arpa');
  assert.ok(reverseName('::1').endsWith('.ip6.arpa'));
  assert.equal(reverseName('::1').split('.').length, 34);
});

test('statuses: NOERROR, NXDOMAIN, SERVFAIL, timeout', async () => {
  const f = doh({
    '*|a.test|1': { Status: 0, Answer: [{ name: 'a.test.', type: 1, TTL: 60, data: '1.2.3.4' }] },
    '*|nx.test|1': { Status: 3 }, '*|sf.test|1': { Status: 2 }, '*|rf.test|1': { Status: 5 },
    '*|to.test|1': Object.assign(new Error('timed out'), { name: 'TimeoutError' }),
  });
  const q = (name) => queryDns({ name, type: 'A', fetchFn: f, useCache: false });
  assert.equal((await q('a.test')).answers[0].value, '1.2.3.4');
  assert.equal((await q('nx.test')).status, 'NXDOMAIN');
  assert.equal((await q('sf.test')).status, 'SERVFAIL');
  assert.equal((await q('rf.test')).status, 'REFUSED');
  assert.equal((await q('to.test')).status, 'TIMEOUT');
  await assert.rejects(queryDns({ name: 'a.test', type: 'A', provider: 'nope', fetchFn: f }), { code: 'INVALID_PROVIDER' });
  await assert.rejects(queryDns({ name: 'a.test', type: 'ZZ', fetchFn: f }), { code: 'INVALID_TYPE' });
});

test('upstream HTTP errors and oversize bodies are reported, not thrown', async () => {
  const r1 = await queryDns({ name: 'a.test', type: 'A', fetchFn: async () => new Response('x', { status: 503 }), useCache: false });
  assert.equal(r1.status, 'ERROR');
  const big = new Response('x'.repeat(2 * 1024 * 1024), { headers: { 'content-type': 'application/json' } });
  const r2 = await queryDns({ name: 'a.test', type: 'A', fetchFn: async () => big, useCache: false });
  assert.equal(r2.status, 'ERROR');
});

test('propagation compares resolvers and flags differences / failures', async () => {
  const ans = (ip) => ({ Status: 0, Answer: [{ name: 'p.test.', type: 1, TTL: 5, data: ip }] });
  const f = async (url) => {
    const host = new URL(url).hostname;
    if (host === 'dns.google') return Response.json(ans('9.9.9.9'));
    if (host === 'doh.sb') throw new Error('network down');
    return Response.json(ans('1.1.1.1'));
  };
  const r = await propagate({ name: 'p.test', type: 'A', fetchFn: f });
  assert.equal(r.rows.find((x) => x.provider === 'google').comparison, 'differs');
  assert.equal(r.rows.find((x) => x.provider === 'dnssb').comparison, 'unavailable');
  assert.equal(r.summary.consistent, false);
  await assert.rejects(propagate({ name: 'p.test', type: 'SOA', fetchFn: f }), { code: 'INVALID_TYPE' });
});

test('CNAME chain follows hops and detects loops', async () => {
  const cn = (from, to) => ({ Status: 0, Answer: [{ name: `${from}.`, type: 5, TTL: 10, data: `${to}.` }] });
  const f = doh({ '*|a.test|5': cn('a.test', 'b.test'), '*|b.test|5': cn('b.test', 'c.test'), '*|c.test|5': { Status: 0 } });
  const r = await followCnameChain('a.test', { fetchFn: f, useCache: false });
  assert.deepEqual(r.chain.map((c) => c.target), ['b.test', 'c.test']);
  assert.equal(r.final, 'c.test');
  const loop = doh({ '*|x.test|5': cn('x.test', 'y.test'), '*|y.test|5': cn('y.test', 'x.test') });
  assert.equal((await followCnameChain('x.test', { fetchFn: loop, useCache: false })).loop, true);
});
