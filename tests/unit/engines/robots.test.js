import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRobots, isAllowed, groupFor } from '../../../src/engines/robots.js';
import { contentSignals } from '../../../src/engines/ai-bots.js';

const file = `# comment
User-agent: *
Disallow: /private
Allow: /private/public$
Disallow: /*.pdf$

User-agent: Googlebot
User-agent: Bingbot
Disallow: /nogoogle/

User-agent: GPTBot
Disallow: /

Sitemap: https://example.test/sitemap.xml
Content-Signal: ai-train=no
Noindex: /x
Bogus line`;

test('groups, sitemaps and issues are parsed', () => {
  const p = parseRobots(file);
  assert.deepEqual(p.groups.map((g) => g.agents), [['*'], ['googlebot', 'bingbot'], ['gptbot']]);
  assert.equal(p.sitemaps[0].url, 'https://example.test/sitemap.xml');
  const problems = p.issues.map((i) => i.problem).join('|');
  assert.match(problems, /not supported by Google/);
  assert.match(problems, /not a "directive: value" pair/);
  assert.equal(contentSignals(p)[0].signals['ai-train'], 'no');
});

test('most specific group wins, longest rule wins, allow wins ties', () => {
  const p = parseRobots(file);
  assert.equal(groupFor(p, 'googlebot-image').agent, 'googlebot');
  assert.equal(isAllowed(p, 'googlebot', '/private/x').allowed, true, 'googlebot group has no /private rule');
  assert.equal(isAllowed(p, 'googlebot', '/nogoogle/a').allowed, false);
  assert.equal(isAllowed(p, 'otherbot', '/private/x').allowed, false);
  assert.equal(isAllowed(p, 'otherbot', '/private/public').allowed, true);
  assert.equal(isAllowed(p, 'otherbot', '/private/public/more').allowed, false, '$ anchors the end');
  assert.equal(isAllowed(p, 'otherbot', '/files/a.pdf').allowed, false);
  assert.equal(isAllowed(p, 'otherbot', '/files/a.pdf?x=1').allowed, true, '$ does not match when a query follows');
  assert.equal(isAllowed(p, 'gptbot', '/anything').allowed, false);
  assert.equal(isAllowed(parseRobots(''), 'gptbot', '/').allowed, true);
  assert.equal(isAllowed(parseRobots('User-agent: *\nDisallow:'), 'x', '/a').allowed, true, 'empty Disallow allows everything');
});

test('rules before any user-agent are reported and ignored', () => {
  const p = parseRobots('Disallow: /a\nUser-agent: *\nDisallow: /b');
  assert.equal(p.issues.length, 1);
  assert.equal(isAllowed(p, 'x', '/a').allowed, true);
  assert.equal(isAllowed(p, 'x', '/b').allowed, false);
});
