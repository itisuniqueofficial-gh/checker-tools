// Live check of every server-side tool against real services, using the example declared in the catalog. A tool passes only if
// it returns a well-formed report whose text matches its documented expectation: nothing is mocked here.
import test from 'node:test';
import assert from 'node:assert/strict';
import { TOOLS } from '../../src/catalog/index.js';
import { reportToText } from '../../src/core/report.js';
import { runCheck } from '../helpers/run-check.js';

const THIRD_PARTY = new Set(['subdomain-checker', 'reverse-ip-lookup', 'ip-geolocation', 'ip-reputation-checker', 'hsts-checker', 'asn-lookup']);

for (const tool of TOOLS.filter((t) => t.mode === 'server')) {
  test(`live: ${tool.id}`, { timeout: 60000 }, async () => {
    let last;
    // retries only for free third-party data sources, which may rate limit or time out
    for (let attempt = 0; attempt < (THIRD_PARTY.has(tool.id) ? 3 : 1); attempt++) {
      const { report, ctx } = await runCheck(tool.id, tool.example);
      last = { report, ctx };
      const text = reportToText(report);
      if (tool.expect.test(text) && !report.providers?.some?.((p) => p.status === 'rate limited')) break;
      await new Promise((r) => setTimeout(r, 2000));
    }
    const { report, ctx } = last;
    const text = reportToText(report);
    assert.ok(['pass', 'warn', 'fail', 'info'].includes(report.status), 'status');
    assert.ok(report.headline && report.headline.length > 10, 'headline');
    assert.ok(Array.isArray(report.findings) && Array.isArray(report.sections), 'shape');
    assert.match(text, tool.expect, `${tool.id} output should match ${tool.expect}`);
    assert.doesNotMatch(text, /undefined|NaN|\[object Object\]|null null/, 'no leaked placeholders');
    assert.ok(ctx.budget.used <= ctx.budget.limit, 'stayed within the subrequest budget');
    for (const f of report.findings) assert.ok(f.title && ['critical', 'high', 'medium', 'low', 'info'].includes(f.severity));
  });
}
