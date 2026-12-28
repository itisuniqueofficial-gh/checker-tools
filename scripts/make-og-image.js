// One-off utility: renders public/og-image.png (1200x630) from the tool registry.
// Run manually with `node scripts/make-og-image.js` after changing tools; the PNG is committed.
import { chromium } from '@playwright/test';
import { TOOLS, CATEGORIES } from '../src/core/tools.js';
import { SITE } from '../src/core/constants.js';

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
const rows = CATEGORIES.map((c) => `<div class="row"><b>${esc(c.title)}</b><span>${TOOLS.filter((t) => t.category === c.id).map((t) => esc(t.short)).join(' · ')}</span></div>`).join('');
const html = `<html><body style="margin:0;width:1200px;height:630px;background:#f6f7f9;font-family:system-ui,sans-serif;color:#1a1d21">
<style>.row{display:flex;gap:24px;padding:9px 0;border-top:2px solid #d9dde3;font-size:25px}.row b{width:300px;flex:none;color:#4f5966}</style>
<div style="padding:44px 80px"><div style="width:56px;height:56px;border-radius:10px;background:#1d4ed8"></div>
<h1 style="font-size:64px;margin:16px 0 4px">${esc(SITE.name)}</h1>
<p style="font-size:30px;margin:0 0 24px;color:#4f5966">Live DNS, RDAP, HTTP, SSL and IP checks</p>${rows}</div></body></html>`;
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
await page.setContent(html);
await page.screenshot({ path: 'public/og-image.png' });
await browser.close();
console.log('wrote public/og-image.png');
