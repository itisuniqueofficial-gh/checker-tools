// Registry of server-side checker handlers. Each category module exports { toolId: async (values, ctx) => report }.
// A tool is only published (page, menu, sitemap) when its handler exists here; the build fails otherwise.
import { websiteChecks } from './checks/website.js';
import { seoChecks } from './checks/seo.js';
import { securityChecks } from './checks/security.js';
import { networkChecks } from './checks/network.js';
import { crawlerChecks } from './checks/crawler.js';

export const HANDLERS = { ...websiteChecks, ...seoChecks, ...securityChecks, ...networkChecks, ...crawlerChecks };
