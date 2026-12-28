import { defineConfig } from '@playwright/test';

const PORT = 8788;
// PW_BASE_URL runs the suite against an already deployed site (use only read-only tests; the API is rate limited).
const remote = process.env.PW_BASE_URL;

export default defineConfig({
  testDir: 'tests/e2e',
  timeout: 60000,
  expect: { timeout: 30000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0, // only third-party network flakiness justifies a retry
  reporter: process.env.CI ? [['list'], ['github']] : 'list',
  use: { baseURL: remote || `http://localhost:${PORT}`, browserName: 'chromium', trace: 'retain-on-failure' },
  webServer: remote ? undefined : {
    command: `npx wrangler pages dev public --port ${PORT}`,
    url: `http://localhost:${PORT}/`,
    reuseExistingServer: !process.env.CI,
    timeout: 120000,
  },
});
