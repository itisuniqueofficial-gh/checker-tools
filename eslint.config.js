import js from '@eslint/js';
import globals from 'globals';

export default [
  { ignores: ['node_modules/**', 'public/assets/**', '.wrangler/**'] },
  js.configs.recommended,
  {
    languageOptions: { ecmaVersion: 2025, sourceType: 'module' },
    rules: {
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', caughtErrors: 'none' }],
      eqeqeq: ['error', 'always', { null: 'ignore' }],
      'no-var': 'error',
      'prefer-const': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
    },
  },
  // Browser code
  { files: ['src/components/**', 'src/tools/**', 'src/client-tools/**', 'src/core/api-client.js', 'src/core/dom.js'], languageOptions: { globals: globals.browser } },
  // Workers runtime (Pages Functions and shared services) and Web-standard globals
  { files: ['functions/**', 'src/services/**', 'src/core/**', 'src/server/**', 'src/engines/**', 'src/providers/**', 'src/catalog/**'], languageOptions: { globals: { ...globals.serviceworker, ...globals.browser } } },
  // Build + tests run in Node
  { files: ['scripts/**', 'tests/**', 'eslint.config.js', 'playwright.config.js'], languageOptions: { globals: { ...globals.node, fetch: 'readonly', Response: 'readonly', Request: 'readonly', AbortSignal: 'readonly' } } },
  // e2e tests pass callbacks to page.evaluate(), which run in the browser
  { files: ['tests/e2e/**'], languageOptions: { globals: { ...globals.node, ...globals.browser } } },
  // Pages Functions must stay free of Node built-ins.
  {
    files: ['functions/**', 'src/**'],
    rules: { 'no-restricted-imports': ['error', { patterns: [{ group: ['node:*', 'fs', 'path', 'child_process', 'net', 'http', 'https', 'crypto'], message: 'Use Web APIs: this code runs in Cloudflare Workers and browsers.' }] }] },
  },
];
