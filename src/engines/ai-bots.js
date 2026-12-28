// Known AI-related crawlers and the robots.txt product tokens their operators document. Purposes follow each operator's own
// documentation: "training" collects content for model training, "search" builds a search index that answers cite,
// "user" fetches a page because a person asked an assistant to. Tokens are matched case-insensitively.
export const AI_BOTS = [
  { product: 'GPTBot', operator: 'OpenAI', purpose: 'training', docs: 'https://platform.openai.com/docs/bots' },
  { product: 'OAI-SearchBot', operator: 'OpenAI', purpose: 'search', docs: 'https://platform.openai.com/docs/bots' },
  { product: 'ChatGPT-User', operator: 'OpenAI', purpose: 'user', docs: 'https://platform.openai.com/docs/bots' },
  { product: 'ClaudeBot', operator: 'Anthropic', purpose: 'training', docs: 'https://support.anthropic.com/en/articles/8896518' },
  { product: 'Claude-SearchBot', operator: 'Anthropic', purpose: 'search', docs: 'https://support.anthropic.com/en/articles/8896518' },
  { product: 'Claude-User', operator: 'Anthropic', purpose: 'user', docs: 'https://support.anthropic.com/en/articles/8896518' },
  { product: 'anthropic-ai', operator: 'Anthropic', purpose: 'training', docs: 'https://support.anthropic.com/en/articles/8896518', note: 'Older token, kept for compatibility.' },
  { product: 'PerplexityBot', operator: 'Perplexity', purpose: 'search', docs: 'https://docs.perplexity.ai/guides/bots' },
  { product: 'Perplexity-User', operator: 'Perplexity', purpose: 'user', docs: 'https://docs.perplexity.ai/guides/bots' },
  { product: 'Google-Extended', operator: 'Google', purpose: 'training', docs: 'https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers', note: 'A robots.txt token only (no separate crawler); controls use of content for Gemini training and grounding.' },
  { product: 'Applebot-Extended', operator: 'Apple', purpose: 'training', docs: 'https://support.apple.com/en-us/119829', note: 'A robots.txt token only; opts content out of Apple model training.' },
  { product: 'meta-externalagent', operator: 'Meta', purpose: 'training', docs: 'https://developers.facebook.com/docs/sharing/webmasters/web-crawlers' },
  { product: 'Amazonbot', operator: 'Amazon', purpose: 'search', docs: 'https://developer.amazon.com/amazonbot' },
  { product: 'CCBot', operator: 'Common Crawl', purpose: 'training', docs: 'https://commoncrawl.org/ccbot', note: 'Open dataset used by many model builders.' },
  { product: 'Bytespider', operator: 'ByteDance', purpose: 'training', docs: 'https://www.bytedance.com' },
  { product: 'cohere-ai', operator: 'Cohere', purpose: 'training', docs: 'https://cohere.com' },
  { product: 'Diffbot', operator: 'Diffbot', purpose: 'training', docs: 'https://docs.diffbot.com/docs/getting-started-with-diffbot' },
  { product: 'DuckAssistBot', operator: 'DuckDuckGo', purpose: 'user', docs: 'https://duckduckgo.com/duckduckgo-help-pages/results/duckassistbot' },
  { product: 'MistralAI-User', operator: 'Mistral', purpose: 'user', docs: 'https://docs.mistral.ai' },
];
export const PURPOSE_LABEL = { training: 'Model training', search: 'AI search index', user: 'User-requested fetch' };

/** Tokens that look like AI bots but are not valid robots.txt product tokens (common mistakes). */
export const COMMON_TOKEN_MISTAKES = { 'gpt-bot': 'GPTBot', chatgpt: 'ChatGPT-User or GPTBot', 'openai-bot': 'GPTBot', claude: 'ClaudeBot', 'claude-bot': 'ClaudeBot', 'google-extended-bot': 'Google-Extended', perplexity: 'PerplexityBot' };

/** Parse Content-Signal lines (https://contentsignals.org) from groups: returns [{ agents, signals }]. */
export function contentSignals(parsed) {
  const out = [];
  for (const g of parsed.groups) for (const o of g.other) if (o.key === 'content-signal') {
    const signals = {};
    for (const part of o.value.split(',')) { const [k, v] = part.split('=').map((s) => s.trim().toLowerCase()); if (k) signals[k] = v; }
    out.push({ agents: g.agents, signals, line: o.line });
  }
  return out;
}
