// Fixed user-agent presets. Callers choose a key; arbitrary User-Agent strings are never accepted (no open proxy / UA spoofing surface).
export const USER_AGENTS = {
  default: { label: 'Checker Tools (default)', value: 'CheckerTools/1.0 (+https://checker.itisuniqueofficial.com/docs/)' },
  browser: { label: 'Desktop browser (Chrome)', value: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36' },
  mobile: { label: 'Mobile browser (Chrome on Android)', value: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36' },
  googlebot: { label: 'Googlebot (desktop)', value: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' },
  googlebotMobile: { label: 'Googlebot (smartphone)', value: 'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' },
  bingbot: { label: 'Bingbot', value: 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)' },
};
export const USER_AGENT_OPTIONS = Object.entries(USER_AGENTS).map(([value, { label }]) => ({ value, label }));
export const userAgentValue = (key) => (USER_AGENTS[key] || USER_AGENTS.default).value;
