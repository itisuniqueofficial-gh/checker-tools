// Text statistics shared by the keyword density tool (server) and the word counter (browser).
const STOP = new Set(('a about above after again against all am an and any are as at be because been before being below between both but by can could did do does doing down during each few for from further had has have having he her here hers him his how i if in into is it its just me more most my no nor not of off on once only or other our out over own same she should so some such than that the their them then there these they this those through to too under until up very was we were what when where which while who whom why will with you your yours').split(' '));

export const WORD_RE = /[\p{L}\p{N}]+(?:['’-][\p{L}\p{N}]+)*/gu;

export function tokenize(text) {
  return (text.toLowerCase().match(WORD_RE) || []);
}

export function countStats(text) {
  const words = text.match(WORD_RE) || [];
  const sentences = (text.match(/[^.!?…]+[.!?…]+(\s|$)|[^.!?…]+$/g) || []).filter((s) => /[\p{L}\p{N}]/u.test(s));
  const paragraphs = text.split(/\n\s*\n/).filter((p) => p.trim());
  const chars = [...text].length;
  return {
    words: words.length,
    characters: chars,
    charactersNoSpaces: [...text.replace(/\s/g, '')].length,
    sentences: sentences.length,
    paragraphs: paragraphs.length,
    lines: text ? text.split(/\r\n|\r|\n/).length : 0,
    readingMinutes: Math.max(words.length ? 1 : 0, Math.round(words.length / 238)),
    speakingMinutes: Math.max(words.length ? 1 : 0, Math.round(words.length / 150)),
    avgWordLength: words.length ? Number((words.reduce((a, w) => a + w.length, 0) / words.length).toFixed(1)) : 0,
  };
}

/** Frequency of 1–3 word phrases. Density = occurrences of the phrase / total words, as a percentage. */
export function keywordDensity(text, { sizes = [1, 2, 3], top = 15, minCount = 2, excludeStopWords = true } = {}) {
  const tokens = tokenize(text);
  const total = tokens.length;
  const out = {};
  for (const size of sizes) {
    const counts = new Map();
    for (let i = 0; i + size <= total; i++) {
      const gram = tokens.slice(i, i + size);
      if (excludeStopWords && (STOP.has(gram[0]) || STOP.has(gram[size - 1]))) continue;
      if (size === 1 && gram[0].length < 2) continue;
      if (/^\d+$/.test(gram.join(''))) continue;
      const key = gram.join(' ');
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    out[size] = [...counts.entries()].filter(([, c]) => c >= (size === 1 ? Math.min(minCount, 2) : minCount)).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, top)
      .map(([phrase, count]) => ({ phrase, count, density: total ? Number(((count * size) / total * 100).toFixed(2)) : 0 }));
  }
  return { totalWords: total, byLength: out };
}
