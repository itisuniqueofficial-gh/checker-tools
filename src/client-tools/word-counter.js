import { countStats } from '../engines/text-analysis.js';
import { kvSection, makeReport } from '../core/report.js';

export default function run({ text }) {
  const s = countStats(text);
  return makeReport({
    status: 'info', headline: `${s.words.toLocaleString('en-US')} words, ${s.characters.toLocaleString('en-US')} characters, about ${s.readingMinutes} min to read.`,
    sections: [kvSection('Counts', [['Words', s.words], ['Characters', s.characters], ['Characters (no spaces)', s.charactersNoSpaces], ['Sentences', s.sentences], ['Paragraphs', s.paragraphs], ['Lines', s.lines], ['Average word length', `${s.avgWordLength} characters`], ['Reading time (238 wpm)', `${s.readingMinutes} min`], ['Speaking time (150 wpm)', `${s.speakingMinutes} min`]])],
  });
}
