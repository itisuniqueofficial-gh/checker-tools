// Progressive enhancement for static pages: buttons with data-copy copy their text. They are rendered hidden and only
// shown once this module runs, so nobody sees a button that cannot work.
import { copyText } from './notifications.js';

for (const btn of document.querySelectorAll('button[data-copy]')) {
  btn.hidden = false;
  btn.addEventListener('click', () => copyText(btn.dataset.copy, 'Example copied'));
}
