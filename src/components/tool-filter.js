// Progressive enhancement for /tools/: filters the tool list as the user types. Without JavaScript the full list stays visible.
const input = document.getElementById('tool-filter');
if (input) {
  const items = [...document.querySelectorAll('.tool-grid li[data-search]')];
  const groups = [...document.querySelectorAll('[data-group]')];
  const status = document.getElementById('tool-filter-status');
  const empty = document.getElementById('tool-filter-empty');
  input.addEventListener('input', () => {
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    for (const li of items) {
      const match = !q || li.dataset.search.includes(q);
      li.hidden = !match;
      if (match) shown++;
    }
    for (const g of groups) g.hidden = ![...g.querySelectorAll('li[data-search]')].some((li) => !li.hidden);
    empty.hidden = shown > 0;
    status.textContent = q ? `${shown} of ${items.length} tools match.` : `Showing all ${items.length} tools.`;
  });
}
