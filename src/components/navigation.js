// Tools menu: a disclosure button that shows or hides the menu panel.
// Click/Enter/Space toggle it, Escape closes it and returns focus, clicking outside or tabbing away closes it.
// Nothing depends on hover. Without JavaScript the panel is rendered open as a normal block.
export function initNavigation() {
  const header = document.querySelector('.site-header');
  const toggle = header?.querySelector('.menu-toggle');
  const panel = document.getElementById('tools-menu');
  if (!header || !toggle || !panel) return;

  const isOpen = () => toggle.getAttribute('aria-expanded') === 'true';
  const set = (open) => {
    toggle.setAttribute('aria-expanded', String(open));
    panel.classList.toggle('is-open', open);
  };

  toggle.addEventListener('click', () => set(!isOpen()));

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || !isOpen()) return;
    const hadFocus = header.contains(document.activeElement);
    set(false);
    if (hadFocus) toggle.focus();
  });

  document.addEventListener('click', (e) => {
    if (isOpen() && !header.contains(e.target)) set(false);
  });

  // Keyboard users leaving the header (Tab past the last link) close the menu.
  header.addEventListener('focusout', (e) => {
    if (isOpen() && e.relatedTarget && !header.contains(e.relatedTarget)) set(false);
  });
}

initNavigation();
