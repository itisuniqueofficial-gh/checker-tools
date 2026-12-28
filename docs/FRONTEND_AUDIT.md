# Frontend audit and redesign

Audit of the frontend as shipped before the redesign (commit `feb8892`), the root causes found, and what replaced them. Findings come from inspecting the generated HTML and CSS and from screenshots of every page type at 375, 768 and 1440 px.

## Root causes

| # | Finding | Evidence | Root cause | Fix |
|---|---|---|---|---|
| 1 | Table columns collapsed to a few characters ("Ty/pe", "Prio/rity", "cloudfla/re.com", "inter/medi/ate") | DNS TXT table at 1440 px, certificate chain at 768 px | `overflow-wrap: anywhere` on every cell makes each column's minimum width one character, so the auto table layout squeezes short columns. Table layout was also chosen by viewport width, not by the width available to the table | Short columns are `nowrap`, header cells never wrap, code cells have a minimum width, and wrapping is limited to code cells. Stacked versus table layout now uses a container query (`@container (min-width: 44rem)`) on the table wrapper |
| 2 | Header was a ragged two-row block, about 200 px tall, with an orphaned "IP & Network Tools" row | Home page at 1440 px | Five category groups were rendered inline as small uppercase labels above wrapping link lists | One 56 px header bar. A **Tools** disclosure button opens a grouped menu (overlay dropdown from 56 rem, in-flow panel on phones) |
| 3 | Mobile menu was an unstructured list of micro-labels in an uneven grid | Menu open at 375 px | No hierarchy, rows of different heights, pushed the page | One group per row, links in two columns, panel scrolls inside the viewport |
| 4 | Home cards left orphans (4 + 1) and large empty areas | Home page at 1440 px | Card grid minimum width produced 4 columns for 5 cards | 19 rem minimum gives 3 columns, so 5 cards become 3 + 2 |
| 5 | Typography varied by operating system | Rendered with the platform font | System font stack only; no consistent face | Self-hosted Inter variable font (49 KB, preloaded) with a metric-matched fallback so no layout shift |
| 6 | Technical values (serials, fingerprints, URLs) were in the body font | Certificate page | Only table cells were monospace | `kvList` accepts a `mono` flag; technical values use the monospace token |
| 7 | One 250-line stylesheet mixed tokens, components and breakpoints | `site.css` | No architecture; media queries scattered; hard-coded colours; two `!important` rules | Modular source (`src/styles/*.css`), tokens in `variables.css`, every `min-width` query in `responsive.css`, no `!important`, bundled to one hashed file |
| 8 | Alerts, notes and form errors were three separate components | `.note`, `.form-error`, `.state.error` | Components grown page by page | Single `.alert` component with `info`, `warning` and `danger` variants |
| 9 | Row labels in stacked tables inherited the monospace face | Mobile DNS results | `td::before` inherited from code cells | Labels set explicitly to the body face |
| 10 | Cells with mixed font sizes sat on different baselines | DNS table | `vertical-align: top` with mono and body text at different sizes | `vertical-align: baseline`; monospace size aligned to 0.875 rem |

## Architecture

```
src/styles/
  variables.css    design tokens (colour, type, space, layout, radius, z-index, motion)
  reset.css        box model and element defaults
  typography.css   @font-face (Inter + fallback), headings, .page-title, .prose, code
  layout.css       container, page, page-header, footer
  navigation.css   header, tools menu, breadcrumbs
  components.css   icons, buttons, badges, alerts, states, cards, toasts, skip link
  forms.css        inputs, selects, checkboxes, actions
  tables.css       .data-table (stacked or table, by container width)
  tools.css        tool panel, results, key/value lists, documentation, related tools
  utilities.css    [hidden], .sr-only, reduced-motion and forced-colors rules
  responsive.css   every viewport media query (sm 40, md 56, lg 72, xl 96 rem)
  main.css         entry point: @import in dependency order
```

`npm run build` inlines the imports into one file, `assets/<hash>/css/main.css`, so the browser makes a single stylesheet request. The font is served from the same hashed directory.

## Verification

See `tests/e2e/design-system.spec.js` (architecture, consistency, menus, overlap, long output, states) and the layout, axe, keyboard, tools and performance suites.
