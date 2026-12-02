# Kubeify design system: the survey sheet

Kubeify is where people check on and change production running on servers they own. This file is the design authority for the dashboard: the direction, the tokens in `web/src/styles/tokens.css`, the shell, and the component kit in `web/src/components/ui/`. When this file and the tokens disagree, the tokens win; fix this file.

## Direction

**Kubeify reads like a precise topographic survey of ground you own.** A survey sheet is a document people trust with real decisions: it is calm, dense without being cluttered, set in type built for legibility at small sizes, and it uses a small, strict set of symbols whose shapes mean the same thing everywhere. Surveyors print revisions in a single overprint colour so a reader sees at once what changed. That is the dashboard's job too: show what is running, what changed, and what is about to change.

The world lends four things and nothing else: **type, palette, density, and one signature move**. Navigation, controls and layout stay the ones people already know from tools of this kind.

- **Ground.** Cool map paper (`#f5f6f1`) for every page, never cream. The rail behind navigation is a woodland tint (`#dae4d3`), the colour maps use for vegetation. Dark is the same survey read at night: green-black relief ground (`#111613`) with a darker woodland rail, not an inversion of light.
- **Ink.** Green-black (`#18201c`), never pure black. Secondary text is the same ink, lighter.
- **The overprint.** One accent, a revision plum (`#8a2a7f`; a dusty orchid `#d6a2cc` at night). It marks exactly four things: what you can do (the primary button), where you are (the current section, the selected tab), where focus is, and change in progress (a deploy rolling out, a request waiting for approval). It never decorates.
- **Type.** Atkinson Hyperlegible Next and Atkinson Hyperlegible Mono, a matched pair designed so `0/O`, `1/l/I` and `rn/m` never blur. That is a functional choice for an ops tool: people read IDs, ports, digests and join tokens off this screen and type them elsewhere.
- **Density.** Survey-sheet dense: 14px body, 40px table rows, hairline structure. Whitespace separates groups, not every item.
- **Signature move: survey symbology.** Every state is a shape-coded symbol beside a plain-language label, identical in tables, the rail, notices, toasts, the Activity feed, deploy stages and page headers. Shape carries the meaning, so colour is never the only signal (WCAG 1.4.1).
- **Supporting details.** The contour mark (two survey rings around a summit) and contour linework in empty states and sign-in, drawn as exact geometry in a decorative-only contour colour. Usage meters drawn as hypsometric bands: the track is tinted in steps at the warning and critical thresholds, like elevation tints. The Activity feed is a traverse: each entry is a station joined to the next by a hairline. The current section in the rail is cut from the same paper as the page it opens, so the tab and the sheet are one piece.

### Why this is not generic

The Phase 0 look was a neutral grotesk on grey, a cobalt accent and an icon rail: the default of every Vercel, Linear and shadcn-derived dashboard. This direction changes every one of those axes at once and ties each change to the job: a typeface chosen for disambiguation instead of fashion, a green-tinted ground and woodland rail instead of grey, a plum overprint instead of blue or violet, text-only navigation with a you-are-here marker instead of an icon column, and a symbol system where shape, not colour alone, carries state. Cover the logo and it still reads as Kubeify.

### References, in words

Swiss and Ordnance Survey topographic sheets (contours, legend discipline, small legible lettering); USGS photo-revised quadrangles (changes printed in one purple overprint); the Braille Institute's legibility research behind Atkinson Hyperlegible; surveyors' traverse notes (stations joined by lines). None of these is drawn literally on a working screen; they lend type, palette, density and the symbol system.

### Do

- One primary button per view, for the action the view exists for. Everything else is secondary or ghost.
- Status is always a `Status` (symbol + plain label, optional detail: "Running, 3 of 3 healthy").
- IDs, ports, digests, commands, timestamps and paths in mono, with `translate="no"`; anything people copy gets `Copyable`.
- Hairlines (`--color-border`) separate; `--color-border-strong` marks control edges that must be seen (3:1).
- Show honest emptiness: say what the section is for and offer one primary action; if its API doesn't exist yet, show the action disabled with the reason beside it.
- Title Case for headings and buttons; specific button labels ("Approve and Deploy", "Add Domain", never "Continue").

### Don't

- Don't use the accent for decoration, illustration, charts or emphasis in prose.
- Don't use colour alone for state, and don't invent new status colours or badge pills.
- Don't use cards as page structure; sections are separated by hairlines. Bordered panels are reserved for things that are one object: an approval, a diff, a log, a terminal, a notice.
- Don't use eyebrows or kickers above headings, gradient text, glass/blur, coloured side stripes, or offset shadows.
- Don't use mono as a "technical" costume for prose or labels.
- Don't add a second accent, a display face, or fluid type.
- Don't imitate a terminal, instrument panel or ledger in the chrome. The terminal frame hosts a real terminal; nothing else looks like one.
- Never reference or resemble Coolify (D14).

## Color

Every colour token is defined once with `light-dark(light, dark)` and resolved by `color-scheme`, which `[data-color-scheme]` on `<html>` sets (`light`, `dark`, or `system` → `light dark`).

| Token | Light | Dark | Use |
|---|---|---|---|
| `--color-rail` / `-hover` | `#dae4d3` / `#ccd9c4` | `#17241c` / `#203127` | Woodland rail behind navigation, auth collar |
| `--color-bg` | `#f5f6f1` | `#111613` | Map paper: every page, header, current nav tab |
| `--color-bg-sunken` | `#eceee7` | `#0c100e` | Wells: logs, terminal, diffs, segmented track |
| `--color-surface` | `#fdfdfb` | `#19201c` | Inputs, popups, dialogs, approval cards |
| `--color-fill-hover` / `-active` | `#e8ebe3` / `#dde2d8` | `#212a25` / `#29332d` | Hover and pressed fills |
| `--color-border` | `#d8ddd3` | `#29322c` | Hairlines (decorative separation) |
| `--color-border-strong` | `#737d75` | `#6c776f` | Control edges that must be seen (≥3:1) |
| `--color-contour` | `#cdb9a3` | `#47392c` | Contour linework only; never meaning |
| `--color-text` | `#18201c` | `#e3e8e2` | Ink |
| `--color-text-muted` | `#4f5953` | `#9da79f` | Secondary text, hints, placeholders |
| `--color-accent` / `-hover` | `#8a2a7f` / `#74226a` | `#d6a2cc` / `#e3bcda` | The overprint: primary action, location, focus, change in progress |
| `--color-accent-text` | `#ffffff` | `#1d0f1b` | Label on a primary button |
| `--color-accent-subtle` / `-ink` | `#f2e3ee` / `#6e1f66` | `#30222d` / `#efd0e8` | Highlighted command or option, current log match, reference tokens |
| `--color-success` / `warning` / `danger` / `idle` | `#2c7a3c` / `#8f5600` / `#bb341e` / `#6f7973` | `#5fc27a` / `#e2ab48` / `#ff7d61` / `#87918a` | Symbols, their labels, log levels, error text |
| `--color-*-subtle` (success, warning, danger) | `#e2eedf` / `#f5ead6` / `#f7e4df` | `#16291c` / `#2e2410` / `#361b15` | Diff lines, tinted notices, meter bands |
| `--color-danger-hover` / `-text` | `#9c2b18` / `#ffffff` | `#ff9a84` / `#1f0905` | Destructive button |

### Contrast (WCAG 2.2 AA)

Run `pnpm check:contrast` in `web/` after changing any colour; it parses `tokens.css` and fails below the minimum (4.5:1 for text, 3:1 for control edges, focus and symbols). All 90 pairs pass. `pnpm check:contrast --markdown` prints this table:

| Theme | Pair | Use | Colors | Ratio | Min | Pass |
|---|---|---|---|---|---|---|
| light | `color-text on color-bg` | body text on the sheet | #18201c / #f5f6f1 | 15.32 | 4.5 | yes |
| light | `color-text on color-rail` | nav text on the rail | #18201c / #dae4d3 | 12.69 | 4.5 | yes |
| light | `color-text on color-rail-hover` | nav text on rail hover | #18201c / #ccd9c4 | 11.32 | 4.5 | yes |
| light | `color-text on color-bg-sunken` | log and code text in wells | #18201c / #eceee7 | 14.22 | 4.5 | yes |
| light | `color-text on color-surface` | text in dialogs, popups and inputs | #18201c / #fdfdfb | 16.34 | 4.5 | yes |
| light | `color-text on color-fill-hover` | text on hover fill | #18201c / #e8ebe3 | 13.80 | 4.5 | yes |
| light | `color-text on color-fill-active` | text on pressed fill | #18201c / #dde2d8 | 12.63 | 4.5 | yes |
| light | `color-text on color-success-subtle` | added line in a diff | #18201c / #e2eedf | 13.89 | 4.5 | yes |
| light | `color-text on color-danger-subtle` | removed line in a diff, danger notice | #18201c / #f7e4df | 13.56 | 4.5 | yes |
| light | `color-text on color-warning-subtle` | warning notice text | #18201c / #f5ead6 | 13.96 | 4.5 | yes |
| light | `color-text-muted on color-bg` | secondary text on the sheet | #4f5953 / #f5f6f1 | 6.70 | 4.5 | yes |
| light | `color-text-muted on color-rail` | secondary text on the rail | #4f5953 / #dae4d3 | 5.55 | 4.5 | yes |
| light | `color-text-muted on color-bg-sunken` | line numbers and timestamps in wells | #4f5953 / #eceee7 | 6.22 | 4.5 | yes |
| light | `color-text-muted on color-surface` | secondary text in popups | #4f5953 / #fdfdfb | 7.14 | 4.5 | yes |
| light | `color-text-muted on color-fill-hover` | secondary text on hover fill | #4f5953 / #e8ebe3 | 6.04 | 4.5 | yes |
| light | `color-text-muted on color-success-subtle` | diff gutter on added line | #4f5953 / #e2eedf | 6.07 | 4.5 | yes |
| light | `color-text-muted on color-danger-subtle` | diff gutter on removed line | #4f5953 / #f7e4df | 5.93 | 4.5 | yes |
| light | `color-accent-text on color-accent` | primary button label | #ffffff / #8a2a7f | 7.73 | 4.5 | yes |
| light | `color-accent-text on color-accent-hover` | primary button label, hover | #ffffff / #74226a | 9.64 | 4.5 | yes |
| light | `color-accent-ink on color-accent-subtle` | highlighted command, selected row | #6e1f66 / #f2e3ee | 8.29 | 4.5 | yes |
| light | `color-accent on color-bg` | links and current nav item on the sheet | #8a2a7f / #f5f6f1 | 7.11 | 4.5 | yes |
| light | `color-accent on color-surface` | links in popups | #8a2a7f / #fdfdfb | 7.59 | 4.5 | yes |
| light | `color-accent on color-rail` | focus ring and progress symbol on the rail | #8a2a7f / #dae4d3 | 5.89 | 3 | yes |
| light | `color-accent on color-bg-sunken` | focus ring in wells | #8a2a7f / #eceee7 | 6.60 | 3 | yes |
| light | `color-danger-text on color-danger` | destructive button label | #ffffff / #bb341e | 5.80 | 4.5 | yes |
| light | `color-danger-text on color-danger-hover` | destructive button label, hover | #ffffff / #9c2b18 | 7.57 | 4.5 | yes |
| light | `color-border-strong on color-bg` | control edge on the sheet | #737d75 / #f5f6f1 | 3.93 | 3 | yes |
| light | `color-border-strong on color-surface` | control edge in popups | #737d75 / #fdfdfb | 4.19 | 3 | yes |
| light | `color-border-strong on color-bg-sunken` | selected segment edge on a well | #737d75 / #eceee7 | 3.65 | 3 | yes |
| light | `color-border-strong on color-rail` | control edge on the rail | #737d75 / #dae4d3 | 3.26 | 3 | yes |
| light | `color-success on color-bg` | symbol: healthy | #2c7a3c / #f5f6f1 | 4.89 | 3 | yes |
| light | `color-warning on color-bg` | symbol: degraded | #8f5600 / #f5f6f1 | 5.53 | 3 | yes |
| light | `color-danger on color-bg` | symbol: failing | #bb341e / #f5f6f1 | 5.34 | 3 | yes |
| light | `color-idle on color-bg` | symbol: idle | #6f7973 / #f5f6f1 | 4.15 | 3 | yes |
| light | `color-success on color-rail` | symbol on the rail: healthy | #2c7a3c / #dae4d3 | 4.05 | 3 | yes |
| light | `color-warning on color-rail` | symbol on the rail: degraded | #8f5600 / #dae4d3 | 4.58 | 3 | yes |
| light | `color-danger on color-rail` | symbol on the rail: failing | #bb341e / #dae4d3 | 4.42 | 3 | yes |
| light | `color-idle on color-rail` | symbol on the rail: idle | #6f7973 / #dae4d3 | 3.44 | 3 | yes |
| light | `color-success on color-surface` | symbol in popups: healthy | #2c7a3c / #fdfdfb | 5.21 | 3 | yes |
| light | `color-danger on color-surface` | symbol in popups: failing | #bb341e / #fdfdfb | 5.69 | 3 | yes |
| light | `color-danger on color-bg` | error text on the sheet | #bb341e / #f5f6f1 | 5.34 | 4.5 | yes |
| light | `color-danger on color-surface` | error text in dialogs | #bb341e / #fdfdfb | 5.69 | 4.5 | yes |
| light | `color-danger on color-bg-sunken` | error log line | #bb341e / #eceee7 | 4.95 | 4.5 | yes |
| light | `color-warning on color-bg-sunken` | warning log line | #8f5600 / #eceee7 | 5.13 | 4.5 | yes |
| light | `color-success on color-bg` | added count in a diff summary | #2c7a3c / #f5f6f1 | 4.89 | 4.5 | yes |
| dark | `color-text on color-bg` | body text on the sheet | #e3e8e2 / #111613 | 14.73 | 4.5 | yes |
| dark | `color-text on color-rail` | nav text on the rail | #e3e8e2 / #17241c | 12.95 | 4.5 | yes |
| dark | `color-text on color-rail-hover` | nav text on rail hover | #e3e8e2 / #203127 | 11.05 | 4.5 | yes |
| dark | `color-text on color-bg-sunken` | log and code text in wells | #e3e8e2 / #0c100e | 15.42 | 4.5 | yes |
| dark | `color-text on color-surface` | text in dialogs, popups and inputs | #e3e8e2 / #19201c | 13.37 | 4.5 | yes |
| dark | `color-text on color-fill-hover` | text on hover fill | #e3e8e2 / #212a25 | 11.88 | 4.5 | yes |
| dark | `color-text on color-fill-active` | text on pressed fill | #e3e8e2 / #29332d | 10.53 | 4.5 | yes |
| dark | `color-text on color-success-subtle` | added line in a diff | #e3e8e2 / #16291c | 12.36 | 4.5 | yes |
| dark | `color-text on color-danger-subtle` | removed line in a diff, danger notice | #e3e8e2 / #361b15 | 12.77 | 4.5 | yes |
| dark | `color-text on color-warning-subtle` | warning notice text | #e3e8e2 / #2e2410 | 12.29 | 4.5 | yes |
| dark | `color-text-muted on color-bg` | secondary text on the sheet | #9da79f / #111613 | 7.37 | 4.5 | yes |
| dark | `color-text-muted on color-rail` | secondary text on the rail | #9da79f / #17241c | 6.48 | 4.5 | yes |
| dark | `color-text-muted on color-bg-sunken` | line numbers and timestamps in wells | #9da79f / #0c100e | 7.72 | 4.5 | yes |
| dark | `color-text-muted on color-surface` | secondary text in popups | #9da79f / #19201c | 6.69 | 4.5 | yes |
| dark | `color-text-muted on color-fill-hover` | secondary text on hover fill | #9da79f / #212a25 | 5.95 | 4.5 | yes |
| dark | `color-text-muted on color-success-subtle` | diff gutter on added line | #9da79f / #16291c | 6.19 | 4.5 | yes |
| dark | `color-text-muted on color-danger-subtle` | diff gutter on removed line | #9da79f / #361b15 | 6.39 | 4.5 | yes |
| dark | `color-accent-text on color-accent` | primary button label | #1d0f1b / #d6a2cc | 8.71 | 4.5 | yes |
| dark | `color-accent-text on color-accent-hover` | primary button label, hover | #1d0f1b / #e3bcda | 10.97 | 4.5 | yes |
| dark | `color-accent-ink on color-accent-subtle` | highlighted command, selected row | #efd0e8 / #30222d | 10.67 | 4.5 | yes |
| dark | `color-accent on color-bg` | links and current nav item on the sheet | #d6a2cc / #111613 | 8.62 | 4.5 | yes |
| dark | `color-accent on color-surface` | links in popups | #d6a2cc / #19201c | 7.83 | 4.5 | yes |
| dark | `color-accent on color-rail` | focus ring and progress symbol on the rail | #d6a2cc / #17241c | 7.58 | 3 | yes |
| dark | `color-accent on color-bg-sunken` | focus ring in wells | #d6a2cc / #0c100e | 9.03 | 3 | yes |
| dark | `color-danger-text on color-danger` | destructive button label | #1f0905 / #ff7d61 | 7.60 | 4.5 | yes |
| dark | `color-danger-text on color-danger-hover` | destructive button label, hover | #1f0905 / #ff9a84 | 9.28 | 4.5 | yes |
| dark | `color-border-strong on color-bg` | control edge on the sheet | #6c776f / #111613 | 3.92 | 3 | yes |
| dark | `color-border-strong on color-surface` | control edge in popups | #6c776f / #19201c | 3.56 | 3 | yes |
| dark | `color-border-strong on color-bg-sunken` | selected segment edge on a well | #6c776f / #0c100e | 4.11 | 3 | yes |
| dark | `color-border-strong on color-rail` | control edge on the rail | #6c776f / #17241c | 3.45 | 3 | yes |
| dark | `color-success on color-bg` | symbol: healthy | #5fc27a / #111613 | 8.26 | 3 | yes |
| dark | `color-warning on color-bg` | symbol: degraded | #e2ab48 / #111613 | 8.84 | 3 | yes |
| dark | `color-danger on color-bg` | symbol: failing | #ff7d61 / #111613 | 7.28 | 3 | yes |
| dark | `color-idle on color-bg` | symbol: idle | #87918a / #111613 | 5.62 | 3 | yes |
| dark | `color-success on color-rail` | symbol on the rail: healthy | #5fc27a / #17241c | 7.26 | 3 | yes |
| dark | `color-warning on color-rail` | symbol on the rail: degraded | #e2ab48 / #17241c | 7.78 | 3 | yes |
| dark | `color-danger on color-rail` | symbol on the rail: failing | #ff7d61 / #17241c | 6.40 | 3 | yes |
| dark | `color-idle on color-rail` | symbol on the rail: idle | #87918a / #17241c | 4.94 | 3 | yes |
| dark | `color-success on color-surface` | symbol in popups: healthy | #5fc27a / #19201c | 7.50 | 3 | yes |
| dark | `color-danger on color-surface` | symbol in popups: failing | #ff7d61 / #19201c | 6.61 | 3 | yes |
| dark | `color-danger on color-bg` | error text on the sheet | #ff7d61 / #111613 | 7.28 | 4.5 | yes |
| dark | `color-danger on color-surface` | error text in dialogs | #ff7d61 / #19201c | 6.61 | 4.5 | yes |
| dark | `color-danger on color-bg-sunken` | error log line | #ff7d61 / #0c100e | 7.63 | 4.5 | yes |
| dark | `color-warning on color-bg-sunken` | warning log line | #e2ab48 / #0c100e | 9.26 | 4.5 | yes |
| dark | `color-success on color-bg` | added count in a diff summary | #5fc27a / #111613 | 8.26 | 4.5 | yes |

The Playwright suite also runs axe (including `color-contrast`, against painted colours) on every section, the open palette, the open mobile navigation, the destructive-confirm dialog, the design kit and all six screen mocks, in both themes.

## Type

Two faces from one superfamily, self-hosted from Fontsource (SIL OFL 1.1, redistributable) through `next/font/local`:

- **Atkinson Hyperlegible Next** (`@fontsource-variable/atkinson-hyperlegible-next`, variable 200–800, with italics) for everything people read.
- **Atkinson Hyperlegible Mono** (`@fontsource-variable/atkinson-hyperlegible-mono`) for IDs, refs, logs, ports, digests, commands, timestamps and numbers in tables. Use `.mono`, `<code>`, or the `mono` flag on table columns and inputs.

One fixed rem scale (no fluid type):

| Token | Size | Use |
|---|---|---|
| `--text-xs` | 12px | Timestamps, refs, keyboard hints, meter notes |
| `--text-sm` | 13px | Labels, secondary text, status, table headers |
| `--text-base` | 14px | Body and controls |
| `--text-md` | 16px | Section titles, rail navigation, page descriptions |
| `--text-lg` | 20px | Dialog and empty-state titles |
| `--text-xl` | 26px | Page titles (`h1`) |

Weights: 400, 520 (`--weight-medium`, controls and labels), 640 (`--weight-semibold`, headings), 740 (brand). Headings use `-0.02em` tracking and `text-wrap: balance`; tables, times and `[data-numeric]` use tabular figures; mono uses slashed zero.

## Space, radius, elevation, motion

- **Space:** 4px base (`--space-1` … `--space-16`). Page gutters 40px desktop, 24px tablet, 16px phone, plus safe-area insets. More space above a section than inside it.
- **Radius:** 3px (refs, tokens), 5px (controls, nav), 8px (panels, dialogs, notices). `--radius-full` only for switches and symbols.
- **Controls:** `--control-height` 34px, small 28px, table rows `--row-height` 40px.
- **Elevation:** surfaces are separated by hairlines. Only floating layers (palette, popups, dialogs, toasts) get `--shadow-float`. Never a border and a wide shadow on the same resting element.
- **Motion:** 120ms (`--duration-fast`) for colour feedback, 180ms (`--duration-base`) for popups and indicators, 260ms (`--duration-slow`) for drawer and toasts; `--ease-out` = `cubic-bezier(0.22, 1, 0.36, 1)`. Motion only conveys state: the tab indicator sliding, a popup opening from its anchor, the progress symbol turning, the skeleton breathing. With `prefers-reduced-motion: reduce`, every duration token becomes 0ms and the two loops stop. Nothing animates on page load.
- **Browser surfaces:** selection uses the accent-subtle pair, the caret is the accent, scrollbars use the edge colour, focus is a 2px accent outline offset 2px. `html` has `scroll-padding-top` so a focused element never hides under the sticky header.

## Theme

- Choices: Light, Dark, System (default), in Settings → Appearance (and the palette's "Change theme…"). Saved in `localStorage` under `kubeify-color-scheme` through ui-sdk's `createColorScheme`.
- No flash: an inline script in `<head>` (ui-sdk's `preferencesScript` plus a small `theme-color` sync) sets `data-color-scheme` on `<html>` before `<body>` is parsed. CSS selects on that attribute, so the first paint is correct without app JavaScript; e2e tests prove it by blocking every Next.js chunk.
- Browser chrome: two `<meta name="theme-color">` tags match `--color-bg` (`#f5f6f1` / `#111613`); an explicit choice points both at that theme.

## Shell

- **Rail** (240px; 200px on tablet; a start-edge drawer behind a menu button under 768px): the contour mark and wordmark, then exactly Projects, Servers, Backups, Settings as text links, no icons. The current section shows the plum you-are-here marker and its tab is cut from the page's paper, joined to the sheet. At the foot: API status (live `Status`), then the account area, which says "Not signed in" until accounts exist rather than showing a fake person.
- **Header** (52px, sticky, on paper): the command palette trigger with its shortcut (`Ctrl+K` / `⌘K`). On phones it shrinks to an icon beside the menu button and wordmark.
- **Content:** left-aligned, max 72rem. Each page is a `PageHeader` then `Section`s separated by hairlines.
- **Toasts** live in one region at the bottom end of the viewport (F6 moves focus in and out).
- **Landmarks:** skip link → `aside` "Sidebar" with `nav` "Main" → `header` (banner) → `main#main`. Pages add `nav` "Breadcrumb" in their header.
- **Command palette:** `Dialog` + `Command`; commands register through `useRegisterCommands(group)` from `web/src/components/command/registry.tsx` (unchanged API), so projects, apps, servers and actions join it as they arrive.

## Component kit

Everything interactive comes from ui-sdk (`@ui-sdk/react`); the kit styles it through `data-slot` and state attributes. All files are in `web/src/components/ui/`, and each one renders in the gallery.

| Component | File | ui-sdk behavior | Use it for |
|---|---|---|---|
| `PageHeader` | `page-header.tsx` | — | Trail (breadcrumb), `h1`, inline status, facts row, the page's actions. One per page. |
| `Section` | `section.tsx` | — | A titled region with optional description and actions. `layout="aside"` puts the title beside the content (settings). |
| `Button`, `buttonClass()` | `button.tsx` | Button | `primary` (one per view), `secondary`, `ghost`, `danger`; `size="sm"`; `iconOnly` needs `aria-label`. Disabled actions use `focusableWhenDisabled` + `aria-describedby` pointing at the reason. Use `buttonClass()` to style a Link or a ui-sdk trigger. |
| `Hint` | `tooltip.tsx` | Tooltip | A trigger with a short hint and its shortcut (`shortcut="mod+shift+d"`). The tooltip shows keys; bind them with `registerShortcut`. |
| `FormField` | `forms.tsx` | Field | Label above, control, description, error. Pass `error` to show a server error in place. |
| `TextInput` | `forms.tsx` | Input | Text; `mono` for paths, names, hosts. Defaults `autoComplete="off"`; set `name`, `type`, `inputMode`. |
| `NumberField` | `forms.tsx` | Number Input | Counts like replicas, with steppers. |
| `SelectInput` | `forms.tsx` | Select | One choice from a list. |
| `SwitchField` | `forms.tsx` | Switch + Field | A setting that takes effect on its own; label and description are the hit target. |
| `Segmented` | `forms.tsx` | Segmented Control | Two to four mutually exclusive options in a row (theme, build source). |
| `ReferenceInput` | `forms.tsx` | Token Input + Trigger Menu | Variable values that reference another resource's variable: type `$`, pick, and it serializes as `${{ service.NAME }}`. |
| `DataTable` | `data-table.tsx` | `createVirtualizer` | Sortable headers (`aria-sort`), loading skeleton rows, an empty message, and virtualization past 50 rows (`aria-rowcount`/`aria-rowindex`, sticky header). First column is the row header. |
| `DetailList` | `detail-list.tsx` | — | Key-value facts; `columns={2}` on wide screens. |
| `Status` | `status.tsx` | — | Symbol + plain label (+ detail). `live` makes it a polite status region. |
| `StatusSymbol` | `symbol.tsx` | — | The survey symbols alone: `success` disc, `warning` triangle, `danger` diamond, `idle` ring, `progress` turning half disc, `pending` open diamond. |
| `UsageMeter` | `meter.tsx` | Meter | Usage against capacity with hypsometric warning/critical bands (`warnAt`, `dangerAt`). |
| `DeployStages` | `deploy-stages.tsx` | — | A deploy's stages on one fixed-scale baseline with durations. |
| `ResourceTabs`, `RESOURCE_TABS`, `SERVER_TABS`, `tabsFrom()` | `resource-tabs.tsx` | Tabs | The fixed resource tabs (Overview, Deployments, Logs, Terminal, Environment, Domains, Settings) and server tabs (Overview, Workloads, Updates, Terminal, Settings). With `tabsFrom(labels, base)` each tab is a link; pass the route's tab as `value`. |
| `Notice` | `notice.tsx` | — | A persistent, inline message tied to the page (tinted by tone, with an optional action). |
| `notify`, `ToastViewport` | `toast.tsx` | Toast | Passing confirmations: `notify.success("Deploy queued", { description })`, `notify.error(…, { action })`. The viewport is already in the shell. |
| `TaskDialog` | `dialog.tsx` | Dialog | A focused form with one submit. Prefer inline editing when it fits. |
| `DestructiveConfirm` | `dialog.tsx` | Alert Dialog | Delete/wipe/detach: lists consequences and stays disarmed until the exact resource name is typed. The confirm carries `data-agent-confirm`, so the agent bridge refuses it. |
| `DiffView` | `diff-view.tsx` | — | Config before/after as a unified line diff with counts; removed lines precede added ones. |
| `LogViewer` | `log-viewer.tsx` | `createVirtualizer`, `createStickToBottom`, Toggle | Monospace virtualized log with search (Enter / Shift+Enter between matches), Follow toggle that pauses when you scroll up, UTC timestamps, level colouring. |
| `TerminalFrame`, `TerminalPlaceholder` | `terminal-frame.tsx` | — | The frame xterm.js mounts into (`data-terminal-host`, `hostRef`), with target path, connection status and actions. |
| `ActivityFeed`, `ActivityItem` | `activity.tsx` | — | The project's one feed, grouped by day, entries joined by the traverse line. |
| `ApprovalCard` | `approval-card.tsx` | — | Who asked, what changes (usually a `DiffView`), policy, expiry, Approve and Deploy / Reject. `emphasis` makes Approve the primary when the approval is the view's purpose. |
| `Copyable`, `Ref`, `useCopy` | `copyable.tsx` | Tooltip | IDs, connection strings, join commands (`variant="block"`), with announced copy feedback. `Ref` is the stable short reference shown the same way everywhere. |
| `SecretValue` | `secret-value.tsx` | — | Masked value; Reveal calls `onReveal(): Promise<string>` (the server decides), disabled with a reason when the role can't; hides again after 30s. |
| `EmptyState` | `empty-state.tsx` | — | What the section is for, optional steps, exactly one primary action (disabled with a reason until its API exists), contour figure. |
| `Skeleton`, `SkeletonLines` | `skeleton.tsx` | — | Loading placeholders shaped like the content; `SkeletonLines` is a labelled status. |
| `ContourField`, `ring()` | `contour.tsx` | — | Contour linework for empty states and auth pages only. |

## Design gallery (development only)

`/_gallery` renders every component with realistic sample data, plus static, non-functional screen mocks for later phases: first-run setup (`/_gallery/screens/setup`), sign-in (`/sign-in`), project overview (`/project`), app resource Overview tab (`/app`), deploy log (`/deploy-log`) and server overview (`/server`). Every gallery page says it is sample data; the data lives only in `web/src/gallery/fixtures.ts`.

**Gating.** Gallery routes are files named `page.gallery.tsx` (folders `src/app/(app)/%5Fgallery/…` and `src/app/(bare)/%5Fgallery/…`; `%5F` makes the URL start with `_`). `next.config.ts` adds `gallery.tsx` to `pageExtensions` only when `NODE_ENV=development` or `KUBEIFY_GALLERY=1`. A release build (`pnpm build`) doesn't treat those files as pages, so the routes and their code are absent from the output. `pnpm test:e2e` builds with `KUBEIFY_GALLERY=1` so the gallery is tested.

## Building a new screen

1. Add the route under `web/src/app/(app)/…` (server component by default). Fetch with `typedApi` from `@/lib/api` in a small client component, like `settings/instance-about.tsx`: skeleton while loading, `Notice tone="danger"` with a Try Again action on error, the data when ready.
2. Start with `PageHeader`: `trail` for where it sits, the `h1`, a `Status` beside the title for anything that runs, `meta` for 2–4 facts (`Ref`, image, who and when), and `actions` with at most one `primary`.
3. Resource and server pages use `ResourceTabs` with `tabsFrom(RESOURCE_TABS | SERVER_TABS, basePath)`; one route per tab; render only the current panel.
4. Lay the page out as `Section`s. Lists of things are `DataTable`s (status column = `Status`, first column the name, numbers `align="end"` and `mono`). Facts are a `DetailList`. Changes are a `DiffView`. Anything copyable is `Copyable`; secrets are `SecretValue`.
5. Every list or section needs its empty state: `EmptyState` for a whole section, the table's `empty` message for a filtered or secondary list.
6. Feedback: `notify` for things that just happened, `Notice` for conditions that persist, `DestructiveConfirm` for anything irreversible in production.
7. Register the screen's objects and actions in the palette with `useRegisterCommands`.
8. Add the page to `tests/e2e/helpers.ts` so axe runs on it in both themes, check the phone width (no sideways scroll), and add a screenshot.

## Screenshots

`docs/screenshots/redesign/` holds both themes of every section, the open palette, the destructive confirm, each kit section (`kit-*.png`), the design kit and all six mocks at 1440px, and phone (390px) captures of the sections, mocks and navigation drawer. `pnpm test:e2e` regenerates them. `docs/screenshots/phase-0/` is the superseded look, kept for comparison.
