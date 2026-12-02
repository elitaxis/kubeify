# Kubeify design system

The dashboard is an operations tool: people come to it to check on and change running systems. The design serves that job. It should read as calm, precise, and familiar, with the interface fading behind the task. This file records the decisions behind `web/src/styles/tokens.css` and the app shell. When the two disagree, the tokens file wins; fix this file.

## Principles

- **One obvious place per action.** Every action and every setting has exactly one home. The theme switch lives in Settings → Appearance; the command palette can also switch themes because it is the keyboard route to every action, not a second settings page.
- **Quiet status.** State shows as a small dot next to a plain-language label ("Running, 3 of 3 healthy"). The label always carries the meaning on its own; color only reinforces it.
- **Honest emptiness.** Empty states explain what the section is for and the next step, with one primary action. An action whose API does not exist yet is shown disabled with the reason beside it, never faked.
- **Borders before shadows.** Surfaces are separated by 1px hairlines. Only floating layers (palette, drawer) get the single soft shadow token.
- **Both themes designed.** Light is a warm off-white "paper" with a slightly sunken sidebar; dark is a deep blue-slate with a darker sidebar, not an inversion of light.

## Color

Every color token is defined once with `light-dark(light, dark)` and resolved by `color-scheme`, which `[data-color-scheme]` on `<html>` sets (`light`, `dark`, or `system` → `light dark`).

| Token | Light | Dark | Use |
|---|---|---|---|
| `--color-bg` | `#fafaf9` | `#131518` | Page canvas, header |
| `--color-bg-sunken` | `#f1f1ee` | `#0e1012` | Sidebar, drawer, segmented track |
| `--color-surface` | `#ffffff` | `#1b1e22` | Popups, palette, inputs, selected segment |
| `--color-fill-hover` / `-active` | `#e9e9e5` / `#e1e1dc` | `#23272c` / `#2a2f35` | Hover and pressed fills |
| `--color-border` | `#e2e2de` | `#262a2f` | Hairlines (decorative separation) |
| `--color-border-strong` | `#80817c` | `#6c717a` | Control edges that must be seen (≥3:1) |
| `--color-text` | `#1a1b1e` | `#e6e7e9` | Primary text |
| `--color-text-muted` | `#5b5e65` | `#9da2aa` | Secondary text, hints, placeholders |
| `--color-accent` | `#2e54c8` | `#8ea6ff` | The one accent: primary actions, focus ring, links |
| `--color-accent-subtle` / `-ink` | `#e3e9fa` / `#2342a6` | `#1c2645` / `#b9c7ff` | Current nav item, highlighted command |
| `--color-success` / `warning` / `danger` / `idle` | `#1d7a4b` / `#9a6100` / `#bf342d` / `#75787f` | `#4cc38a` / `#e2aa3f` / `#f2776d` / `#878c94` | Status dots only (danger may also color error text) |

The accent never decorates. It marks what can be done (primary button), where you are (current nav item, highlighted command), and where focus is.

### Contrast (WCAG 2.2 AA)

Run `pnpm check:contrast` in `web/` after changing any color; it parses `tokens.css` and fails below the minimum (4.5:1 for text, 3:1 for UI edges, focus and status dots). Results at the time of writing:

| Theme | Pair | Use | Colors | Ratio | Min | Pass |
|---|---|---|---|---|---|---|
| light | `color-text on color-bg` | body text on canvas | #1a1b1e / #fafaf9 | 16.49 | 4.5 | yes |
| light | `color-text on color-bg-sunken` | nav text on sidebar | #1a1b1e / #f1f1ee | 15.22 | 4.5 | yes |
| light | `color-text on color-surface` | text in dialogs and popups | #1a1b1e / #ffffff | 17.22 | 4.5 | yes |
| light | `color-text on color-fill-hover` | text on hover fill | #1a1b1e / #e9e9e5 | 14.15 | 4.5 | yes |
| light | `color-text on color-fill-active` | text on pressed fill | #1a1b1e / #e1e1dc | 13.12 | 4.5 | yes |
| light | `color-text-muted on color-bg` | secondary text on canvas | #5b5e65 / #fafaf9 | 6.22 | 4.5 | yes |
| light | `color-text-muted on color-bg-sunken` | secondary text on sidebar | #5b5e65 / #f1f1ee | 5.74 | 4.5 | yes |
| light | `color-text-muted on color-surface` | secondary text in popups | #5b5e65 / #ffffff | 6.49 | 4.5 | yes |
| light | `color-text-muted on color-fill-hover` | secondary text on hover fill | #5b5e65 / #e9e9e5 | 5.33 | 4.5 | yes |
| light | `color-accent-text on color-accent` | primary button label | #ffffff / #2e54c8 | 6.53 | 4.5 | yes |
| light | `color-accent-text on color-accent-hover` | primary button label, hover | #ffffff / #2546ad | 8.21 | 4.5 | yes |
| light | `color-accent-ink on color-accent-subtle` | current nav item / highlighted command | #2342a6 / #e3e9fa | 7.21 | 4.5 | yes |
| light | `color-accent on color-bg` | accent text and links on canvas | #2e54c8 / #fafaf9 | 6.25 | 4.5 | yes |
| light | `color-accent on color-bg` | focus ring on canvas | #2e54c8 / #fafaf9 | 6.25 | 3 | yes |
| light | `color-accent on color-bg-sunken` | focus ring on sidebar | #2e54c8 / #f1f1ee | 5.77 | 3 | yes |
| light | `color-accent on color-surface` | focus ring in popups | #2e54c8 / #ffffff | 6.53 | 3 | yes |
| light | `color-border-strong on color-bg` | control edge on canvas | #80817c / #fafaf9 | 3.76 | 3 | yes |
| light | `color-border-strong on color-surface` | control edge in popups | #80817c / #ffffff | 3.93 | 3 | yes |
| light | `color-border-strong on color-bg-sunken` | selected segment edge on sunken track | #80817c / #f1f1ee | 3.47 | 3 | yes |
| light | `color-success on color-bg` | status dot: healthy | #1d7a4b / #fafaf9 | 5.11 | 3 | yes |
| light | `color-warning on color-bg` | status dot: degraded | #9a6100 / #fafaf9 | 4.92 | 3 | yes |
| light | `color-danger on color-bg` | status dot: failing | #bf342d / #fafaf9 | 5.37 | 3 | yes |
| light | `color-idle on color-bg` | status dot: idle | #75787f / #fafaf9 | 4.23 | 3 | yes |
| light | `color-success on color-bg-sunken` | status dot on sidebar: healthy | #1d7a4b / #f1f1ee | 4.71 | 3 | yes |
| light | `color-danger on color-bg-sunken` | status dot on sidebar: failing | #bf342d / #f1f1ee | 4.96 | 3 | yes |
| light | `color-idle on color-bg-sunken` | status dot on sidebar: idle | #75787f / #f1f1ee | 3.91 | 3 | yes |
| light | `color-danger on color-bg` | error text on canvas | #bf342d / #fafaf9 | 5.37 | 4.5 | yes |
| dark | `color-text on color-bg` | body text on canvas | #e6e7e9 / #131518 | 14.78 | 4.5 | yes |
| dark | `color-text on color-bg-sunken` | nav text on sidebar | #e6e7e9 / #0e1012 | 15.41 | 4.5 | yes |
| dark | `color-text on color-surface` | text in dialogs and popups | #e6e7e9 / #1b1e22 | 13.52 | 4.5 | yes |
| dark | `color-text on color-fill-hover` | text on hover fill | #e6e7e9 / #23272c | 12.14 | 4.5 | yes |
| dark | `color-text on color-fill-active` | text on pressed fill | #e6e7e9 / #2a2f35 | 10.90 | 4.5 | yes |
| dark | `color-text-muted on color-bg` | secondary text on canvas | #9da2aa / #131518 | 7.13 | 4.5 | yes |
| dark | `color-text-muted on color-bg-sunken` | secondary text on sidebar | #9da2aa / #0e1012 | 7.43 | 4.5 | yes |
| dark | `color-text-muted on color-surface` | secondary text in popups | #9da2aa / #1b1e22 | 6.52 | 4.5 | yes |
| dark | `color-text-muted on color-fill-hover` | secondary text on hover fill | #9da2aa / #23272c | 5.85 | 4.5 | yes |
| dark | `color-accent-text on color-accent` | primary button label | #0b1433 / #8ea6ff | 7.79 | 4.5 | yes |
| dark | `color-accent-text on color-accent-hover` | primary button label, hover | #0b1433 / #a9bbff | 9.67 | 4.5 | yes |
| dark | `color-accent-ink on color-accent-subtle` | current nav item / highlighted command | #b9c7ff / #1c2645 | 8.97 | 4.5 | yes |
| dark | `color-accent on color-bg` | accent text and links on canvas | #8ea6ff / #131518 | 7.88 | 4.5 | yes |
| dark | `color-accent on color-bg` | focus ring on canvas | #8ea6ff / #131518 | 7.88 | 3 | yes |
| dark | `color-accent on color-bg-sunken` | focus ring on sidebar | #8ea6ff / #0e1012 | 8.21 | 3 | yes |
| dark | `color-accent on color-surface` | focus ring in popups | #8ea6ff / #1b1e22 | 7.21 | 3 | yes |
| dark | `color-border-strong on color-bg` | control edge on canvas | #6c717a / #131518 | 3.73 | 3 | yes |
| dark | `color-border-strong on color-surface` | control edge in popups | #6c717a / #1b1e22 | 3.41 | 3 | yes |
| dark | `color-border-strong on color-bg-sunken` | selected segment edge on sunken track | #6c717a / #0e1012 | 3.89 | 3 | yes |
| dark | `color-success on color-bg` | status dot: healthy | #4cc38a / #131518 | 8.26 | 3 | yes |
| dark | `color-warning on color-bg` | status dot: degraded | #e2aa3f / #131518 | 8.76 | 3 | yes |
| dark | `color-danger on color-bg` | status dot: failing | #f2776d / #131518 | 6.65 | 3 | yes |
| dark | `color-idle on color-bg` | status dot: idle | #878c94 / #131518 | 5.41 | 3 | yes |
| dark | `color-success on color-bg-sunken` | status dot on sidebar: healthy | #4cc38a / #0e1012 | 8.61 | 3 | yes |
| dark | `color-danger on color-bg-sunken` | status dot on sidebar: failing | #f2776d / #0e1012 | 6.93 | 3 | yes |
| dark | `color-idle on color-bg-sunken` | status dot on sidebar: idle | #878c94 / #0e1012 | 5.64 | 3 | yes |
| dark | `color-danger on color-bg` | error text on canvas | #f2776d / #131518 | 6.65 | 4.5 | yes |

The Playwright suite also runs axe (including `color-contrast`) on every section, the open palette and the open mobile navigation, in both themes, against painted colors.

## Type

One family: **Hanken Grotesk** (variable, self-hosted from `@fontsource-variable/hanken-grotesk`, SIL OFL), with the platform sans as fallback. Monospace is reserved for code, IDs and measurements when they appear. One fixed rem scale (no fluid type):

| Token | Size | Use |
|---|---|---|
| `--text-xs` | 12px | Group labels, keyboard hints |
| `--text-sm` | 13px | Secondary text, status labels |
| `--text-base` | 14px | Body and controls |
| `--text-md` | 16px | Section titles, page descriptions, palette input |
| `--text-lg` | 20px | Reserved for resource names |
| `--text-xl` | 24px | Page titles (`h1`) |

Weights: 400, 500 (controls, nav), 600 (headings). Headings use `-0.015em` tracking and `text-wrap: balance`; numbers in data use `tabular-nums`.

## Space, radius, motion

- Space: 4px base (`--space-1` … `--space-16`). Page gutters are 32px on desktop, 24px on tablet and 16px on phones (plus safe-area insets).
- Radius: 4px (small parts), 6px (controls, nav items), 10px (palette). Pills (`--radius-full`) only for dots.
- Motion: 120ms (`--duration-fast`) for color feedback, 180ms (`--duration-base`) for popups and the segment indicator, `--ease-out` = `cubic-bezier(0.22, 1, 0.36, 1)`. With `prefers-reduced-motion: reduce`, every duration token becomes 0ms. Motion only conveys state; nothing animates on page load.

## Theme

- Choices: Light, Dark, System (default). Saved in `localStorage` under `kubeify-color-scheme` through ui-sdk's `createColorScheme`.
- No flash: an inline script in `<head>` (ui-sdk's `preferencesScript` plus a small `theme-color` sync) sets `data-color-scheme` on `<html>` before `<body>` is parsed. CSS selects on that attribute, so the first paint is correct without any app JavaScript; e2e tests prove it by blocking every Next.js chunk.
- Browser chrome: two `<meta name="theme-color">` tags (light and dark media queries) match `--color-bg`; an explicit choice points both at that theme's color.

## Shell and layout

- Sidebar (240px, 208px on tablet): brand, the four sections (Projects, Servers, Backups, Settings) and nothing else at the top level, then API status at the foot.
- Header: the command palette trigger ("Search or jump to…", with its shortcut shown). On phones (<768px) the sidebar becomes a start-edge drawer behind a menu button, and the trigger shrinks to an icon.
- Content: left-aligned, max 64rem; page title (`h1`) with a one-line description, then sections separated by hairlines.
- Landmarks: skip link → `aside` "Sidebar" with `nav` "Main" → `header` (banner) → `main#main`.

## Components

All interactive behavior comes from ui-sdk (`@ui-sdk/react`), styled through `data-slot` and state attributes:

| Need | Component |
|---|---|
| Command palette | `Dialog` + `Command` (pages for sub-menus, `mod+k` on the trigger) |
| Theme choice | `SegmentedControl` |
| Mobile navigation | `Drawer` (side `start`) |
| Buttons | `Button` (`primary`, `secondary`, `ghost`; disabled actions use `focusableWhenDisabled` + `aria-describedby` for the reason) |
| Theme persistence | `Preferences` + `createColorScheme` |

App components: `Status` (dot + label, tones `success`/`warning`/`danger`/`idle`), `EmptyState`, `PageHeader`. Commands register through `useRegisterCommands(group)` from `web/src/components/command/registry.tsx`, so projects, apps, servers and actions can join the palette later.

## Screenshots

`docs/screenshots/phase-0/` holds full-page captures of every section, the open palette and the phone layout, in both themes. `pnpm test:e2e` regenerates them.
