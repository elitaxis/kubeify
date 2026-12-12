# Kubeify design system

Kubeify is where people check on and change production running on servers they own. This file is the design authority for the dashboard: the principles, the tokens in `web/src/styles/tokens.css`, the shell, and the component kit in `web/src/components/ui/`. When this file and the tokens disagree, the tokens win; fix this file.

The direction is option 01, "Swiss monochrome" (`docs/design-options/01-mono/`), chosen by the owner, with the Railway-style structure of variation A (`docs/design-options/railway/a-canvas/`): a labeled sidebar that collapses to a rail, a top bar, and each project as a canvas with the open resource in a panel beside it. Every component is rendered with sample data at `/_gallery` (development builds, or any build with `KUBEIFY_GALLERY=1`).

## Principles

- **Ink is the only accent.** Near-black on near-white (inverted at night). One solid ink button per view: the action the view exists for. Everything else is secondary (outlined) or ghost.
- **Color means status, and only in small doses.** A 6px dot next to a plain sentence ("Running, 3 of 3 healthy"). Warning and error text and log lines use the status color; nothing else does.
- **Rules and weight do the organizing.** Hairline rules separate rows and regions; type weight separates labels from values. Only things that are one object get a frame: an approval, a notice, a log, a terminal, a diff, a dialog.
- **One left edge.** Page title, section titles, table columns, list terms and rules all start on the same edge. Hover fills extend past it without moving any text.
- **Each value has one home.** Status lives in the page head and the table, not repeated in a banner. Each action lives in exactly one place.
- **Plain and short.** Sentence case everywhere. Labels say what happens ("Roll back to #1481", "Add server"). No filler copy, no how-to lists in empty states, no emoji.
- **Honest about what exists.** An action whose API doesn't exist yet is shown disabled with the reason beside it. Sample data is labeled "Sample data".

### Don't

- Don't add a second accent, gradients, glows, glass, decorative SVG, or illustrations.
- Don't box every element in a card or use shadows for structure. Shadows are for things that float (popups, dialogs, toasts, the palette).
- Don't use status colors for decoration, emphasis, or anything that isn't status.
- Don't use mono as a costume. Mono is for things people copy or compare: images, commits, IDs, addresses, paths, timestamps, logs.
- Don't use Title Case, eyebrows above headings, or oversized type inside the app.
- Never reference or resemble Coolify (D14).

## Color

Every color token is defined once as `light-dark(light, dark)` and resolved by `color-scheme`, which `[data-color-scheme]` on `<html>` sets (`light`, `dark`, or `system` → `light dark`).

| Token | Light | Dark | Use |
|---|---|---|---|
| `--color-bg` | `#FCFCFB` | `#0F0F0E` | Page |
| `--color-bg-sunken` | `#F5F5F3` | `#141413` | Rail, top bar, tab bar, frame toolbars, approval and dialog footers |
| `--color-surface` | `#FFFFFF` | `#171716` | Inputs, buttons, frames, popups, dialogs |
| `--color-fill-hover` | `#F0F0EE` | `#1B1B1A` | Hover, highlighted option, selected segment |
| `--color-fill-current` | `#E6E6E2` | `#292927` | Current navigation item, active command and resource choice |
| `--color-selection` | `#E2E2DE` | `#34342F` | Text selection |
| `--color-border` | `#E7E7E4` | `#262624` | Hairline rules |
| `--color-border-strong` | `#D3D3CF` | `#363633` | Button, notice, approval and popup edges; breadcrumb slashes |
| `--color-control-edge` | `#8A8A85` | `#6A6A66` | Text input edge, switch track off (≥3:1) |
| `--color-text` | `#121212` | `#EDEDEA` | Primary text |
| `--color-text-2` | `#52524E` | `#ACACA7` | Secondary text, nav labels, meta |
| `--color-text-3` | `#6B6B66` | `#8A8A85` | Column headers, timestamps, hints, placeholders |
| `--color-ink` / `-hover` | `#121212` / `#2E2E2C` | `#EDEDEA` / `#D2D2CE` | Primary button, focus ring, current tab, current environment, finished stages |
| `--color-ink-text` | `#FCFCFB` | `#0F0F0E` | Text on ink |
| `--color-ok` | `#1E8A4C` | `#45B97A` | Dot: healthy |
| `--color-warn` / `-text` | `#B86E00` / `#94580A` | `#E0A33A` / `#E3AE55` | Dot: warning or waiting for approval; high meter; warning log line |
| `--color-bad` / `-text` | `#CC3326` / `#B3261B` | `#EF6A5C` / `#F28477` | Dot: failing; error text; error log line; danger-secondary button |
| `--color-busy` | `#2B62D9` | `#6E9DF7` | Dot: in progress (pulses unless reduced motion); running stage |
| `--color-idle` | `#A3A39E` | `#6A6A66` | Dot: idle or stopped (decorative; the label carries it) |
| `--color-danger` / `-hover` / `-text` | `#B3261B` / `#962017` / `#FFFFFF` | `#EF6A5C` / `#F28477` / `#0F0F0E` | The destructive confirm button, only inside a confirm dialog |
| `--color-canvas-dot` | `#DCDCD8` | `#2A2A28` | The project canvas's dotted grid (decoration) |
| `--color-edge` | `#8A8A85` | `#6A6A66` | Edges between canvas tiles (same values as `control-edge`, ≥3:1) |
| `--color-edge-active` | `#52524E` | `#ACACA7` | Edges of the open resource (same values as `text-2`) |

Two deliberate changes from option 01, both for WCAG: `--color-text-3` is `#6B6B66` instead of `#6E6E69` (01's value is 4.49:1 on the hover fill), and text inputs and the switch track use `--color-control-edge` instead of `#D3D3CF`, because an input's edge is what identifies it (WCAG 1.4.11, 3:1). Buttons keep the light 01 edge: their label identifies them.

### Contrast (WCAG 2.2 AA)

`pnpm check:contrast` checks 44 pairs in both themes (including the canvas edges on the page and the status dots and stage bar on a tile) (text 4.5:1, control edges, focus and status dots 3:1) and fails the build below AA. Results on this palette, lowest first:

| Pair | Light | Dark |
|---|---|---|
| `text-3` on `fill-hover` (count on a hovered nav item) | 4.69 | 4.97 |
| `text-3` on `bg` (headers, timestamps) | 5.22 | 5.53 |
| `text-2` on `bg` (secondary text) | 7.65 | 8.41 |
| `text` on `bg` | 18.25 | 16.35 |
| `ink-text` on `ink` (primary button) | 18.25 | 16.35 |
| `danger-text` on `danger` (destructive confirm) | 6.54 | 6.29 |
| `bad-text` on `surface` (error text) | 6.54 | 7.13 |
| `warn-text` on `surface` | 5.74 | 8.93 |
| `control-edge` on `bg-sunken` (log search) | 3.18 | 3.39 |
| `edge` on `bg` (canvas edge) | 3.38 | 3.53 |
| `edge-active` on `bg` (open resource's edges) | 7.65 | 8.41 |
| `warn` on `bg-sunken` (dot) | 3.65 | 8.31 |

Run `pnpm check:contrast --markdown` for every pair. Log and diff tints are 8% mixes of the status color, which keep line numbers and timestamps above 4.5:1 in both themes.

## Type

Geist and Geist Mono, self-hosted from Fontsource (`@fontsource-variable/geist` and `@fontsource-variable/geist-mono`, 5.3.0, OFL), loaded with `next/font/local`. A drawn pair, so code values sit on the same x-height as the text around them. Tabular numbers everywhere (`font-variant-numeric: tabular-nums` on `body`).

One scale:

| Token | Size / line | Weight | Use |
|---|---|---|---|
| `--text-xl` | 24 / 32 | 600, −0.02em | Sign-in and setup titles only |
| `--text-lg` | 20 / 28 | 600, −0.015em | Page and dialog titles |
| `--text-md` | 15 / 24 | 600 | Full-page section and empty-state titles, palette input |
| `--text-sm` | 13 / 20 | 400 body and status, 500 names, labels and buttons, 600 panel and aside headings | Body, controls, tables, nav |
| `--text-xs` | 12 / 16 | 400–500 | Column headers, hints, day labels, tags, kbd |
| `--text-mono` | 12 / 20 | 400 | Images, commits, IDs, addresses, logs (`.mono`) |

## Space, radius, elevation, motion

- **Space:** an 8px grid with a 4px half step: `--space-1` 4, `-2` 8, `-3` 12, `-4` 16, `-5` 24, `-6` 32, `-7` 40, `-8` 48, `-9` 64.
- **Rhythm:** page gutter 32 (16 on phones); page head 32 above, 24 below; 40 between page blocks and between sections; 12 under a section title; table cells 12 vertical (8 dense), 16 between columns.
- **Radius:** 3 for tags and kbd (`--radius-xs`), 4 for controls (`--radius-sm`), 6 for frames (`--radius-md`), 8 for popups, dialogs and the palette (`--radius-lg`).
- **Elevation:** none in the page. `--shadow-float` only on things that float.
- **Motion:** 120–220ms, `--ease-out`, on color, opacity and small translations. The busy dot pulses; the skeleton breathes. `prefers-reduced-motion` turns all of it off.
- **Layout:** sidebar 232px (`--sidebar-width`) or, collapsed, a 56px rail (`--rail-width`), top bar 48px, content capped at 1264px, a 360px aside column beside the main column (stacks below 1180px). The project canvas fills the area under the top bar; the resource panel takes 45% of it (420–680px). Below 900px the rail becomes a bottom tab bar.

## Theme

Light, dark and system. The choice is stored in `localStorage` (`kubeify-color-scheme`) by ui-sdk's `createColorScheme` and applied by an inline script in `<head>` before first paint (`themeBootScript`), which also points the `theme-color` metas at the explicit choice. Account → Preferences has the switch; the palette has "Change theme…". `tests/e2e/theme.spec.ts` blocks every app chunk and checks the saved theme still applies.

## Shell

Spec §12 asks for a sidebar; it is labeled by default and collapses to the rail of variation A ([n66](decisions.md#n66)).

- **Sidebar** (232px labeled, or the 56px rail when collapsed; `--color-bg-sunken`, hairline right edge, `aside` named "Sidebar"): the org at the top (the mark and the org's name; a ui-sdk Menu switcher once the person belongs to two or more orgs, per D4), the six sections (Overview, Projects, Servers, Backups, AI chat, Settings) as an 18px icon and its name in one 32px row, and at the foot the API's state (only "API unreachable", when it is), the signed-in account (avatar, name and address; a menu with Account, Preferences, Security, Sign out, and the server's version at the foot) and the collapse toggle. Every row starts with a 2.5rem icon column, so icons stay put while the width animates (`--duration-slow`; none with reduced motion). Collapsed, only icons show; each item's tooltip names it and its chord, and the accessible names don't change. The width is per browser (`data-sidebar` on `<html>`, applied by the boot script before first paint) and toggles with the foot button, `[` and the palette. The current section uses the current fill and full ink at the same 500 weight as its neighbors. On Account pages no section is current and the account gets the fill instead. With single-key shortcuts on, a section's tooltip shows its chord (`G` then `O`, `P`, `S`, `B`, `C`, `,`).
- **Overview** pairs Needs attention with Projects and Recent deploys with Backups when there is room. Each pair stacks in reading order on narrow screens. When all five totals are visible on a phone, the attention count leads a two-by-two grid of links.
- **Attention dots:** a 6px dot after a section's name (on the icon's corner on the rail and the phone tab bar) when something there needs a look — amber for a warning, red for a problem — from `GET /orgs/{id}/attention` (`features/attention/`). The same dot marks the sub-navigation item and the tab whose page shows it (`marksByHref`: each item goes to the longest matching href). The link's accessible name adds "— N items need attention"; the visible name doesn't change. Overview lists them all, problems first, each linking to its page.
- **Top bar** (48px, `<header>`): `org / crumbs` on the left (a top-level page has no trail, so the bar names only the org instead of repeating the title), then the page's own controls, the approvals indicator and search (⌘/Ctrl+K). `PageHeader` renders its breadcrumbs and `topbarEnd` into it (`TopbarPortal`, `components/shell/topbar-slot.tsx`), so pages keep using `trail`. On a project the crumb is a project switcher (it replaced the sidebar's nested project list) followed by the environment switcher. The approvals indicator reads "1 waiting for approval" (A): on a project it opens the approvals and activity panel, elsewhere it links to the inbox and shows only while something waits for the person.
- **Shortcuts** (`components/shell/shell-shortcuts.tsx`): only ones that work are registered and shown: `G` then `O/P/S/B/C/,`, `A` while the indicator shows, `V` while a page has a Canvas/Table switch (not on phones), `N` on a project canvas (the add panel), and ⌘/Ctrl+K. Pages lend the shell their approvals and view handlers with `usePageApprovals` and `usePageView` (`shell-actions.tsx`). Account → Preferences can turn single-key shortcuts off (WCAG 2.1.4; `components/theme/shortcut-keys.ts`, saved like the theme): their keys aren't registered and their hints disappear; ⌘/Ctrl+K stays.
- **Phones (≤900px):** no sidebar; the top bar carries the mark, the crumbs, search (icon) and the account; a bottom tab bar has the same six destinations. Page head actions go full width; optional table columns and meta drop.
- The shell takes an optional `workspace` (org, orgs, projects, server count, approvals, account, `onSelectOrg`, `onSignOut`) and `commands` (palette registrations). The real app's `AppFrame` checks the session, loads the org, permissions and projects, and passes them in through `LiveShell`; the gallery's screen mocks pass sample data through `app/(mock)/layout.gallery.tsx`, and the kit page renders the bare shell.

## Project canvas

The project page (`/projects/{id}?environment=…`, `features/canvas/`) is the environment's resources as a canvas.

- **Tiles:** name, type icon, what's running in mono (the image's tag or the commit), when the running release finished deploying, and the status dot with its sentence; an app's or service's foot ends with its public host name, or "Private" in `text-3` when it has none, or what makes it public without one ("Public on port 8080"), from the resource's server-resolved `exposure` (n56). A warm strip says "Deploy waiting for approval" while a request is pending for the resource. While a deploy runs, a stage bar (Queued, Build, Push, Roll out, Healthy) with its elapsed time replaces any spinner; it follows the deploy's events stream (`/deployments/{id}/events`) and falls back to the state the resource list reports.
- **Layout** is deterministic and never stored: apps and cron jobs in columns by dependency depth, a database (or volume) in the column of its right-most dependent, below the apps there and level with them; without edges, a plain grid. No dragging.
- **Edges** come from variable references: an edge A → B when one of A's variables references B (`${{ postgres.DATABASE_URL }}`). They're read from each resource's `/variables` (one small request per resource, refreshed when the environment's resources change). The API doesn't report references inside secret values, so those draw nothing; people without `env:read` see no edges. Compose `depends_on` is between services inside one stack, which is one tile, so it draws nothing between tiles. Edges use `--color-edge`; the open resource's use `--color-edge-active`.
- **Moving around:** drag the background or scroll to pan, Ctrl/⌘+scroll to zoom, the zoom bar's −, + and Fit (Fit uses the area the panel leaves). Arrows move the selection to the nearest tile in that direction; Enter opens; Esc closes. The key hints in the bottom corner show only while a tile or row has keyboard focus.
- **Empty environment:** the canvas header stays (environment · 0 resources, New resource). The notice under it offers New resource, or "Add a server first" (to Servers) while the org has no server. While the add panel is open the notice steps aside for the ghost tile. An unknown `?environment=` shows the first environment, says so in a toast and fixes the URL. The environment switcher ends with "New environment…" for people who may create one.
- **Canvas / Table** (`V`, the segmented control in the canvas header): the same resources in a `DataTable` (name and image, type, status, depends on, deployed), ending at the panel's edge and scrolling sideways when narrow. ↑/↓ move between rows, Enter opens.
- **Resource panel:** clicking a tile opens the resource in a non-modal panel on the right (45% of the area, 420–680px) with the seven tabs and their usual content; the canvas stays visible and refits. The header holds the name, status, type and image, Roll back (secondary) and Redeploy (the one primary), More actions, Expand (the resource's full page) and Close. Opening focuses the heading; Esc returns focus to the tile. Every tab has a URL: `?environment=production&resource=api&tab=logs` (and `&deployment=…` on Deployments, where the list sits above the picked deploy's stages and live log). Switching tabs pushes, like the full page's tabs, so Back returns to the previous tab; picking another deploy on Deployments replaces. The header's meta line names where the app answers (its own domain, else its generated name, else "Private" with "Generate domain" beside it for people who manage domains; apps are private by default, n56) and the image as `name:tag@digest7` with the full reference behind Copy. `/resources/{id}/…` keep rendering the full page; links and new deploys inside the panel stay in the panel (`features/resources/links.tsx`). Tab content inside the panel uses container queries (`@container resource-panel`): optional table columns drop, settings rows and the overview's two columns stack.
- **Add panel** (`features/create/`): New resource in the canvas header, the empty canvas's action, `N` and the palette's "Add to {environment}" commands open it in the same right-hand slot, in the URL (`&new=` is the list, `&new=github&repo=owner/name`, `&new=database&engine=postgres`, `&new=image|compose|git|volume`): opening pushes and so does going from the list into a step, so Back returns to the list and then closes it; moving between steps replaces. One ranked, searchable list (GitHub repositories by latest push, the database catalogue, Docker image, Docker Compose, Git URL, volume; name prefix, then word start, then substring, hidden keywords last), then one short form with one primary action. Repositories show what `source/detect` found (Railpack's framework, versions and commands with `$PORT`, or the Dockerfile; problems with their hints) and Deploy stays disabled, with the reason beside it, until the latest detection request for the current repository, branch, root, builder and server settles; a change clears the shown answer and answers to earlier requests are dropped. `&new=github` without a repository is a repository picker (an installation listing none is asked again, then the panel says how to grant access). Folded sections hold build and run (root, builder, Railpack's commands), variables (a pasted `.env`) and the server. Deploy runs create → variables → deploy and shows each step; queued opens the new resource's Deployments tab, a protected environment reads "Request deploy" and shows the request, a refusal (a freeze) keeps the resource and offers Resume, bound to that resource and its environment, which the resource's own panel also offers while it has never deployed. Variable values are kept in memory only; the failed step and the variable names are kept in session storage, so after a reload Resume names the variables that weren't set and asks for them again or deploys without them. A `.env` the server refuses reopens the editor and Resume waits for a change. Field errors from create show at their fields and by path in the footer. A flow that ends after its panel was closed doesn't move the view: a toast links to the resource. A dashed ghost tile mirrors the name where the current view already shows it (also on an empty environment, beside its notice); the view never moves for it. Esc steps back (a filled editor is left first), Ctrl/⌘+Enter submits the visible form, More options opens the full form with what was entered: everything goes over in one session-storage handoff named in the URL (`?prefill=<id>`), written whenever the link is pressed (click, modified or middle click, keyboard, context menu), kept across a reload of the full form and dropped when it's left inside the app; a note says what doesn't carry over (pasted variables, a registry password). SSH repositories are created without a deploy and land on Settings → Repository access with Generate deploy key focused. Without `resource:create` the list says so and who can, instead of hiding. Compose: the server's `compose/validate` decides, problems map to lines of the pasted file, unset variables are asked once; a value used only under a service's `environment` is stored as a secret, any other use (an image tag, a port) as a plain variable, as the server requires. Only content refusals (400/409/422) hold Resume until the variables change; a lost session, a rate limit or a server error keeps it on and says so. Failed GitHub requests show the error with Try again; without `provider:manage` the repository picker says who can sync instead of syncing. On phones the panel is a full-screen modal dialog like the resource panel, without autofocus.
- **Approvals and activity** share the right-hand slot (`A` or the indicator): the project's pending requests as `RequestCard`s (Approve lives here and on the request pages) and the latest events.
- **Phones:** the canvas becomes a list with the approvals on top; the resource panel is a full-screen modal dialog (the rest inert, Tab wraps, Back or the "‹ project / environment" button closes it). Crossing 900px with something open keeps focus on the same control or its counterpart (a tile ↔ its row, otherwise the panel heading), switches the panel's dialog semantics, and folds an open activity panel into the list's approvals.
- **Palette:** the canvas registers the ways to add (New resource… `N`, Deploy a repository, Add each database engine, Run a Docker image, Deploy Docker Compose, a Git URL, a volume; disabled with the reason without `resource:create`), its resources (open), actions (Redeploy and Roll back open the panel with focus on that button, so the dry run is never skipped; Open a terminal), tabs (logs, deployments, variables), environment switches, "Approvals and activity" (A) and "Table view"/"Canvas view" (V, not on phones). The palette keeps the highlighted command by identity: when a command disappears (a resize drops the view toggle) the highlight clears instead of moving. Before anything is typed it shows only Go to, Recent (the last five commands run, kept in this browser) and the current page's own groups; everything the shell registers (projects, every resource the person can see, servers, settings pages, account) is a catalog group, searched once something is typed. Search ranks like the add list (name prefix, then word start, then substring, then keywords and the hint), and groups are ordered by their best match. The shell's resource commands load each project's environments and resources (the canvas's own keys) the first time the palette opens, and yield to the canvas's "open" command for the same resource.
- **Project settings** (`/projects/{id}/settings`, from the project switcher or the palette): environments, recently deleted environments and resources, runtime policy and notifications links, members, details and delete.

- **Settings and Account** pages put their own navigation in the page body, under the page head: a 200px list on the left, content on the right (`SubnavBody`, model in `features/settings/nav.ts`). Settings lists the organization's seven places: Overview (`/settings`, each place as a ruled row with what's in it now; the org's own page, `/settings/org`, opens from it), Members (Members and Roles as tabs), GitHub, Notifications, Security (Runtime policy, Audit log and Terminal sessions as tabs), Domains and certificates, Registry and Git; items and tabs need the same permissions as their pages. Instance admins also see an "Instance" group below it in the same list, on every settings page (Overview, `/settings/instance/overview` with the version and update state, then the instance pages); the list never swaps or moves between the two, and the current page is marked in whichever group holds it. Related pages are `ResourceTabs` above the content, never a second list. Theme and single-key shortcuts are Account → Preferences. Every settings address keeps its page. On phones the list is hidden except on an index page, which shows only its own group (`phoneIndex` in the model): Account's on `/account`, the instance's on the instance overview, which the Settings overview's "Instance" row opens. The Settings index shows the overview rows instead; deeper pages lead back through the breadcrumb. Items carry the shell's attention dot ([n66](decisions.md#n66)) when something on their pages needs a look; the overview's rows carry the same dots (the Instance row adds up the instance's pages), since phones hide the list there.
- **Auth screens** (setup, sign-in, second factor, sign-up, reset, verify, invite) share the app's canvas and panel layout (`features/auth/auth-frame.tsx`): the dotted canvas on the left carries the brand and the instance; the left-aligned form occupies a centered column up to 360px wide in a docked surface panel on the right (`clamp(28rem, 40vw, 40rem)`), `--text-xl` titles. The canvas side sets the instance's address as display type fitted to the canvas width with Version, Connection and Hosting grouped on the left under a hairline ([n74](decisions.md#n74)); no decorative illustration (a tile schematic was tried and rejected). Under 56.25rem the canvas folds into a top bar and a footer, and sign-in's "to <host>" lead (hidden on wide screens, where the canvas says it) comes back.
- **Ruled controls** ([n74](decisions.md#n74)), inside `[data-controls="ruled"]` (only the auth frame sets it so far; the rules sit at the end of `forms.module.css` and `button.module.css`): a `FormField` with a text input or code is one squared cell (label 12px `text-2`, value 15px, hint and error inside); stacked fields share their rules; typing frames the cell in 2px ink, an invalid cell has a red edge; a code's six digits are hairline-split columns. Buttons are squared; `block` buttons put the label on the left with a trailing `BarTrail` (Enter key on a submit, arrow otherwise, `features/auth/auth-controls.tsx`), `lg` is 48px. `PasswordInput` says "Caps Lock is on". On sign-in, the input labels are 13px and values are 15px (16px on touch screens). Field text, the submit label and provider icons share a 16px inset. A centered “or” between two hairlines separates password sign-in from the outlined passkey and provider buttons when both methods are available. An app-wide rollout would drop the scope and touch every `FormField` layout that sits fields side by side (settings rows, dialogs, the create panel), the 32px `md` density of tables and toolbars (keep `md` inputs boxed or give the cell a compact size), `SelectInput`/`ComboInput`/`NumberField`/`LabelsInput` (no cell yet), and move `BarTrail` into `Button`.

## Component kit

All interactive behavior comes from `@ui-sdk/react`: dialogs, alert dialogs, drawer, menu, tabs, command, segmented control, switch, select, number input, token input, trigger menu, toast, tooltip, meter, and the core virtualizer and stick-to-bottom behaviors.

| Component | File | Use it for |
|---|---|---|
| `PageHeader` | `page-header.tsx` | Every page. Topbar breadcrumbs (`trail`, `crumb`, `topbarEnd`), title, `status` first in the meta line, `meta` items (separated by dots automatically), `actions` at the right (one primary). `description` exists but most pages shouldn't need it. |
| `Section` | `section.tsx` | A titled region. `description` is a short aside after the title ("5", "last 5 min"); `actions` sits at the end (often a `link muted` "View all"). `layout="aside"` makes ruled settings rows: title and a line on the left, controls on the right. |
| `Tag` | `tag.tsx` | A small outlined label for fixed properties like Protected or Build server; never status. |
| `ResourceTabs` | `resource-tabs.tsx` | The fixed resource tabs (Overview, Deployments, Logs, Terminal, Environment, Domains, Settings) and server tabs. Ink underline on the current tab; the strip scrolls the selected tab into view after every render and resize. `variant="panel"` for the resource panel. |
| `DataTable`, `StackedCell` | `data-table.tsx` | Every list. Ruled rows and unfilled 12px headers share one left edge. Sorting starts at the header and virtualization starts after 50 rows. Keep identifiers intact by scrolling wide tables within their own viewport. `rowHref` makes the first cell a link that covers the row and adds a chevron; `onRowSelect` a button; `selectedKey` marks the row whose details are open (fill, a full-strength chevron and quieter line; no side mark); a table wider than its frame scrolls sideways with its first column pinned; `dense` for small detail tables; `hideOnNarrow` per column; `StackedCell` for a name with a quieter line under it. |
| `DetailList` | `detail-list.tsx` | Facts about one thing as ruled term/value rows. `termWidth`, `columns={2}`. |
| `Status`, `StatusDot`, `Tone` | `status.tsx` | Any state: dot plus sentence. Tones: `success`, `warning`, `danger`, `progress`, `pending`, `idle`. `detail` is the quieter rest of the sentence ("Running, 3 of 3 healthy"); when either part ends with a period they read as two sentences. Never use a dot without words. |
| `UsageMeter` | `meter.tsx` | Usage against capacity: label, reading, 2px track filled in ink, warning or failing color once high. `capacity` for "of 1.5 cores"; `variant="compact"` for table cells. |
| `Sparkline` | `sparkline.tsx` | History under a reading (server CPU, memory, disk over 24 h): one 1.5px line in `text-2` on a hairline baseline, scaled from 0 to a fixed `max` so a quiet day looks quiet. A caption gives the low and high; hovering shows the value and time at that point. Never on its own: it sits beside the `UsageMeter` with the current value. Hidden below two samples. |
| `DeployStages` | `deploy-stages.tsx` | `layout="steps"` for a deploy in progress (a ruled band, stage marks along the top); `layout="proportional"` for a finished deploy: one continuous track, each stage as wide as it took, a failed stage in the failing color, skipped stages folded into the next stage's caption ("Build and push skipped"). |
| `Button`, `buttonClass` | `button.tsx`, `button-class.ts` | `primary` (one per view), `secondary`, `ghost`, `danger-secondary` (a destructive trigger), `danger` (only the confirm inside a confirm dialog). Sizes `sm` 28, `md` 32, `lg` 40; `iconOnly`, `block`. Server components import `buttonClass` from `button-class.ts`. |
| `FormField`, `TextInput`, `SearchInput`, `SelectInput`, `NumberField`, `SwitchField`, `Segmented`, `ReferenceInput` | `forms.tsx` | Label above (500), control, 12px hint, error in the same place. `labelAside` for a link in the label row; `inputSize="lg"` on auth screens. |
| `Notice` | `notice.tsx` | A persistent, framed message about this page: dot and title (500), the quieter detail on its own line under the title, one small action. `dot={false}` for a caution that isn't a state (what a root shell can do). Heading a settings form, it stands 24px above the first row, which then draws no rule. |
| `notify`, `ToastViewport` | `toast.tsx` | Passing confirmations and errors with an optional action. On phones, messages clear the tab bar. On small screens and touch devices the action sits below the message. |
| `TaskDialog`, `DestructiveConfirm` | `dialog.tsx` | A centered form sized to its contents with a sticky footer, expanding to a full-screen sheet on phones. For destructive actions, separate consequences with hairlines and show the exact name in plain monospace. Typing the name arms the button. |
| `ApprovalCard` | `approval-card.tsx` | A pending change: title, requester and facts, Reject and Approve, the change (usually `ChangeList`), and the policy in a sunken footer. `emphasis` gives Approve the view's primary. |
| `ChangeList`, `DiffView` | `diff-view.tsx` | Variable edits as `KEY  old → new`; config files as a one-column line diff with signs and faint tints. |
| `ActivityFeed` | `activity.tsx` | The project's single feed, grouped by day: mono time, sentence with names in 500 or as links to the object. Dots only on events worth a second look (warning, danger, progress). `headingLevel` 2 or 3 for the day labels. |
| `LogViewer` | `log-viewer.tsx` | Build and runtime logs: search with match stepping, a Follow switch that turns off when you scroll up, copy, download, line numbers, UTC timestamps, warning and error tints. Virtualized. |
| `TerminalFrame` | `terminal-frame.tsx` | The frame xterm.js mounts into: target path, connection status, actions. |
| `EmptyState` | `empty-state.tsx` | A ruled band with a title, at most one short sentence, and one primary action (disabled with its reason when the person may not take it; `href` when the fix is a setting elsewhere; none when nothing the person can do would help). |
| `Skeleton`, `SkeletonLines` | `skeleton.tsx` | Loading placeholders in the shape of what's coming. |
| `Copyable`, `Ref` | `copyable.tsx` | Values people copy (IDs, URLs, join commands), inline or as a block; `Ref` for a short mono reference like a commit. |
| `SecretValue` | `secret-value.tsx` | Masked secrets revealed through a server call, hidden again after 30 s. |
| `Hint` | `tooltip.tsx` | A short tooltip with the action's shortcut. |
| `ActionMenu` | `action-menu.tsx` | A row's secondary actions behind one ghost "More actions" button named after the row ("Actions for production"). Destructive items are red and separated; each opens its confirm. |
| `SidePanel` | `side-panel.tsx` | A drawer from the end edge for the details of one row (an audit entry), beside the list it came from. |
| `LabelsInput` | `forms.tsx` | `key=value` labels (server labels, placement) as tokens in a ui-sdk Token Input: space, comma or Enter finishes one, Backspace removes the last, a later `zone=` replaces an earlier one, pasting `zone=ams tier=edge` makes two. Uncontrolled (`defaultValue`, remount with `key` to reload); `onValueChange` gets every label, including one still being typed. |
| `CodeField` | `forms.tsx` | A one-time code (TOTP): one native input drawn as six slots, so paste and autofill work; `onComplete` verifies as soon as the last digit is in. |
| `CheckboxField`, `RadioField` | `forms.tsx` | A checkbox with a label and an optional description line (mono for permission names; `"indeterminate"` for a group's select-all); a few options, all visible, each with a line of explanation. |
| `ComboInput` | `combobox.tsx` | A select you can type into, for long lists (GitHub repositories, time zones): ui-sdk Combobox with the same control and popup styles as `SelectInput`. Put it in a `FormField` (the field names it) or give it `aria-label`; options may carry a quieter `hint` line and `keywords`. |
| `ConfirmDialog` | `dialog.tsx` | A yes/no question for actions that are easy to redo (rotating keys, signing out sessions). Anything that deletes uses `DestructiveConfirm`. |

### API changes in this redesign

- `symbol.tsx` and `contour.tsx` are gone. `StatusSymbol` is now `StatusDot`; `Tone` is exported from `status.tsx`. `Status`'s `size` prop is accepted but no longer changes anything.
- `EmptyState`: `steps` and `seed` removed; `children` is optional.
- `ApprovalCard`: `environment` and `expiresLabel` are optional; new `summary`. The approve button reads "Approve"; a denied reason replaces the policy line in the footer.
- `Button`: new variants `danger-secondary`, size `lg`, prop `block`. `buttonClass` and the variant types also live in `button-class.ts` for server components.
- `DataTable`: new `rowHref`, `dense`, and per-column `hideOnNarrow`; new `StackedCell`. The first cell is no longer forced to inherit weight; it's 500 unless the column is `mono`.
- `PageHeader`: renders the topbar itself (breadcrumbs); new `crumb`, `topbarEnd`, and `TrailItem.locked`. `status` now leads the meta line instead of sitting beside the title.
- `DeployStages`: new `layout`. `UsageMeter`: new `capacity` and `variant`. `DetailList`: new `termWidth`. `FormField`: new `labelAside`. `TextInput`: new `inputSize`; new `SearchInput`.
- `LogViewer`: Follow is a switch (`role="switch"`) instead of a toggle button; the level column is gone (warnings and errors are tinted and announced); new `live` and `fileName`; copy and download.
- `ActivityEntry.tone` is optional. `AppShell` takes an optional `workspace`. `CommandPalette` is now the dialog only; `CommandPaletteTrigger` (`variant="sidebar" | "icon"`) opens it through the controller from `usePaletteController()`.
- New: `EnvironmentBand`, `Tag`, `ChangeList`.

### API changes in Phase 1

- `TaskDialog`: the trigger is optional (open it with `open`/`onOpenChange` from a menu item); `onSubmit` may return `false` to stay open, and a thrown error shows above the buttons in plain language; `submitDisabled`, `size="lg"`, and `footer` (a result step, usually `DialogDone`).
- `DestructiveConfirm`: `description` (soft deletes say how to get it back instead of "can't be undone"), `trigger={false}` with `open`/`onOpenChange`, `triggerLabel`, `triggerSize`, and `disabledReason` (a disabled trigger with the reason beside it). A failed confirm keeps the dialog open and shows the error.
- `DataTable`: `onRowSelect` makes the first cell a button covering the row, for rows that open a `SidePanel` instead of a page.
- `Workspace`: `orgs` takes `{ id, name }` objects as well as strings; new `currentOrgId`, `onSelectOrg`, `onSignOut`. `AppShell`: new `commands`.

### API changes in Phase 2

- New `Sparkline` (`sparkline.tsx`) and `LabelsInput` (`forms.tsx`).
- `ResourceTabs` passes `defaultValue` only when uncontrolled (ui-sdk warned when both were set).
- Polled screens (servers) show a quiet "Updated 8 s ago" in the page head meta, turning to warning text with ", couldn’t refresh" when the last poll failed; the data stays on screen. `usePolling(key, ms)` and `useNow(ms)` in `src/lib/data.ts` drive it.

### API changes in Phase 3

- `TerminalFrame`: new `note` (a quiet line such as "Audited"); the fixed "Recorded to Activity" text is gone, since recording is an instance setting. xterm.js (`@xterm/xterm` 5.5.0 + `@xterm/addon-fit` 0.10.0) mounts through `hostRef`; `features/operations/terminal-session.tsx` has the live session (`TerminalSession`) and the asciicast player (`RecordingPlayer`), themed from the tokens. Dim terminal text uses `--color-text-2` (xterm's half-alpha dim fails AA).
- Live data: `useJsonStream(url, onMessage, { reconnect })` and `socketUrl(path, query)` in `src/lib/stream.ts` for the deploy events, live logs and (directly) terminals.
- Resource pages share one context (`useResource()` in `features/resources/resource-screen.tsx`); each tab is a route. A tab's content takes loaded data as props where the gallery needs populated states (`OverviewView`, `DeploymentTable`, `DeploymentView`).
- Long settings tabs use one `Section layout="aside"` per concern, each with its own Save; saving never redeploys. The header turns "Redeploy" into "Deploy changes" with the count of changes, and the deploy dialog shows the dry-run diff (spec §10).
- Live container data comes from the server's agent; when the server has no connection (`connected_since` is empty) screens say so instead of waiting for the request to time out.

### API changes in Phase 4

- New `ComboInput` (`combobox.tsx`).
- `Workspace`: new `approvals` (`{ count, href }`); while requests wait for the signed-in person, the sidebar lists **Approvals** with the count under Projects. The inbox lives at `/projects/approvals` (Projects context, spec §12 keeps four top-level items) and in the command palette.
- Deployment requests use `RequestCard` (`features/deploy-controls/requests.tsx`) rather than the kit `ApprovalCard`: it needs Cancel, the state after a decision, approvals so far and time left. Same frame, sunken policy footer and type; on phones Approve and Reject sit full width at the bottom of the card (44px), and the config diff opens in the `SidePanel`.
- A rollback runs the target release's image and configuration snapshot; saved variables and settings don't change. While a rollback is current the header's primary is Redeploy (it runs the rolled-back release again), the meta line reads "Rolled back to #1, 2 saved changes not deployed" (the second part opens Deploy changes), and a release newer than the one running reads "Return to #2". The dry run counts changes only against the release that is current now: one fetched before the first deploy finished or before a rollback is dropped and fetched again.
- Deploy, redeploy and rollback go through `ReleaseDialog` (`features/deploy-controls/trigger.tsx`): a `201` shows "Waiting for approval" with a link to the request, and deploy-control refusals (`frozen`, `source_not_allowed`, `policy_violation`, `quota_exceeded`) appear inside the dialog naming the window, source, rule or limit, with the freeze override and emergency rollback only for people who hold those permissions.
- `OverviewView`: new `approvals` slot ("Waiting for approval" cards).

### API changes in Phase 7

- `DestructiveConfirm`: optional `confirmLabel` for a typed value that isn't a name (deleting a Kubeify self-backup types its ID: "Type the backup ID to confirm").
- Backups live under the sidebar's **Backups** with three tabs (`features/backups/frame.tsx`): Overview (health by resource, missed schedules, history), Destinations, and Kubeify itself (instance admins only; the one place for self-backups). Each resource's schedules, point-in-time list and restores are at `/backups/resources/{id}`; the resource's Settings tab has a Backups row linking there, and a database's Overview shows its last backup.
- Restores never start from one click: `RestoreDialog` (`features/backups/restore.tsx`) asks where to (radio), shows what is overwritten and the downtime in order, keeps the safety backup on, and arms the submit only once the target's slug is typed; then it follows the restore until it ends.

### API changes in Phase 9

- Notifications live in one place per scope: organization channels, rules and the delivery log at Settings → Notifications (`features/notifications/org-screen.tsx`), a project's choices at `/projects/{id}/notifications` (linked from the project page), personal email at Account → Notifications. `EventPicker` (`features/notifications/event-picker.tsx`) is the grouped checklist of event kinds (a group's checkbox selects it whole, indeterminate when partly chosen).
- Write-only credentials reuse `WriteOnly` (`features/instance/write-only.tsx`); a generated signing secret is shown once as a `TaskDialog` result step with `Copyable`.
- **Activity** (`features/activity/`): one feed per project at `/projects/{id}/activity`, with Kind, Environment and Who filters kept in the query string (`kind`, `environment`, `actor`), "Show older" cursor paging and "That’s everything." at the end. The project overview shows the latest eight events (`ActivityPreview`) with "View all"; the audit log link lives only on the feed page. Each item is one sentence, "<actor> <verb> <object>", where the object links to where it lives (a deploy to the resource's Deployments, a domain to its Domains tab, a certificate, a backup, a request, an environment's deploy controls). `activityEntry()` in `features/activity/model.tsx` holds the wording; unknown actions fall back to the action name in mono. `ActivityFeed` takes `headingLevel` (2 when the feed is the page's content).
- **Phones and touch screens** (`max-width: 56.25rem` or `pointer: coarse`): `--control-height` becomes 44px, and every kit control follows it (buttons of every size, icon buttons, inputs, selects and options, segmented items, number fields, tabs, sort headers, menu items, nav links, breadcrumbs, copy buttons, the log toolbar). A switch's label row is its 44px target. Standalone `.link`s grow their hit area with `padding-block: 14px; margin-block: -14px`, which moves nothing. `tests/e2e/phase-9-mobile/` checks every main screen at 375px (the drawer at 360px) for sideways scroll, targets under 44px, and axe in both themes.
- **Dialogs on phones** (<768px) are full-screen sheets: the body scrolls, the footer stays at the bottom with full-width 44px buttons.
- Overlays (`DialogContent`, `AlertDialogContent`, `DrawerContent` and their backdrops) carry `data-layer`; the shell's page rules (`.main > :not([data-topbar], [data-layer])`) leave them alone, so a dialog rendered as a direct child of `main` no longer picks up the page gutter and top margin.
- The toast region is labelled "Status messages" (ui-sdk's default, "Notifications", clashed with the Notifications section on a project page).

### API changes in the canvas redesign

- `AppShell`: a rail and a top bar replace the sidebar; `MobileNav` (the drawer) is gone, phones get a tab bar. `SidebarNav` is now `RailNav` and `TabBar`. `CommandPaletteTrigger` has one variant (`topbar`).
- `PageHeader` renders its crumbs and `topbarEnd` into the shell's top bar (`TopbarPortal`), or its own bar outside the shell.
- `PaletteCommand`: new `hint` (a quieter word after the label) and `keys` (shortcut keys to show).
- `DataTable`: new `selectedKey`; row links carry `data-row-key`.
- `ResourceFrame`: new `panel` (`PanelChrome`) renders the resource as the canvas's panel. `DeploymentView`: new `variant="panel"`; `DeploymentTable`: `selectedId`, `onSelect`, `compact`; new `PanelDeploymentsTab` and `PanelDeploymentsView`.
- `ActivityPreview`: `title`, `id`, `limit`. `ProjectRequests`: `id`; `projectRequestsKey()`.
- New: `features/canvas/` (canvas, tiles, layout, table, switchers, phone list, panel), `features/resources/links.tsx`, `lib/media.ts` (`useIsPhone`).

### API changes in the create flow

- New `features/create/` (add panel, ranked list, detection card and `useDetection`, the create → variables → deploy flow with Resume, steps for repositories, images, compose, databases and volumes, the GitHub connect step).
- `ProjectCanvas`: `ghost` (a dashed tile outside the layout and Fit). `CanvasNode`: `services` (a compose stack's, listed on its tile). `PanelShell`: `kind="add"`; Tab wrapping includes `<summary>`. `PendingFocus`: `{ kind: "element" }`. `CanvasQuery`: `add`.
- `SourceDraft`: `builder` (null keeps a stored omitted builder omitted), `buildCommand`, `startCommand`; the full form reads a prefill from the add panel's More options. The command palette returns focus to where it was opened from.

### API changes in the UI flow audit (kit, servers, backups)

- `EnvironmentBand` is removed (the top bar's environment switcher replaced it); `Tag` lives in `tag.tsx`; `EnvironmentSummary` moved to `features/projects/project-overview.tsx` beside `summarize`.
- No side stripes: `DataTable`'s open row, `LogViewer`'s current match and proportional `DeployStages` lost their ink bars. `DeployStage`: new `skipped`.
- `EmptyState`: `action` is optional, and takes `href`. `Notice`: new `dot`. `LoadError`: new `notFound` (`isNotFound`, `NotFoundNotice` in `features/shared/load-error.tsx`).
- The first `Section layout="aside"` of a page or tab has no top rule (the tab strip or page head separates it).
- `LogViewer`: `toolbar` takes the built-in search's place for a page that filters on the server (the Logs tab keeps its filters there, one search box), and `highlight` marks that filter's text. On phones and in a narrow panel the toolbar's first child (the page's search) shares the top row with Follow and download and the rest takes one row below it. `DeployStage.skipped` is required for a skipped stage; the "Skipped" duration text no longer implies it.
- Pages grouped as tabs under one settings entry share its name as their H1: Security (Runtime policy, Audit log, Terminal sessions) and Members (Members, Roles). The tab says which one.
- Permission names (`domain:manage`) never appear in copy outside the role editor and API token scopes: say who can ("Ask an admin to …") or what's missing ("Your role can’t reveal secrets.").
- `addServerHref(purpose?)` (`features/servers/add-intent.ts`) links to `/servers?add=1` (or `?add=builds`); the servers page opens Add server and replaces the address, so Back returns to the link's page. The empty canvas and the empty projects list use it when the org has no server.
- `NewEnvironmentDialog` lives in `features/projects/new-environment.tsx`, shared by the environment switcher and Project settings. Search ranking (`rank`, `rankScore`) lives in `lib/rank.ts`, shared by the add list and the palette.

## Building a new screen

1. Start with `PageHeader`: the breadcrumb trail, the title, the status first in the meta line, two or three facts, and the one primary action (if the view has one). Sentence case.
2. Put the content on the page's one left edge. Use `Section` for each region; the shell spaces top-level blocks 40px apart.
3. If there's a main subject and context about it, use a main column and the 360px aside (`grid-template-columns: minmax(0, 1fr) var(--aside-width)`, gap 48), stacking below 1180px.
4. Lists are `DataTable` (add `rowHref` when a row opens a page); facts are `DetailList`; state is `Status`; usage is `UsageMeter`.
5. Frame only what is one object: an approval, a notice, a log, a terminal, a diff.
6. Empty: `EmptyState` with one primary action and, if it can't work yet, the reason. Loading: `SkeletonLines` or the table's `loading`. Errors: a `Notice` with tone `danger` and a "Try again" action (`LoadError`); a deep link to something missing (404, or an ID the API can't read) gets "<Thing> not found" in the page head and a way back instead (`LoadError`'s `notFound`).
7. Permissions: ask `usePermissions({ orgId, projectId })` (from `GET /me/permissions`) and hide actions the person can't take. When hiding would confuse (a form they can read but not change), show it disabled with a one-line reason instead. The API enforces everything regardless.
8. Check it at 390px, in both themes, with the keyboard, and with `pnpm test:e2e` (axe runs on every page in both themes).

## Design gallery (development only)

`/_gallery` renders every component with sample data, plus screen mocks: first-run setup, sign-in, projects list, the project canvas, the canvas with api open on Overview, api on Deployments with a deploy in progress and its log, servers list and server overview, and the canvas with the add panel (`/_gallery/screens/create`: the ranked list, a detected repository, Resume after a failed step). `/_gallery/screens/resource-sample` and `/_gallery/screens/deployment-sample` render the real Phase 3 resource tabs and deploy page with sample data (release timeline, replicas, deployments, logs, a replayed terminal session, a deploy in progress with its build log and config diff). Two more pages, `/_gallery/screens/server-pool` and `/_gallery/screens/server-host`, render the real Phase 2 server components (`src/features/servers/`) with sample servers, so populated states can be reviewed before an agent joins. Gallery routes use the `.gallery.tsx` extension and only become pages when `next.config.ts` enables them (`pnpm dev`, or `KUBEIFY_GALLERY=1`), so release builds never contain them. Gallery-only code lives in `web/src/gallery/`.

## Screenshots

The canvas redesign's screens are in `docs/screenshots/railway/` (`tests/e2e/railway-screenshots.spec.ts`): the running app with the sample larchwood API from `tests/e2e/support/sample-api.ts` (the agentless e2e backend can't produce running resources or a deploy in flight), dark and light at 1440×900, plus the canvas and the panel at 390. The add-a-resource flow is in `docs/screenshots/railway/create/` (`tests/e2e/create-screenshots.spec.ts`), under the prototype's names.

`pnpm test:e2e` writes the Phase 1 screens (setup, sign-in, projects, settings, instance, account; light and dark, 1440 and 390) to `docs/screenshots/phase-1/`, the Phase 2 server screens to `docs/screenshots/phase-2/` and the Phase 3 resource, deploy, variable, settings and server operations screens to `docs/screenshots/phase-3/` (populated states from the sample-data pages carry `sample` in the file name), the Phase 4 GitHub, deploy controls and approval screens to `docs/screenshots/phase-4/`, the Phase 9 notification and Activity screens (org channels, rules and delivery log, a project's notifications, account notifications, the project feed and a filtered feed) to `docs/screenshots/phase-9/` and every main screen on a phone (375px, light and dark; the drawer at 360px) to `docs/screenshots/phase-9/mobile/`, the Phase 7 backup screens to `docs/screenshots/phase-7/` (populated history from `/_gallery/screens/backups-sample`, `backup-sample`, `resource-backups-sample` and `self-backup-sample`, files named `sample-*`), and the kit and shell to `docs/screenshots/ui/`: every page and gallery mock in light and dark at 1440 (`*-1440.png`) and 390 (`*-390.png`) wide, each kit section, the command palette, the type-the-name confirm, and the phone navigation. The option 01 references are in `docs/design-options/01-mono/shots/`.
