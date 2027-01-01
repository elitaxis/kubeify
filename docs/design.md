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

`pnpm check:contrast` checks 56 pairs in both themes (including the canvas edges on the page and the status dots and stage bar on a tile) (text 4.5:1, control edges, focus and status dots 3:1) and fails the build below AA. Results on this palette, lowest first:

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

Geist and Geist Mono, self-hosted from Fontsource (`@fontsource-variable/geist` and `@fontsource-variable/geist-mono`, 5.3.0, OFL), declared in `web/src/styles/fonts.css` with metric-matched fallbacks and preloaded. A drawn pair, so code values sit on the same x-height as the text around them. Tabular numbers everywhere (`font-variant-numeric: tabular-nums` on `body`).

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
- **Rhythm:** page gutter 32 (16 on phones); page head 32 above, 24 below; 40 between page blocks and between sections; 12 under a section title (title and its actions share one baseline). A settings row (`Section layout="aside"`) is 24 above and 24 below with a rule between, whatever wraps it: a form around the row, or a container with a gap, adds nothing (the shell skips its 40 between wrappers that hold rows, and `Section` zeroes the row gap of its parent). Fields are 16 apart; a field and the actions under it 16; table cells 12 vertical (8 dense), 16 between columns.
- **Radius:** none. Every corner is square: `--radius-xs`, `-sm`, `-md` and `-lg` are all 0 (kept as tokens so a corner can come back in one place). Only `--radius-full` is round, for dots, avatars, the meter and the pulse; a radio stays round. Nothing may look half-converted: new CSS never hard-codes a radius.
- **Elevation:** none in the page. `--shadow-float` only on things that float.
- **Motion:** 120–220ms, `--ease-out`, on color, opacity and small translations. The busy dot pulses; the skeleton breathes. `prefers-reduced-motion` turns all of it off.
- **Layout:** sidebar 232px (`--sidebar-width`) or, collapsed, a 56px rail (`--rail-width`), top bar 48px, content capped at 1264px, a 360px aside column beside the main column (stacks below 1180px). The project canvas fills the area under the top bar; the resource panel takes 45% of it (420–680px). Below 900px the rail becomes a bottom tab bar.

## Theme

Light, dark and system. The choice is stored in `localStorage` (`kubeify-color-scheme`) by ui-sdk's `createColorScheme` and applied by an inline script in `<head>` before first paint (`themeBootScript`), which also points the `theme-color` metas at the explicit choice. Account → Preferences has the switch; the palette has "Change theme…". `tests/e2e/theme.spec.ts` blocks every app chunk and checks the saved theme still applies.

## Mark and site icon

The mark is a cube in two solid pieces, its top lifted off the rest, with no box around it. `BrandMark` (`components/shell/brand.tsx`) draws it beside the name at 28px, in the text color around it. `web/src/assets/icon.svg` is the same path for browser tabs, linked in the head of every page, "Page not found" included (`routes/__root.tsx`); change the two together. It sits on a 16-unit grid with its upright sides on whole units, so they are sharp at 16px. The site icon has a transparent ground and follows the browser's own light or dark, not the app's theme switch, because that is what the tab strip follows: `--color-ink` in both, written as values since a file on its own can't read the tokens. The build gives it a hashed name under `/assets/`, which `kubeify-server` serves as `image/svg+xml` and lets browsers keep.

## Shell

Spec §12 asks for a sidebar; it is labeled by default and collapses to the rail of variation A ([n66](decisions.md#n66)).

- **Sidebar** (232px labeled, or the 56px rail when collapsed; `--color-bg-sunken`, hairline right edge, `aside` named "Sidebar"): the org at the top (the mark and the org's name; a ui-sdk Menu switcher once the person belongs to two or more orgs, per D4), the six sections (Overview, Projects, Servers, Backups, AI chat, Settings) as an 18px icon and its name in one 32px row, and at the foot the API's state (only "API unreachable", when it is), the signed-in account (avatar, name and address; a menu with Account, Preferences, Security, Sign out, and the server's version at the foot) and the collapse toggle. Every row starts with a 2.5rem icon column, so icons stay put while the width animates (`--duration-slow`; none with reduced motion). Collapsed, only icons show; each item's tooltip names it and its chord, and the accessible names don't change. The width is per browser (`data-sidebar` on `<html>`, applied by the boot script before first paint) and toggles with the foot button, `[` and the palette. The current section uses the current fill and full ink at the same 500 weight as its neighbors. On Account pages no section is current and the account gets the fill instead. With single-key shortcuts on, a section's tooltip shows its chord (`G` then `O`, `P`, `S`, `B`, `C`, `,`).
- **Overview** summarizes the organization’s status in the page head, with links to project and resource totals and server availability. People who can create projects get New project there. Needs attention shows problems first, or one quiet line when there are no alerts. The first five alerts and all problems stay visible. When more warnings remain, `View all N` opens the full list grouped by severity in a `SidePanel` drawer without expanding the page vertically. Servers, Backups and Updates and HTTPS certificates share a 360px aside that stacks below the main column under 1180px. Before the first app, a single column leads with the next available action (add a server, create a project or add an app) and keeps alerts and existing projects and servers visible.
- **Attention dots:** a 6px dot after a section's name (on the icon's corner on the rail and the phone tab bar) when something there needs a look — amber for a warning, red for a problem — from `GET /orgs/{id}/attention` (`features/attention/`). The same dot marks the sub-navigation item and the tab whose page shows it (`marksByHref`: each item goes to the longest matching href). The link's accessible name adds "— N items need attention"; the visible name doesn't change. Overview lists them all, problems first, each linking to its page.
- **Top bar** (48px, `<header>`): `org / crumbs` on the left (a top-level page has no trail, so the bar names only the org instead of repeating the title), then the page's own controls, the approvals indicator and search (⌘/Ctrl+K). `PageHeader` renders its breadcrumbs and `topbarEnd` into it (`TopbarPortal`, `components/shell/topbar-slot.tsx`), so pages keep using `trail`. On a project the crumb is a project switcher (it replaced the sidebar's nested project list) followed by the environment switcher. The approvals indicator reads "1 waiting for approval" (A): on a project it opens the approvals and activity panel, elsewhere it links to the inbox and shows only while something waits for the person.
- **Shortcuts** (`components/shell/shell-shortcuts.tsx`): only ones that work are registered and shown: `G` then `O/P/S/B/C/,`, `A` while the indicator shows, `V` while a page has a Canvas/Table switch (not on phones), `N` on a project canvas (the add panel), and ⌘/Ctrl+K. Pages lend the shell their approvals and view handlers with `usePageApprovals` and `usePageView` (`shell-actions.tsx`). Account → Preferences can turn single-key shortcuts off (WCAG 2.1.4; `components/theme/shortcut-keys.ts`, saved like the theme): their keys aren't registered and their hints disappear; ⌘/Ctrl+K stays.
- **Phones (≤900px):** no sidebar; the top bar carries the mark, the crumbs, search (icon) and the account; a bottom tab bar has the same six destinations. Page head actions go full width; optional table columns and meta drop.
- The shell takes an optional `workspace` (org, orgs, projects, server count, approvals, account, `onSelectOrg`, `onSignOut`) and `commands` (palette registrations). The real app's `AppFrame` checks the session, loads the org, permissions and projects, and passes them in through `LiveShell`; the gallery's screen mocks pass sample data through `app/(mock)/layout.gallery.tsx`, and the kit page renders the bare shell.

## Project canvas

The project page (`/projects/{id}?environment=…`, `features/canvas/`) is the environment's resources as a canvas.

- **Tiles:** name, type icon, what's running in mono (the image's tag or the commit), when the running release finished deploying, and the status dot with its sentence; an app's or service's foot ends with its public host name, or "Private" in `text-3` when it has none, or what makes it public without one ("Public on port 8080"), or its name with "Tailscale only" on a second line, from the resource's server-resolved `exposure` (n56). A warm strip says "Deploy waiting for approval" while a request is pending for the resource. While a deploy runs, a stage bar (Waiting, Build, Upload, Start, Healthy) with its elapsed time replaces any spinner; it follows the deploy's events stream (`/deployments/{id}/events`) and falls back to the state the resource list reports.
- **Layout** is deterministic and never stored: apps and cron jobs in columns by dependency depth, a database (or volume) in the column of its right-most dependent, below the apps there and level with them; without edges, a plain grid. No dragging.
- **Edges** come from variable references: an edge A → B when one of A's variables references B (`${{ postgres.DATABASE_URL }}`). They're read from each resource's `/variables` (one small request per resource, refreshed when the environment's resources change). The API doesn't report references inside secret values, so those draw nothing; people without `env:read` see no edges. Compose `depends_on` is between services inside one stack, which is one tile, so it draws nothing between tiles. Edges use `--color-edge`; the open resource's use `--color-edge-active`.
- **Moving around:** drag the background or scroll to pan, Ctrl/⌘+scroll to zoom, the zoom bar's −, + and Fit (Fit uses the area the panel leaves). Arrows move the selection to the nearest tile in that direction; Enter opens; Esc closes. The key hints in the bottom corner show only while a tile or row has keyboard focus.
- **Empty environment:** the canvas header stays (0 resources, New resource; the environment’s name is in the top bar’s switcher, not repeated). The notice under it offers New resource, or "Add a server first" (to Servers) while the org has no server. While the add panel is open the notice steps aside for the ghost tile. An unknown `?environment=` shows the first environment, says so in a toast and fixes the URL. The environment switcher ends with "New environment…" for people who may create one.
- **Canvas / Table** (`V`, the segmented control in the canvas header): the same resources in a `DataTable` (name and image, type, status, depends on, deployed), ending at the panel's edge and scrolling sideways when narrow. ↑/↓ move between rows, Enter opens.
- **Resource panel:** clicking a tile opens the resource in a non-modal panel on the right (45% of the area, 420–680px) with the same sections as the full page. The canvas stays visible and refits. The Overview summarizes the running version and copies. Deployment details and individual copies expand on demand. Copies with problems open automatically. The header holds the name, status, type and image, Roll back (secondary) and Redeploy (the one primary), More actions, Expand (the resource's full page) and Close. Opening focuses the heading; Esc returns focus to the tile. Every tab has a URL: `?environment=production&resource=api&tab=logs` (and `&deployment=…` on Deployments, where the list sits above the picked deploy's stages and live log). Switching tabs pushes, like the full page's tabs, so Back returns to the previous tab; picking another deploy on Deployments replaces. The header's meta line names where the app answers (its own domain, else its generated name, else "Private" with "Generate domain" beside it for people who manage domains; apps are private by default, n56) and the image as `name:tag@digest7` with the full reference behind Copy. `/resources/{id}/…` keep rendering the full page; links and new deploys inside the panel stay in the panel (`features/resources/links.tsx`). Tab content inside the panel uses container queries (`@container resource-panel`): optional table columns drop, settings rows and the overview's two columns stack.
- **Add panel** (`features/create/`): New resource in the canvas header, the empty canvas's action, `N` and the palette's "Add to {environment}" commands open it in the same right-hand slot, in the URL (`&new=` is the list, `&new=github&repo=owner/name`, `&new=database&engine=postgres`, `&new=image|compose|git|volume`): opening pushes and so does going from the list into a step, so Back returns to the list and then closes it; moving between steps replaces. The list groups choices by task. Your own code includes GitHub repositories by latest push and other Git URLs. Ready-made apps covers Docker images and Compose files. Databases and storage includes the database catalogue and shared storage. Search ranks name prefixes, word starts, substrings and hidden keywords in that order. Each choice opens a short form with one primary action. Repositories show what `source/detect` found (Railpack's framework, versions and commands with `$PORT`, or the Dockerfile; problems with their hints) and Deploy stays disabled, with the reason beside it, until the latest detection request for the current repository, branch, root, builder and server settles; a change clears the shown answer and answers to earlier requests are dropped. `&new=github` without a repository is a repository picker (an installation listing none is asked again, then the panel says how to grant access). Folded sections hold build and run (root, builder, Railpack's commands), variables (a pasted `.env`) and the server. Deploy runs create → variables → deploy and shows each step; queued opens the new resource's Deployments tab, a protected environment reads "Request deploy" and shows the request, a refusal (a freeze) keeps the resource and offers Resume, bound to that resource and its environment, which the resource's own panel also offers while it has never deployed. Variable values are kept in memory only; the failed step and the variable names are kept in session storage, so after a reload Resume names the variables that weren't set and asks for them again or deploys without them. A `.env` the server refuses reopens the editor and Resume waits for a change. Field errors from create show at their fields and by path in the footer. A flow that ends after its panel was closed doesn't move the view: a toast links to the resource. A dashed ghost tile mirrors the name where the current view already shows it (also on an empty environment, beside its notice); the view never moves for it. Esc steps back (a filled editor is left first), Ctrl/⌘+Enter submits the visible form, More options opens the full form with what was entered: everything goes over in one session-storage handoff named in the URL (`?prefill=<id>`), written whenever the link is pressed (click, modified or middle click, keyboard, context menu), kept across a reload of the full form and dropped when it's left inside the app; a note says what doesn't carry over (pasted variables, a registry password). SSH repositories are created without a deploy and land on Settings → Repository access with Generate deploy key focused. Without `resource:create` the list says so and who can, instead of hiding. Compose: the server's `compose/validate` decides, problems map to lines of the pasted file, unset variables are asked once; a value used only under a service's `environment` is stored as a secret, any other use (an image tag, a port) as a plain variable, as the server requires. Only content refusals (400/409/422) hold Resume until the variables change; a lost session, a rate limit or a server error keeps it on and says so. Failed GitHub requests show the error with Try again; without `provider:manage` the repository picker says who can sync instead of syncing. On phones the panel is a full-screen modal dialog like the resource panel, without autofocus.
- **Approvals and activity** share the right-hand slot (`A` or the indicator): the project's pending requests as `RequestCard`s (Approve lives here and on the request pages) and the latest events.
- **Phones:** the canvas becomes a list with the approvals on top; the resource panel is a full-screen modal dialog (the rest inert, Tab wraps, Back or the "‹ project / environment" button closes it). Crossing 900px with something open keeps focus on the same control or its counterpart (a tile ↔ its row, otherwise the panel heading), switches the panel's dialog semantics, and folds an open activity panel into the list's approvals.
- **Palette:** the canvas registers the ways to add (New resource… `N`, Deploy a repository, Add each database engine, Run a Docker image, Deploy Docker Compose, a Git URL, a volume; disabled with the reason without `resource:create`), its resources (open), actions (Redeploy and Roll back open the panel with focus on that button, so the dry run is never skipped; Open a terminal), tabs (logs, deployments, variables), environment switches, "Approvals and activity" (A) and "Table view"/"Canvas view" (V, not on phones). The palette keeps the highlighted command by identity: when a command disappears (a resize drops the view toggle) the highlight clears instead of moving. Before anything is typed it shows only Go to, Recent (the last five commands run, kept in this browser) and the current page's own groups; everything the shell registers (projects, every resource the person can see, servers, settings pages, account) is a catalog group, searched once something is typed. Search ranks like the add list (name prefix, then word start, then substring, then keywords and the hint), and groups are ordered by their best match. The shell's resource commands load each project's environments and resources (the canvas's own keys) the first time the palette opens, and yield to the canvas's "open" command for the same resource.
- **Project settings** (`/projects/{id}/settings`) opens from the project’s top bar (a gear on phones), the project switcher or the palette. The project name, short name, description and delete action come first, followed by environments, who can open the project ([Who can open it](#who-can-open-it)), safety rules and limits, notifications, recently deleted environments and resources, and members. The environment table shows a short name column only where it differs from the name.

- **Settings and Account** pages put their own navigation in the page body, under the page head: a 200px list on the left, content on the right (`SubnavBody`, model in `features/settings/nav.ts`). Settings lists the organization's seven places: Overview (`/settings`, each place as a ruled row with what's in it now; the org's own page, `/settings/org`, opens from it), Members (Members and Roles as tabs), GitHub, Notifications, Security (Safety rules, Audit log and Terminal sessions as tabs), Domains and certificates, Image registry and Git; items and tabs need the same permissions as their pages. Kubeify admins also see a "Kubeify" group below it in the same list, on every settings page (Overview, `/settings/instance/overview` with the version and update state, then Kubeify's pages ordered by how often people need them: Sign-in and sign-up, Sign-in providers, Organizations, Email, Addresses, Certificates, Cloudflare, Image registry, Private network, Terminals and logs, Encryption keys, Updates with Kubeify and Security updates as tabs, Audit log; a page's title is its list name); the list never swaps or moves between the two, and the current page is marked in whichever group holds it. Related pages are `ResourceTabs` above the content, never a second list. Theme and single-key shortcuts are Account → Preferences. Every settings address keeps its page. On phones the list is hidden except on an index page, which shows only its own group (`phoneIndex` in the model): Account's on `/account`, Kubeify's on its overview, which the Settings overview's "Kubeify" row opens. The Settings index shows the overview rows instead; deeper pages lead back through the breadcrumb. Items carry the shell's attention dot ([n66](decisions.md#n66)) when something on their pages needs a look; the overview's rows carry the same dots (the Kubeify row adds up Kubeify's pages), since phones hide the list there.
- **Auth screens** (setup, sign-in, second factor, sign-up, reset, verify, invite, and an app asking for access at `/oauth/authorize`) share the app's canvas and panel layout (`features/auth/auth-frame.tsx`): the dotted canvas on the left carries the brand and the instance; the left-aligned form occupies a centered column up to 360px wide (480px for the steps and lists that need it) in a docked surface panel on the right (`clamp(28rem, 40vw, 40rem)`), `--text-xl` titles. The canvas side sets the instance's address as display type fitted to the canvas width with Version and Connection grouped on the left under a hairline ([n74](decisions.md#n74)); no decorative illustration (a tile schematic was tried and rejected). Under 56.25rem the canvas folds into a top bar and a footer, and sign-in's "to <host>" lead (hidden on wide screens, where the canvas says it) comes back.
See [Controls](#controls) for the control language, which is app-wide now.

## Controls

One control language for the whole product ([n91](decisions.md#n91), which brings back [n89](decisions.md#n89) and carries on [n74](decisions.md#n74)'s ruled controls from the sign-in pages): square, ruled, ink. It lives in the kit (`forms.module.css`, `button.module.css`, tokens) and nowhere else; a screen never restyles a control.

- **A field in a form is one cell** (`FormField` around a text, password, textarea, select, combo, number, labels, reference or code-editor control): a 1px `--color-control-edge` frame on `--color-surface`, 12px inset, about 52px tall (`--cell-height`; 56 on touch). The label is inside at the top (12px, `text-2`, 500), the value under it (13px; 16px on touch so iOS doesn't zoom; mono values stay mono). The whole cell is the click target: clicking the label area focuses the control. The hint and the error sit **under** the cell, outside the frame (12px; hint `text-3`, error `bad-text`), so cells side by side stay the same height with tops and bottoms aligned. `labelAside` stays at the end of the label line. A textarea or code editor is the same cell with the label row on top, a hairline, then the text area. A segmented control or a block to copy in a `FormField` gets the label above it (12px, `text-2`) with no frame, on the same grid.
- **Joined cells** (`FieldGroup`, stacked or `direction="row"`): the cells share their borders, and hints and errors sit inside the frame. The sign-in and setup pages use it, and it is there for tight pairs like a host and its port. `FieldRow` puts fields in a row with equal heights and lines an action beside them up with the cells' bottom edge, not their labels; `FieldStack` spaces a form's fields 16 apart.
- **A control with no label** (a toolbar filter, a table filter, `SearchInput`): the same frame and states on one line, `--control-height` tall.
- **States, identical for every field type:** hover, frame `text-2`. Focus (keyboard or typing) and an open select or combobox: a 2px ink frame drawn inside the cell's bounds so nothing shifts, the label turns full ink. Filled: the value in full text color, the placeholder `text-3`. Invalid: a `--color-bad` frame (2px while focused) with the message under it. Disabled: sunken ground, `border-strong` frame, `text-2` value, no hover, `not-allowed`. Read-only: like disabled with selectable text and a normal cursor. Autofill keeps the surface ground. Forced colors keep a visible focus (an outline in place of the inset line).
- **Popups** (select, combobox, token menu, action menu): square, `border-strong`, a 1px gap under the cell, options 32px (44 on touch), the highlighted one on `fill-hover`, the chosen one 500 weight with a check at the end, at least as wide as the cell.
- **Number field:** a cell like the others, the value on the left; the steppers at the right end, split by hairlines.
- **One-time code:** a cell with six hairline-divided digits, the active one on `fill-hover` with a 2px ink rule along its bottom.
- **Buttons:** square, 32px (`sm` 28, `lg` 44, a full-width `lg` is the 48px auth bar), 500 weight, 14px side padding. Primary is solid ink (hover `ink-hover`, pressed a step lighter). Secondary is the surface with a `border-strong` edge, the edge turning ink on hover, `fill-current` pressed. Ghost has no edge, `fill-hover` and full ink on hover, `fill-current` pressed. Danger-secondary has a `bad-text` label, a `bad` edge and a 6% tint on hover. Danger is solid and only in confirm dialogs. Nothing translates when pressed. Focus is a 2px ink ring at a 2px offset. Disabled is never opacity: primary and danger go to `fill-current` with a `text-3` label (at least 3:1), secondary to a transparent ground with its edge, ghost to `text-3`; `disabled`, `aria-disabled` and `data-disabled` all look the same. A key hint inside a button is plain quieter text, not a second box.
- **Pending:** `Button`'s `pending` prop (an action is running). It sets `aria-busy` and `data-pending`, ignores presses and form submits, keeps focus and exact width, keeps the button's colors (it doesn't look disabled) and draws a 2px bar along its bottom edge, the same mark as the deploy stage bar. With reduced motion the bar is static and full width. A label never changes to "Saving…": the bar says it. Every async submit shows it, dialogs' submit and confirm buttons included.
- **Why a button is off:** when the reason isn’t plain from what’s around it, `disabledReason` says it in a tooltip on hover and focus.
- **Segmented control:** hairline-divided cells in one 1px frame; the chosen cell is full ink on `fill-hover` with a 2px ink rule along its bottom inside edge (the mark of tabs and the code field), the others `text-2`, hover full ink. It is as tall as the other standalone controls.
- **Checkbox and switch:** a square box, a square track and thumb, the same 3:1 edge, ink edge on hover, on = ink. A radio stays round. Disabled as above (no opacity).
- **Tabs, nav items, tags, kbd, copy buttons, the stepper, chevrons, the dialog close and "More actions"** share the corner, the hover fill (`fill-hover`), the focus ring and the pressed fill (`fill-current`).
- **Settings save row** (`SaveBar`): appears under the section's fields once something in it changed, with a ghost Discard. It also says how the save went: "Saved" (and when it takes effect, if the page can't show that) in the buttons' place until the next change, or why it couldn't be saved under them. A result belongs to the save it came from: `const attempt = startSave(event)` (`save-result.ts`) first thing in the submit handler, then `attempt.saved(note?)` or `attempt.failed(message, fieldErrors?)`; both are read out. Two saves at once each answer on their own row. Once the row is gone (another page was opened) the result is a toast that names what was saved: "Couldn’t save “How long to keep”". Field errors the form shows aren't repeated on the row; one for a field the form doesn't have is said there. Extra actions of the section are always shown. Without permission to edit, the row is gone.
- The gallery's Actions and Forms sections show every control in every state (rest, hover, pressed, focus, filled, disabled, read-only, invalid, pending) on one page; hover and focus are forced there with `data-force` and `data-force-*` attributes that nothing else sets.

### Toasts

`notify.success/error/warning/info/promise` (`toast.tsx`). A toast is for what happened **somewhere else, later, or out of sight**. Pick by where the result shows:

| What happened | Say it with |
|---|---|
| A row appeared, changed or went; a switch flipped; a dialog closed onto what it changed; the app moved to the new page | nothing to see: `announce("Added api")` (`announce.ts`) tells a screen reader |
| A settings form was saved, or couldn't be | the form's own save row, through `startSave`; a toast by itself once that row is gone |
| A field or a form in a dialog is wrong | the field's `error`, or the thrown error above the dialog's buttons |
| Work started that shows on another page, or in the background | `notify.success`, with a link to it ("View deploy #12", "See its runs") |
| Something was deleted and can be restored | `notify.success` with **Undo**, only where the API really restores it (a project, a resource) and to someone who may (deleting and restoring are one permission). The result is a toast too, and says what restoring doesn't do: "Restored api. Start it to put it back online." (`restoreResource`) |
| A menu or row action that takes a while (a restart, a test) | `notify.promise`: loading, then the result in the same toast; a failure comes back as a new one if the first was dismissed |
| An inline action failed and nothing on the page can hold the reason | `notify.error` |
| Something was copied | the copy button itself |

- **Anatomy:** a status mark (icon in the status color), the title (500), one line of detail, one action, and Dismiss at the end of the title's line. Dismiss has its place whether it shows or not: it shows while the pointer or focus is in the toast, always on an error and on touch screens (44px target), where the action goes under the words.
- **Time:** 4 s for success (7 with an action), 8 for a warning, 10 for an error, longer for longer text. Every timer stops while the pointer or focus is in the toasts or the window is in the background. A loading toast stays until it turns into its result.
- **Repeats:** the same words are one toast whose time starts again, never a stack of copies (pass an `id` to replace a toast whose words change).
- **Place:** bottom right, three at most, stacked; hover, focus or F6 opens the stack, Escape or a swipe dismisses. It never covers something to press: bars at the bottom of the window carry `data-toast-clear` (dialog footers, the create panel's footer, the chat composer, the save row, submit bars) and the toasts move above whichever they would cover; on phones they sit above the tab bar.

## Component kit

All interactive behavior comes from `@ui-sdk/react`: dialogs, alert dialogs, drawer, menu, tabs, command, segmented control, switch, select, number input, token input, trigger menu, toast, tooltip, meter, and the core virtualizer and stick-to-bottom behaviors.

| Component | File | Use it for |
|---|---|---|
| `PageHeader` | `page-header.tsx` | Every page. Topbar breadcrumbs (`trail`, `crumb`, `topbarEnd`), title, `status` first in the meta line, `meta` items (separated by dots automatically), `actions` at the right (one primary). `description` exists but most pages shouldn't need it. |
| `Section` | `section.tsx` | A titled region. `description` is a short aside after the title ("5", "last 5 min"); `actions` sits at the end (often a `link muted` "View all"). `layout="aside"` makes ruled settings rows: title and a line on the left, controls on the right. |
| `Tag` | `tag.tsx` | A small outlined label for fixed properties like Protected or Build server; never status. |
| `ResourceTabs` | `resource-tabs.tsx` | Resources show Overview, Deployments, Domains, Troubleshoot (Logs and Terminal), Security and Settings (General and Variables). Storage only needs Overview and Settings. On narrow screens the six tabs wrap into two rows. Server tabs remain Overview, Apps, Updates, Terminal and Settings. `tabValue` maps labels to their existing addresses. Variables uses `/environment` and Apps uses `/workloads`. |
| `DataTable`, `StackedCell` | `data-table.tsx` | Every list. Ruled rows and unfilled 12px headers share one left edge. Sorting starts at the header and virtualization starts after 50 rows. Keep identifiers intact by scrolling wide tables within their own viewport. `rowLink` makes the first cell a link that covers the row and adds a chevron; `onRowSelect` a button; `selectedKey` marks the row whose details are open (fill, a full-strength chevron and quieter line; no side mark); a table wider than its frame scrolls sideways with its first column pinned; `dense` for small detail tables; `hideOnNarrow` per column; `StackedCell` for a name with a quieter line under it. |
| `DetailList` | `detail-list.tsx` | Facts about one thing as ruled term/value rows. `termWidth`, `columns={2}`. |
| `Status`, `StatusDot`, `Tone` | `status.tsx` | Any state: dot plus sentence. Tones: `success`, `warning`, `danger`, `progress`, `pending`, `idle`. `detail` is the quieter rest of the sentence ("Running, 3 of 3 healthy"); when either part ends with a period they read as two sentences. Never use a dot without words. |
| `UsageMeter` | `meter.tsx` | Usage against capacity: label, reading, 2px track filled in ink, warning or failing color once high. `capacity` for "of 1.5 cores"; `variant="compact"` for table cells. |
| `Sparkline` | `sparkline.tsx` | History under a reading (server CPU, memory, disk over 24 h): one 1.5px line in `text-2` on a hairline baseline, scaled from 0 to a fixed `max` so a quiet day looks quiet. A caption gives the low and high; hovering shows the value and time at that point. Never on its own: it sits beside the `UsageMeter` with the current value. Hidden below two samples. |
| `DeployStages` | `deploy-stages.tsx` | `layout="steps"` for a deploy in progress (a ruled band, stage marks along the top); `layout="proportional"` for a finished deploy: one continuous track, each stage as wide as it took, a failed stage in the failing color, skipped stages folded into the next stage's caption ("Build and push skipped"). |
| `Button`, `buttonClass` | `button.tsx`, `button-class.ts` | `primary` (one per view), `secondary`, `ghost`, `danger-secondary` (a destructive trigger), `danger` (only the confirm inside a confirm dialog). Sizes `sm` 28, `md` 32, `lg` 44; `iconOnly`, `block` (a full-width `lg` is the 48px auth bar); `pending` while an action runs. Server components import `buttonClass` from `button-class.ts`. |
| `SaveBar`, `startSave` | `save-bar.tsx`, `save-result.ts` | The row under a settings form's fields: Save and a ghost Discard once something changed (`dirty`), Save shows `pending`, then "Saved" or the reason it couldn't. `onDiscard` resets the draft, `primary` makes Save solid, `saveDisabled`, `saveLabel`, other actions as children (always shown), `canEdit={false}` hides it. |
| `FormField`, `TextInput`, `SearchInput`, `SelectInput`, `NumberField`, `SwitchField`, `Segmented`, `ReferenceInput`, `CodeEditor` | `forms.tsx` | One cell: label inside at the top, control under it, hint and error under the cell ([Controls](#controls)). `labelAside` for a link in the label row; `fit` for a field that keeps its own width in a row; `inputSize="lg"` on auth screens. `CodeEditor` is the multi-line field for code, configuration and pasted text (`rows` sets its height; mono by default). |
| `FieldGroup`, `FieldRow`, `FieldStack`, `FilePicker` | `forms.tsx` | `FieldGroup`: cells that share their borders (`direction="row"` for a host and its port). `FieldRow`: fields in a row with equal heights and a button lined up with the cells' bottom edge. `FieldStack`: fields 16 apart. `FilePicker`: reads a file into text, drawn as a button. |
| `Notice` | `notice.tsx` | A persistent, framed message about this page: dot and title (500), the quieter detail on its own line under the title, one small action. `dot={false}` for a caution that isn't a state (what a root shell can do). Heading a settings form, it stands 24px above the first row, which then draws no rule. |
| `notify`, `ToastViewport` | `toast.tsx` | What happened somewhere else, later or out of sight ([Toasts](#toasts)). |
| `TaskDialog`, `DestructiveConfirm` | `dialog.tsx` | A centered form sized to its contents with a sticky footer, expanding to a full-screen sheet on phones. For destructive actions, separate consequences with hairlines and show the exact name in plain monospace. Typing the name arms the button and Enter presses it. |
| `ApprovalCard` | `approval-card.tsx` | A pending change: title, requester and facts, Reject and Approve, the change (usually `ChangeList`), and the policy in a sunken footer. `emphasis` gives Approve the view's primary. |
| `ChangeList`, `DiffView` | `diff-view.tsx` | Variable edits as `KEY  old → new`; config files as a one-column line diff with signs and faint tints. |
| `ActivityFeed` | `activity.tsx` | The project's single feed, grouped by day: mono time, sentence with names in 500 or as links to the object. Dots only on events worth a second look (warning, danger, progress). `headingLevel` 2 or 3 for the day labels. |
| `LogViewer` | `log-viewer.tsx` | Build and runtime logs: search with match stepping, a Follow switch that turns off when you scroll up, copy, download, line numbers, UTC timestamps, warning and error tints. Virtualized. |
| `TerminalFrame` | `terminal-frame.tsx` | The frame xterm.js mounts into: target path, connection status, actions. |
| `EmptyState` | `empty-state.tsx` | A ruled band with a title, at most one short sentence, and one primary action (`secondary` when the page has its primary already; disabled with its reason when the person may not take it; `href` when the fix is a setting elsewhere; none when nothing the person can do would help). Under a Section's own title it is only its sentence and action. |
| `Disclosure` | `disclosure.tsx` | Rarely used or technical content behind one plainly worded line (`title`, a quieter `summary`); `defaultOpen` when anything inside is required, invalid or already set. |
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
- The resource **Settings** tab is one page in plain-worded groups (Basics, What it runs, Where and how much, Traffic and health, Storage and files, Before and after deploys, Scheduled jobs, Automatic updates, Backups, Cluster options with “Advanced” for patches and generated YAML, Delete) with a sticky list of the groups beside them (a row of links on narrow screens and in the canvas panel). Each group is anchored (`#settings-<group>`); sections inside keep their own ids (`#repository`, `#build-title`). “Changes to how it runs apply with the next deploy” is said once at the top. The New resource form uses the same words, with Ports and health check, Copies and limits, Storage and files and Commands each behind a disclosure.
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
- Backups live under the sidebar's **Backups** with three tabs (`features/backups/frame.tsx`): Overview (one table of resources with their schedules and last backup, missed backups, history), Destinations, and Kubeify (Kubeify admins only; Kubeify’s own backups, recovery key and restore commands, the one place for self-backups). Each resource's schedules, point-in-time list and restores are at `/backups/resources/{id}`; the resource's Settings tab has a Backups row linking there, and a database's Overview shows its last backup.
- Restores never start from one click: `RestoreDialog` (`features/backups/restore.tsx`) asks where to (radio), shows what is overwritten and the downtime in order, keeps the safety backup on, and arms the submit only once the target's slug is typed; then it follows the restore until it ends.

### API changes in Phase 9

- Notifications live in one place per scope: organization channels, events by channel and the sent messages list at Settings → Notifications (`features/notifications/org-screen.tsx`), a project's choices at `/projects/{id}/notifications` (linked from the project page), personal email at Account → Notifications. `EventPicker` (`features/notifications/event-picker.tsx`) is the grouped checklist of event kinds (a group's checkbox selects it whole, indeterminate when partly chosen).
- Write-only credentials reuse `WriteOnly` (`features/instance/write-only.tsx`); a generated signing secret is shown once as a `TaskDialog` result step with `Copyable`.
- **Activity** (`features/activity/`): one feed per project at `/projects/{id}/activity`, with Kind, Environment and Who filters kept in the query string (`kind`, `environment`, `actor`), "Show older" cursor paging and "That’s everything." at the end. The project overview shows the latest eight events (`ActivityPreview`) with "View all"; the audit log link lives only on the feed page. Each item is one sentence, "<actor> <verb> <object>", where the object links to where it lives (a deploy to the resource's Deployments, a domain to its Domains tab, a certificate, a backup, a request, an environment's deploy controls). `activityEntry()` in `features/activity/model.tsx` holds the wording; `features/activity/actions.ts` is the one readable map of every recorded action (also used by the audit log, with a words-from-the-identifier fallback for unknown ones). `ActivityFeed` takes `headingLevel` (2 when the feed is the page's content).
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

### API changes in the controls rollout

- `Button`: new `pending`; `sm` 28, `md` 32, `lg` 44. Replace `disabled={x || saving} aria-busy={saving || undefined}` with `pending={saving}` and drop "Saving…" label swaps.
- New `SaveBar` (`save-bar.tsx`) for every settings form with a dirty check; the local `SaveRow`s and the disabled Save buttons are gone.
- `forms.tsx`: `FormField` renders one cell (new `fit`); new `FieldGroup`, `FieldRow`, `FieldStack`, `CodeEditor` (replaces raw `<textarea>` and the features' `.code` classes) and `FilePicker` (replaces `<input type="file">`). `Segmented` has no sliding indicator any more. `useIsInCell()` tells a popup to clear the cell's frame.
- `data-controls="ruled"` is gone; the sign-in pages use `FieldGroup` and `inputSize="lg"`. `--radius-xs/sm/md/lg` are 0; new `--cell-height`.
- `ResourceTabs`: the labels are Variables and Apps; `tabValue(label)` gives the address.
- Stage names are Waiting, Build, Upload, Start, Healthy.
- Server Overview reads Usage, What it’s for, Connection, Recent events, then one "Technical details" disclosure (Private network, Firewall, System). It opens by itself, and a notice at the top says what to do, only when something there needs attention. The Updates tab opens with one summary notice (security updates, restart, last check) instead of one notice per fact; "The server isn’t connected" leads it when that applies.

### API changes with the save results and toasts

- `notify` is typed by the app: repeats collapse, durations follow the type and the length. `data-toast-clear` marks a bar the toasts must not cover. `notify.promise`'s result may say it failed (`type: "error"`).
- New `startSave` (`save-result.ts`), `announce` (`announce.ts`) and `Button`'s `disabledReason`.
- Forms that start from stored values sit in `KeepDraft` (`keep-draft.tsx`) with what they start from as its `version`, not under a `key`: they are drawn again when that changes, but never over edits that aren't saved. Saving one section leaves the others' edits alone, and typing on during a save is kept.
- `TaskDialog`’s `onSubmit` may return `{ refused: error }` when the form shows the error at its fields; whatever no field shows is said above the buttons. Closing a dialog gives the focus back to what opened it.
- A resource is changed only through `updateResource` (`features/resources/update-resource.ts`): one change at a time, each made on what is stored at that moment.

## Who can open it

A domain is **Public** or **Tailscale only**, and a project can make all of its domains Tailscale only ([n94](decisions.md#n94)). The same words are used wherever a name shows, and a name only the Tailscale network opens is never called public. The shared text is in `features/resources/tailscale.ts` (no React; unit-tested), the shared parts in `tailscale-parts.tsx`.

- **Domain dialog:** "Who can open it" is a `RadioField` above the folds, each option with one line. Choosing Tailscale only shows what the name needs right under it (the server's addresses to copy, and that HTTPS needs a DNS provider or your own certificate) and takes the Cloudflare choice away. When the project decides, a framed line says so in place of the choice, with a link to the project's settings. An option that can't be used says why in its own line.
- **Where a name shows:** a `Tag` beside it in the domains table, "· Tailscale only" in the resource's head, a second line on the canvas tile. Public wins: a resource with a public name or port reads as public.
- **When nobody can open it** the cause is usually one server, so the Domains tab says it once, in a `Notice` above the table that names the server, the command to run and the names it is about; each row only says "Can’t be reached now". Overview says both in its Access row.
- **Project switch** (`features/projects/project-access.tsx`): both ways ask first. On lists the names that leave the internet. Off is the risky way: it lists every name that becomes public, its button counts them ("Make 3 names public"), and it stays disabled until the list is known. What stands in the way of turning it on stays on the page under the switch, each row a link to where it is turned off.
- **What the project rules out** (a published port, a public database, customer domains) stays in its place, disabled, with the reason and a link to the project's settings beside it. Something that is open already can still be closed.
- **Server Overview** has a small Tailscale section: state, addresses, MagicDNS name, and what to run when it isn't ready. It isn't the private network under Technical details, which is Kubeify's own.

`RadioField` takes `error` (a refused choice). `ConfirmDialog` takes `confirmDisabled`, for a question whose list is still loading. A dialog opened from inside a `Section` is rendered outside it: the section spaces its children, which moves a centered dialog.

## Words

Test for every string: would someone who has never written code understand what this is, or what will happen if they press it? If not, rewrite it.

### Rules
1. Say what a thing is for or what will happen, in everyday words. Lead with the outcome, not the mechanism. Drop mechanism the person can't act on.
2. One idea, said once. A description never repeats its heading or label. If a label is clear, delete the description. Don't state in a banner what the page already shows.
3. Short: labels 1–4 words, descriptions one sentence (two only when a real consequence needs it). Long explanations shrink to the one thing the person must know to decide.
4. Sentence case. No Title Case, exclamation marks, emoji, "please", "simply", "easily", "seamless", "powerful", "Oops", "successfully". Use ’ “ ” … as the app does. No em dashes in sentences: use a full stop, comma or colon.
5. Buttons are verb + object ("Save schedule", "Delete backup"). A plain "Save" is fine when the section names the thing. The confirm button repeats the action, never "OK"/"Yes".
6. Confirmations: title asks the question, body says what stops working, what is kept, and whether it can be undone.
7. Errors: what went wrong, then what to do next. No codes, HTTP numbers, exception names, job IDs or field paths as the message. Something the person may need to quote to support can stay as a quieter mono detail.
8. Empty states: what will appear here and how to get the first one, one short sentence + one action.
9. Raw identifiers (UUIDs, hashes, internal enum words, config keys) are never the main text. Show them only where copying them is the point (a Details list, a Copy button), labelled in plain words. Unknown enum values from the API get a readable fallback (words, not snake_case).
10. Units in words where there's room: "seconds" not "(s)". "Leave empty for no limit" not "Empty: no limit".
11. Keep a technical name only when the person has to match it with something outside Kubeify: a product (Docker, GitHub, Cloudflare, PostgreSQL), a DNS record type, a field or permission name on another company's site, a command to run, a file name. Then say in plain words what to do with it, and put the technical name second: "Wait for the main Kubeify server", "Exact version (digest)". At most once per screen.
12. Never change: commands, code samples, API payload keys, URLs, file names, permission identifiers sent to the API, or numbers/limits/behaviour described. Rewording must stay true. If unsure what something does, read the code (or the Rust handler in ../crates) before rewriting it. Never drop a warning about data loss, public exposure, downtime, cost or irreversibility: make it clearer.

### Glossary (use these everywhere, exactly)
| Don't show | Show |
|---|---|
| instance (the Kubeify install) | "this Kubeify" in sentences; the settings group is "Kubeify" |
| instance admin | Kubeify admin |
| org | organization |
| slug | "Short name" (description, where needed: "Used in web addresses and commands." For an app: "Other apps in this environment connect to it by this name.") |
| resource | keep "resource" as the umbrella noun, but prefer the concrete word (app, database, scheduled job, storage) when known |
| Service (kind) | Background service |
| Volume (kind) / volumes | Storage / "storage volume" in sentences |
| mount, mount path | "Folder in the app" / "use in an app" |
| Environment tab, environment variables, secrets | Settings → Variables (address stays /environment). "Secret" is fine. |
| workload(s) | apps / "apps and databases" / "running apps" |
| container | "app" or "copy" in prose; a table of actual Docker containers may say "Containers" |
| replica(s) | copy / copies ("3 copies running") |
| release | version ("Running version") |
| rollout, roll out | "update" / "starting the new version" |
| Deploy, redeploy, roll back | keep |
| pod | copy (pod) once, then copy |
| node | server (in a cluster) |
| cordon / uncordon / drain | "Pause new apps" / "Resume new apps" / "Move apps off" |
| namespace, PodDisruptionBudget, DaemonSet, CRD, etcd quorum… | plain description of the effect; the technical name only in Details values |
| control plane, control-plane host | "the main Kubeify server" |
| agent | "the Kubeify agent" once with meaning ("Kubeify's helper program on the server"), or simply "the server isn't connected" |
| edge router, Traefik, ingress | "web traffic" / "Kubeify's web router" ("ingress host name" → "Shared address for all servers") |
| tailnet (who can open a name) | "your Tailscale network", with "(tailnet)" once where the choice is explained |
| mesh, overlay, WireGuard peers, tailnet (between servers) | "private network" (provider names WireGuard/Tailscale stay as values); peer → "other server"; handshake → "last contact" |
| host shell / root shell | "Server terminal" ("full administrator access to the server") |
| host name | "server name" or "web address", whichever it is |
| registry | "image registry" the first time ("where app images are stored") |
| digest, pinned by digest | "exact version" |
| image tag | version tag |
| build context / target stage / build args | "Folder to build from" / "Build stage" / "Build settings" |
| Railpack | "Automatic (Railpack)" |
| CNAME/A/AAAA/TXT | keep the record type, always with where to add it ("at your domain provider") |
| TLS, SSL certificate | "HTTPS certificate"; TLS (database) → "encrypted connections" |
| ACME, CA, issuer | "certificate provider" ("Let's Encrypt" by name when it is that) |
| DNS-01 / HTTP-01 | "By DNS record" / "By web request" |
| EAB key ID / HMAC | "Provider account ID (EAB key ID)" / "Provider account key (EAB HMAC key)" |
| wildcard base, base domain | "Domain for generated addresses" |
| sslip.io-style names | "Instant addresses (sslip.io)" |
| proxied / DNS only | "Through Cloudflare" / "Direct (DNS only)" |
| middleware(s) | "Access rule(s)" |
| forward auth / basic auth / IP allowlist / rate limit / headers / redirect | "Sign-in service" / "Password prompt" / "Allowed IP addresses" / "Request limit" / "HTTP headers" / "Redirect" |
| burst | "Short bursts up to" |
| 401, 403, 429, 5xx | "is refused" / "is blocked" / "server errors" |
| runtime policy | "Safety rules" |
| quota | "Limits" |
| freeze window | "Deploy freeze" |
| privileged container, host path, Docker socket, host network | what it lets the app do ("full control of the server", "read and write folders on the server", "control Docker on the server", "use the server's network directly") with the term in parentheses in Safety rules |
| garbage collection | "Clean up old images" |
| prune | "Free up disk space" |
| retention | "How long to keep …" |
| dump / logical dump | "Database export" |
| archive (volume) | "Copy of the files" |
| CSI snapshot | "Cluster snapshot" |
| artifact, checksum, plaintext SHA-256 | "File" / "Fingerprint (SHA-256)" |
| maintenance window | keep |
| p50 / p95 | "Typical" / "Slowest 5%" |
| cache hit rate, cached steps | "Reused from earlier builds" |
| scopes | permissions |
| payload | contents |
| CLI | "command line" |
| audited | "recorded in the audit log" |
| cron syntax | "schedule" with the plain-language reading shown under it; five-field format explained in words with an example |
| exit code | "Finished with an error (code 1)" |
| stdout/stderr | "Output" / "Errors" |
| idempotent, reconcile, drift, provision, enroll, revision | "try again" / "sync" / "changed outside Kubeify" / "set up" / "add, join" / (drop) |
| Deploy stages Queued, Build, Push, Roll out, Healthy | Waiting, Build, Upload, Start, Healthy |

"Ask an admin": say which one: "Ask an organization admin", "Ask a Kubeify admin".
Strings that come from the API (`detail`, `message`, `summary`) are shown as they are; where the API also sends a `code`, prefer a plain sentence mapped by code in the UI and fall back to the API's text.

## Building a new screen

1. Start with `PageHeader`: the breadcrumb trail, the title, the status first in the meta line, two or three facts, and the one primary action (if the view has one). Sentence case.
2. Put the content on the page's one left edge. Use `Section` for each region; the shell spaces top-level blocks 40px apart.
3. If there's a main subject and context about it, use a main column and the 360px aside (`grid-template-columns: minmax(0, 1fr) var(--aside-width)`, gap 48), stacking below 1180px.
4. Lists are `DataTable` (add `rowLink` when a row opens a page); facts are `DetailList`; state is `Status`; usage is `UsageMeter`.
5. Frame only what is one object: an approval, a notice, a log, a terminal, a diff.
6. Empty: `EmptyState` with one primary action and, if it can't work yet, the reason. Loading: `SkeletonLines` or the table's `loading`. Errors: a `Notice` with tone `danger` and a "Try again" action (`LoadError`); a deep link to something missing (404, or an ID the API can't read) gets "<Thing> not found" in the page head and a way back instead (`LoadError`'s `notFound`).
7. Permissions: ask `usePermissions({ orgId, projectId })` (from `GET /me/permissions`) and hide actions the person can't take. When hiding would confuse (a form they can read but not change), show it disabled with a one-line reason instead. The API enforces everything regardless.
8. Check it at 390px, in both themes, with the keyboard, and with `pnpm test:e2e` (axe runs on every page in both themes).

## Design gallery (development only)

`/_gallery` renders every component with sample data, plus screen mocks: first-run setup, sign-in, projects list, the project canvas, the canvas with api open on Overview, api on Deployments with a deploy in progress and its log, servers list and server overview, and the canvas with the add panel (`/_gallery/screens/create`: the ranked list, a detected repository, Resume after a failed step). `/_gallery/screens/resource-sample` and `/_gallery/screens/deployment-sample` render the real Phase 3 resource tabs and deploy page with sample data (release timeline, replicas, deployments, logs, a replayed terminal session, a deploy in progress with its build log and config diff). Two more pages, `/_gallery/screens/server-pool` and `/_gallery/screens/server-host`, render the real Phase 2 server components (`src/features/servers/`) with sample servers, so populated states can be reviewed before an agent joins. Gallery routes (`web/src/routes/[_]gallery`, `_kit`, `_mock`) only become pages when `web/vite.config.ts` enables them (`pnpm dev`, or `KUBEIFY_GALLERY=1`), so release builds never contain them. Gallery-only code lives in `web/src/gallery/`.

## Screenshots

The canvas redesign's screens are in `docs/screenshots/railway/` (`tests/e2e/railway-screenshots.spec.ts`): the running app with the sample larchwood API from `tests/e2e/support/sample-api.ts` (the agentless e2e backend can't produce running resources or a deploy in flight), dark and light at 1440×900, plus the canvas and the panel at 390. The add-a-resource flow is in `docs/screenshots/railway/create/` (`tests/e2e/create-screenshots.spec.ts`), under the prototype's names.

`pnpm test:e2e` writes the Phase 1 screens (setup, sign-in, projects, settings, instance, account; light and dark, 1440 and 390) to `docs/screenshots/phase-1/`, the Phase 2 server screens to `docs/screenshots/phase-2/` and the Phase 3 resource, deploy, variable, settings and server operations screens to `docs/screenshots/phase-3/` (populated states from the sample-data pages carry `sample` in the file name), the Phase 4 GitHub, deploy controls and approval screens to `docs/screenshots/phase-4/`, the Phase 9 notification and Activity screens (org channels, rules and delivery log, a project's notifications, account notifications, the project feed and a filtered feed) to `docs/screenshots/phase-9/` and every main screen on a phone (375px, light and dark; the drawer at 360px) to `docs/screenshots/phase-9/mobile/`, the Phase 7 backup screens to `docs/screenshots/phase-7/` (populated history from `/_gallery/screens/backups-sample`, `backup-sample`, `resource-backups-sample` and `self-backup-sample`, files named `sample-*`), and the kit and shell to `docs/screenshots/ui/`: every page and gallery mock in light and dark at 1440 (`*-1440.png`) and 390 (`*-390.png`) wide, each kit section, the command palette, the type-the-name confirm, and the phone navigation. The option 01 references are in `docs/design-options/01-mono/shots/`.
