# Kubeify design system

Kubeify is where people check on and change production running on servers they own. This file is the design authority for the dashboard: the principles, the tokens in `web/src/styles/tokens.css`, the shell, and the component kit in `web/src/components/ui/`. When this file and the tokens disagree, the tokens win; fix this file.

The direction is option 01, "Swiss monochrome" (`docs/design-options/01-mono/`), chosen by the owner. Every component is rendered with sample data at `/_gallery` (development builds, or any build with `KUBEIFY_GALLERY=1`).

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
| `--color-bg-sunken` | `#F5F5F3` | `#141413` | Sidebar, phone bar, frame toolbars, approval and dialog footers |
| `--color-surface` | `#FFFFFF` | `#171716` | Inputs, buttons, frames, popups, dialogs |
| `--color-fill-hover` | `#F0F0EE` | `#1B1B1A` | Hover, current nav item, highlighted option, selected segment |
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

Two deliberate changes from option 01, both for WCAG: `--color-text-3` is `#6B6B66` instead of `#6E6E69` (01's value is 4.49:1 on the hover fill), and text inputs and the switch track use `--color-control-edge` instead of `#D3D3CF`, because an input's edge is what identifies it (WCAG 1.4.11, 3:1). Buttons keep the light 01 edge: their label identifies them.

### Contrast (WCAG 2.2 AA)

`pnpm check:contrast` checks 34 pairs in both themes (text 4.5:1, control edges, focus and status dots 3:1) and fails the build below AA. Results on this palette, lowest first:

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
| `warn` on `bg-sunken` (dot) | 3.65 | 8.31 |

Run `pnpm check:contrast --markdown` for every pair. Log and diff tints are 8% mixes of the status color, which keep line numbers and timestamps above 4.5:1 in both themes.

## Type

Geist and Geist Mono, self-hosted from Fontsource (`@fontsource-variable/geist` and `@fontsource-variable/geist-mono`, 5.3.0, OFL), loaded with `next/font/local`. A drawn pair, so code values sit on the same x-height as the text around them. Tabular numbers everywhere (`font-variant-numeric: tabular-nums` on `body`).

One scale:

| Token | Size / line | Weight | Use |
|---|---|---|---|
| `--text-xl` | 24 / 32 | 600, −0.02em | Sign-in and setup titles only |
| `--text-lg` | 20 / 28 | 600, −0.015em | Page title |
| `--text-md` | 15 / 24 | 600 | Dialog and empty-state titles, palette input |
| `--text-sm` | 13 / 20 | 400; 500 labels and names; 600 section titles | Body, controls, tables, nav |
| `--text-xs` | 12 / 16 | 400–500 | Column headers, hints, day labels, tags, kbd |
| `--text-mono` | 12 / 20 | 400 | Images, commits, IDs, addresses, logs (`.mono`) |

## Space, radius, elevation, motion

- **Space:** an 8px grid with a 4px half step: `--space-1` 4, `-2` 8, `-3` 12, `-4` 16, `-5` 24, `-6` 32, `-7` 40, `-8` 48, `-9` 64.
- **Rhythm:** page gutter 32 (16 on phones); page head 32 above, 24 below; 40 between page blocks and between sections; 12 under a section title; table cells 12 vertical (8 dense), 16 between columns.
- **Radius:** 3 for tags and kbd (`--radius-xs`), 4 for controls (`--radius-sm`), 6 for frames (`--radius-md`), 8 for popups, dialogs and the palette (`--radius-lg`).
- **Elevation:** none in the page. `--shadow-float` only on things that float.
- **Motion:** 120–220ms, `--ease-out`, on color, opacity and small translations. The busy dot pulses; the skeleton breathes. `prefers-reduced-motion` turns all of it off.
- **Layout:** sidebar 232px, topbar 48px (40 on phones), content capped at 1264px, a 360px aside column beside the main column (stacks below 1180px). The shell collapses to a phone bar and drawer below 900px.

## Theme

Light, dark and system. The choice is stored in `localStorage` (`kubeify-color-scheme`) by ui-sdk's `createColorScheme` and applied by an inline script in `<head>` before first paint (`themeBootScript`), which also points the `theme-color` metas at the explicit choice. Settings has the switch; the palette has "Change theme…". `tests/e2e/theme.spec.ts` blocks every app chunk and checks the saved theme still applies.

## Shell

- **Sidebar** (`--color-bg-sunken`, hairline right edge): the org (a plain link with the mark while the person belongs to one org; a ui-sdk Menu switcher once there are two or more, per D4), the search button that opens the command palette (Cmd/Ctrl+K), the four sections (Projects, Servers, Backups, Settings) with 16px icons, Projects' nested project list from the API with a dot only on projects that need a look, a server count, and the signed-in account at the bottom as a menu (Account, Security, Sign out).
- **Topbar:** rendered by `PageHeader` as the first thing in `main`: breadcrumbs on the left (protected environments carry a lock), optional `topbarEnd` on the right.
- **Phones (<900px):** a sticky 48px bar with the mark and org, a search button and a menu button that opens the sidebar as a drawer. Page head actions go full width; optional table columns and meta drop.
- The shell takes an optional `workspace` (org, orgs, projects, server count, account, `onSelectOrg`, `onSignOut`) and `commands` (palette registrations). The real app's `AppFrame` checks the session, loads the org, permissions and projects, and passes them in through `LiveShell`; the gallery's screen mocks pass sample data through `app/(mock)/layout.gallery.tsx`, and the kit page renders the bare shell.
- **Settings and Account** pages put their own navigation in the page body, under the page head: a 200px list on the left (groups: Organization, Instance for instance admins only, This browser), content on the right (`SubnavBody`). On phones the list shows only on the section's index page; deeper pages lead back through the breadcrumb.
- **Auth screens** (setup, sign-in, second factor, sign-up, reset, verify, invite) use the centered 360px column from the sign-in mock, `--text-xl` titles and `lg` controls, with the version in the footer.

## Component kit

All interactive behavior comes from `@ui-sdk/react`: dialogs, alert dialogs, drawer, menu, tabs, command, segmented control, switch, select, number input, token input, trigger menu, toast, tooltip, meter, and the core virtualizer and stick-to-bottom behaviors.

| Component | File | Use it for |
|---|---|---|
| `PageHeader` | `page-header.tsx` | Every page. Topbar breadcrumbs (`trail`, `crumb`, `topbarEnd`), title, `status` first in the meta line, `meta` items (separated by dots automatically), `actions` at the right (one primary). `description` exists but most pages shouldn't need it. |
| `Section` | `section.tsx` | A titled region. `description` is a short aside after the title ("5", "last 5 min"); `actions` sits at the end (often a `link muted` "View all"). `layout="aside"` makes ruled settings rows: title and a line on the left, controls on the right. |
| `EnvironmentBand`, `Tag` | `environment-band.tsx` | A project's environments side by side, current one marked in ink along the top. `Tag` is a small outlined label for fixed properties like Protected; never status. |
| `ResourceTabs` | `resource-tabs.tsx` | The fixed resource tabs (Overview, Deployments, Logs, Terminal, Environment, Domains, Settings) and server tabs. Ink underline on the current tab. |
| `DataTable`, `StackedCell` | `data-table.tsx` | Every list. Ruled rows, 12px headers, sortable from the header, virtualized past 50 rows. `rowHref` makes the first cell a link that covers the row and adds a chevron; `dense` for small detail tables; `hideOnNarrow` per column; `StackedCell` for a name with a quieter line under it. |
| `DetailList` | `detail-list.tsx` | Facts about one thing as ruled term/value rows. `termWidth`, `columns={2}`. |
| `Status`, `StatusDot`, `Tone` | `status.tsx` | Any state: dot plus sentence. Tones: `success`, `warning`, `danger`, `progress`, `pending`, `idle`. Never use a dot without words. |
| `UsageMeter` | `meter.tsx` | Usage against capacity: label, reading, 2px track filled in ink, warning or failing color once high. `capacity` for "of 1.5 cores"; `variant="compact"` for table cells. |
| `Sparkline` | `sparkline.tsx` | History under a reading (server CPU, memory, disk over 24 h): one 1.5px line in `text-2` on a hairline baseline, scaled from 0 to a fixed `max` so a quiet day looks quiet. A caption gives the low and high; hovering shows the value and time at that point. Never on its own: it sits beside the `UsageMeter` with the current value. Hidden below two samples. |
| `DeployStages` | `deploy-stages.tsx` | `layout="steps"` for a deploy in progress (a ruled band, stage marks along the top); `layout="proportional"` for a finished deploy (each stage as wide as it took). |
| `Button`, `buttonClass` | `button.tsx`, `button-class.ts` | `primary` (one per view), `secondary`, `ghost`, `danger-secondary` (a destructive trigger), `danger` (only the confirm inside a confirm dialog). Sizes `sm` 28, `md` 32, `lg` 40; `iconOnly`, `block`. Server components import `buttonClass` from `button-class.ts`. |
| `FormField`, `TextInput`, `SearchInput`, `SelectInput`, `NumberField`, `SwitchField`, `Segmented`, `ReferenceInput` | `forms.tsx` | Label above (500), control, 12px hint, error in the same place. `labelAside` for a link in the label row; `inputSize="lg"` on auth screens. |
| `Notice` | `notice.tsx` | A persistent, framed one-liner about this page: dot, sentence, quieter detail, one small action. |
| `notify`, `ToastViewport` | `toast.tsx` | Passing confirmations and errors with an optional action. |
| `TaskDialog`, `DestructiveConfirm` | `dialog.tsx` | A focused form over the page; deleting or detaching production things, where the person types the name to arm the button. |
| `ApprovalCard` | `approval-card.tsx` | A pending change: title, requester and facts, Reject and Approve, the change (usually `ChangeList`), and the policy in a sunken footer. `emphasis` gives Approve the view's primary. |
| `ChangeList`, `DiffView` | `diff-view.tsx` | Variable edits as `KEY  old → new`; config files as a one-column line diff with signs and faint tints. |
| `ActivityFeed` | `activity.tsx` | The project's single feed, grouped by day: mono time, sentence with names in 500 or as links to the object. Dots only on events worth a second look (warning, danger, progress). `headingLevel` 2 or 3 for the day labels. |
| `LogViewer` | `log-viewer.tsx` | Build and runtime logs: search with match stepping, a Follow switch that turns off when you scroll up, copy, download, line numbers, UTC timestamps, warning and error tints. Virtualized. |
| `TerminalFrame` | `terminal-frame.tsx` | The frame xterm.js mounts into: target path, connection status, actions. |
| `EmptyState` | `empty-state.tsx` | A ruled band with a title, at most one short sentence, and one primary action (disabled with its reason when the person may not take it). |
| `Skeleton`, `SkeletonLines` | `skeleton.tsx` | Loading placeholders in the shape of what's coming. |
| `Copyable`, `Ref` | `copyable.tsx` | Values people copy (IDs, URLs, join commands), inline or as a block; `Ref` for a short mono reference like a commit. |
| `SecretValue` | `secret-value.tsx` | Masked secrets revealed through a server call, hidden again after 30 s. |
| `Hint` | `tooltip.tsx` | A short tooltip with the action's shortcut. |
| `ActionMenu` | `action-menu.tsx` | A row's secondary actions behind one ghost "More actions" button named after the row ("Actions for production"). Destructive items are red and separated; each opens its confirm. |
| `SidePanel` | `side-panel.tsx` | A drawer from the end edge for the details of one row (an audit entry), beside the list it came from. |
| `LabelsInput` | `forms.tsx` | `key=value` labels (server roles, placement) as tokens in a ui-sdk Token Input: space, comma or Enter finishes one, Backspace removes the last, a later `role=` replaces an earlier one, pasting `role=builder zone=ams` makes two. Uncontrolled (`defaultValue`, remount with `key` to reload); `onValueChange` gets every label, including one still being typed. |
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

## Building a new screen

1. Start with `PageHeader`: the breadcrumb trail, the title, the status first in the meta line, two or three facts, and the one primary action (if the view has one). Sentence case.
2. Put the content on the page's one left edge. Use `Section` for each region; the shell spaces top-level blocks 40px apart.
3. If there's a main subject and context about it, use a main column and the 360px aside (`grid-template-columns: minmax(0, 1fr) var(--aside-width)`, gap 48), stacking below 1180px.
4. Lists are `DataTable` (add `rowHref` when a row opens a page); facts are `DetailList`; state is `Status`; usage is `UsageMeter`.
5. Frame only what is one object: an approval, a notice, a log, a terminal, a diff.
6. Empty: `EmptyState` with one primary action and, if it can't work yet, the reason. Loading: `SkeletonLines` or the table's `loading`. Errors: a `Notice` with tone `danger` and a "Try again" action (`LoadError`).
7. Permissions: ask `usePermissions({ orgId, projectId })` (from `GET /me/permissions`) and hide actions the person can't take. When hiding would confuse (a form they can read but not change), show it disabled with a one-line reason instead. The API enforces everything regardless.
8. Check it at 390px, in both themes, with the keyboard, and with `pnpm test:e2e` (axe runs on every page in both themes).

## Design gallery (development only)

`/_gallery` renders every component with sample data, plus screen mocks: first-run setup, sign-in, projects list, project overview, app resource, deploy log, servers list and server overview. `/_gallery/screens/resource-sample` and `/_gallery/screens/deployment-sample` render the real Phase 3 resource tabs and deploy page with sample data (release timeline, replicas, deployments, logs, a replayed terminal session, a deploy in progress with its build log and config diff). Two more pages, `/_gallery/screens/server-pool` and `/_gallery/screens/server-host`, render the real Phase 2 server components (`src/features/servers/`) with sample servers, so populated states can be reviewed before an agent joins. Gallery routes use the `.gallery.tsx` extension and only become pages when `next.config.ts` enables them (`pnpm dev`, or `KUBEIFY_GALLERY=1`), so release builds never contain them. Gallery-only code lives in `web/src/gallery/`.

## Screenshots

`pnpm test:e2e` writes the Phase 1 screens (setup, sign-in, projects, settings, instance, account; light and dark, 1440 and 390) to `docs/screenshots/phase-1/`, the Phase 2 server screens to `docs/screenshots/phase-2/` and the Phase 3 resource, deploy, variable, settings and server operations screens to `docs/screenshots/phase-3/` (populated states from the sample-data pages carry `sample` in the file name), the Phase 4 GitHub, deploy controls and approval screens to `docs/screenshots/phase-4/`, the Phase 9 notification and Activity screens (org channels, rules and delivery log, a project's notifications, account notifications, the project feed and a filtered feed) to `docs/screenshots/phase-9/` and every main screen on a phone (375px, light and dark; the drawer at 360px) to `docs/screenshots/phase-9/mobile/`, the Phase 7 backup screens to `docs/screenshots/phase-7/` (populated history from `/_gallery/screens/backups-sample`, `backup-sample`, `resource-backups-sample` and `self-backup-sample`, files named `sample-*`), and the kit and shell to `docs/screenshots/ui/`: every page and gallery mock in light and dark at 1440 (`*-1440.png`) and 390 (`*-390.png`) wide, each kit section, the command palette, the type-the-name confirm, and the phone navigation. The option 01 references are in `docs/design-options/01-mono/shots/`.
