# UI flow audit (2026-12-07)

The dashboard walked end to end in the **running app**, not the `/_gallery` mocks. Setup: the core-flows harness (`crates/server/examples/e2e_runtime.rs`) with a real kubeify-server, a real agent enrolled with the token copied from **Add server**, the GitHub mock (GHE manifest flow), MinIO and Postgres, behind `scripts/e2e-serve.mjs` (`next build` of `ac29c95`). Everything was driven by Playwright as a new owner and then as a returning user, at 1440×900 and 390×844, light and dark. Screenshots are in this folder. File references are relative to `web/src/`.

Bar: "something Theo would be fine with": simple things obvious, meaningful defaults, easy recovery over guard rails, dense and readable, no noise, no broken states (Back, deep links, dead ends). The visual language stays as it is (Swiss monochrome tokens and the Railway-style rail, top bar, canvas and panel). Every fix below works inside it.

## Walkthrough

**First run.** `/` and `/projects` redirect to setup ([setup-1440-light](setup-1440-light.png)). The form is clean: setup token, org, name, email, password, then an optional second factor with a clear "Skip for now". No hesitation here. One nit: the intro paragraph wraps at about 300px while the inputs are 360px wide.

**Empty projects.** You land on "No projects yet" with New project ([projects-empty-1440-light](projects-empty-1440-light.png)). Two things make the first minute slower than it should be. A filter box and an Active / Recently deleted switch sit above an empty list. And nothing says that a project can't run anything until a server joins: a new owner creates a project and an app, and only finds out at deploy time.

**Create a project.** The dialog has Name, Slug, Description and Environments (defaults to `production`). It works, and the canvas opens on the new project ([canvas-empty-1440-light](canvas-empty-1440-light.png)). The empty canvas shows a stray hairline 32px below the top bar with nothing above it, and the canvas header (Canvas/Table, counts, New resource) is gone. The empty state's own band becomes the only frame on an otherwise blank, undotted canvas.

**Add a server.** Servers → Add server → name → Create join command ([add-server-join-1440-light](add-server-join-1440-light.png)). The command, its expiry and "Waiting for the server to join" are clear, and the CA pin line is quiet. After the agent joined, the dialog said "Enrolled, loading the server…". Once it closed, the list behind it still said **No servers yet** ([servers-after-join-stale-1440-light](servers-after-join-stale-1440-light.png)) until a reload ([servers-list-1440-light](servers-list-1440-light.png)). Caveat: this was a second join attempt in the same run (my script re-ran), so the agent may not have re-enrolled. The list not refreshing when the dialog closes is still real. Under the list, a full Clusters table (headers and two buttons) sits flush against the servers table with no space between, on a Docker-only install.

**New resource.** `N` or New resource opens the add panel: one searchable list grouped as Deploy from GitHub, Database and Other sources ([add-list-1440-light](add-list-1440-light.png)). This is the best screen in the app: fast, keyboard-first, with honest meta. The highlighted row's inset 2px ink stripe on a rounded fill reads as a bracket ([zoom](add-list-row-stripe-zoom.png), [dark](add-list-1440-dark.png)). The panel header shows both "esc close" and an X, and the footer adds "From the canvas: N", which you only see after you've already opened it.

**Docker image.** Image, port, then folds for registry sign-in, variables and server ([image-step-1440-light](image-step-1440-light.png)). A dashed ghost tile mirrors the name on the canvas, which is nice. On an empty environment, though, the "Nothing in production yet / New resource" empty state stays on screen beside the open add panel, so there are two calls to action for the thing you're already doing. In the Registry sign-in fold, Registry and User aren't aligned (User sits 11px lower). Fold summaries ("Only for private images", "Automatic, most free memory") are set in mono, which `docs/design.md` reserves for things you copy.

**Deploy and watch.** Deploy creates, deploys, and opens the panel on Deployments with live stages and a streaming log ([panel-first-deploy-1440-light](panel-first-deploy-1440-light.png)). This is Railway-grade and fast (4 s). Problems:
- The panel header's meta line prints the full `sha256` digest. It wraps onto two lines and leaves "·" separators dangling at the start of each new line.
- The tile says "In a moment" for a deploy that just finished (a future relative time caused by clock skew).
- The log's first line names the server by UUID.
- "deployed by rune@fjordline.example" uses the email instead of the person's name.

**Panel tabs.**
- **Overview** ([panel-overview-1440-light](panel-overview-1440-light.png)): the Replicas table showed four skeleton rows for several seconds while the meta already said "1 of 1 ready". Meanwhile Usage claims "Shown once replicas are running." for a running app.
- **Logs** ([panel-logs-1440-light](panel-logs-1440-light.png)): two search fields, "Filter lines" (server-side) above "Search log" (in the viewer), with 56px of dead space between them.
- **Environment** ([panel-environment-1440-light](panel-environment-1440-light.png)): four tables (Variables, Shared groups, From the environment, Effective variables), three of them empty, and a mono-heavy hint paragraph 8px under the table rule.
- **Domains** ([panel-domains-1440-light](panel-domains-1440-light.png)): "No domains yet. Point a DNS record…", with no default address. Railway gives every service a generated URL, and Kubeify already has generated names (Settings → Instance → Domains). The footnote again touches the rule.
- **Settings** ([panel-settings-1440-light](panel-settings-1440-light.png)): starts with an orphan hairline.

**Change, redeploy, roll back.** Editing a variable flips the primary to "Deploy changes" and adds "1 change not deployed". The dialog shows the diff clearly ([deploy-changes-dialog-1440-light](deploy-changes-dialog-1440-light.png)). That's the good safety net. Rolling back from the deployment's ⋯ menu is clear too ([rollback-dialog-1440-light](rollback-dialog-1440-light.png)). After the rollback ([after-rollback-1440-light](after-rollback-1440-light.png)):
- The deployments table is scrolled sideways, so the Deploy column (#1, #2, #3) is cut off ("loy").
- The dialog promised "Variables changed since then go back to their values from that release". Yet the header says "1 change not deployed" and the primary is "Deploy changes", which would undo the rollback. The secondary reads "Roll back to #2", which is really a roll-forward.
- During the drain the status said "Running, 2 of 1 healthy".

**GitHub.** From the add list, "Connect GitHub" opens a clear two-step explainer with "Or deploy without GitHub" shortcuts ([add-connect-github-1440-light](add-connect-github-1440-light.png)). The manifest flow, install tab and sync all worked. The repository step detects on `main` and keeps Deploy disabled with the reason beside it ([repo-step-1440-light](repo-step-1440-light.png)). Good. Here detection failed because the mock is on loopback, and the error names a config key (`deploy.allowed_internal_hosts`) instead of where to change it.

**Postgres.** PostgreSQL from the list opens a step that asks you to pick the engine again from six bordered cards ([postgres-step-1440-light](postgres-step-1440-light.png)). After Create, the new database's panel said **"43 changes not deployed"** with "Deploy changes" as the primary ([postgres-created-43-changes-1440-light](postgres-created-43-changes-1440-light.png)). That state is false, and it only cleared after a reload. A new user would redeploy a database that just started.

**Back on Projects.** The list says Storefront has **"No resources yet"** while two resources run ([projects-list-1440-light](projects-list-1440-light.png)). The status cell is a hard-coded string.

**Servers.** The server page is dense and useful (usage with 24 h sparklines, connection, host facts). Its **Terminal** tab is a dead end ([server-terminal-1440-light](server-terminal-1440-light.png)):
- a red-dot notice, then a 540px empty terminal frame saying "Not connected",
- and, below the fold, "Opening a host shell needs the host_shell:open permission.", even for the owner, with no way to get it.

Settings ([server-settings-1440-light](server-settings-1440-light.png)) explains placement with `role=builder` as the labels placeholder, and "Dedication" uses "dedicated" for per-org exclusivity. Both are relevant to the build-server work (see Builds below).

**Backups.**
- The resource backups page has an enabled primary "Back up now" with no destination configured, three empty tables with full headers, and a footnote touching the last rule ([backups-resource-1440-light](backups-resource-1440-light.png)).
- "Kubeify itself" mixes one framed notice with two bare lines that read "No self-backup destination is configured., Add an instance destination…" (a doubled period plus comma) ([backups-kubeify-1440-light](backups-kubeify-1440-light.png)).

**Settings.** Settings opens on **This browser → Preferences** (theme and about) ([settings-landing-1440-light](settings-landing-1440-light.png)). The sub-nav lists 23 pages in three groups: 10 organization, 12 instance, 1 browser. Two of them are named "Certificates" (org and instance). The group labels are indented 8px past the links. On a phone, the index is a 1,200px list with the Preferences form *under* it ([settings-landing-390-dark](settings-landing-390-dark.png)). Account is a separate sub-nav reached only from the avatar menu, and the rail highlights nothing there.

**Palette and keys.** Ctrl+K opens an unfiltered list of ~60 commands, 24 of them settings pages ([palette-1440-light](palette-1440-light.png)). Typing "hel" outside a project ranks "Connect GitHub" first and never finds the app `hello` ([palette-search-hel-1440-light](palette-search-hel-1440-light.png)), because resources are only registered while a project canvas is open. `G S`, `G ,`, `N`, `A` and `V` all work. The canvas keeps a permanent "↑↓←→ select ↵ open esc close" hint strip in its bottom corner.

**Back, forward, deep links.**
- Opening the panel pushes a history entry and Back closes it. Panel tab switches replace the entry, while full-page resource tabs push, so Back behaves differently in the two views of the same tabs.
- Back from the add panel's step closes the panel without returning to the list.
- `/projects/<bad id>` and `/resources/<bad id>` show proper "not found" pages. `/servers/<bad id>` shows "Couldn't load this server — Something went wrong. Try again." with a Try again button that can't help ([deeplink-server-404-1440-light](deeplink-server-404-1440-light.png)).
- `?environment=staging` for an environment that doesn't exist silently renders production while the URL keeps saying staging.

**Phone.** No page scrolls sideways at 390px (checked on all 34 sweep pages). The canvas becomes a clean list with activity ([canvas-390-dark](canvas-390-dark.png)). The environment switcher is 44px tall inside the 48px top bar, so it touches both edges. In the resource panel, the More actions button sits alone on the left of the action row ([panel-390-dark](panel-390-dark.png)).

## Findings

Severity: **blocker** (lies about state or loses work), **major** (a user gets stuck, misled, or does the wrong thing), **minor** (friction, inconsistency), **polish** (spacing, copy). "Fix" is the exact change.

### Correctness and flow

| id | sev | screen · code | what's wrong | fix |
|---|---|---|---|---|
| F01 | blocker | Projects list · `features/projects/projects-screen.tsx:31` | Status column is hard-coded `<Status tone="idle" label="No resources yet" />` for every project, even one with running apps ([shot](projects-list-1440-light.png)). | Compute it from the project's resources (the canvas's `summary` helper already makes "All running" / "1 degraded" from the resource list), or drop the column until an API field exists. Never show a constant status. |
| F02 | blocker | Resource panel header after create · `features/resources/resource-screen.tsx:189,268` | A database created seconds ago shows "43 changes not deployed" and primary "Deploy changes" ([shot](postgres-created-43-changes-1440-light.png)). It clears on reload, so the dry-run preview is fetched before deploy #1 is recorded and never refetched. | Invalidate the resource's preview key (the one `preview` reads) when the create flow's deploy is queued and again when its events stream reports `succeeded`. Until the first deploy has finished, don't count changes (`current` must be the finished release, not null or queued). |
| F03 | major | Rollback · `features/deploy-controls/trigger.tsx:220`, `features/resources/resource-screen.tsx:268` | The dialog says variables "go back to their values from that release", but after the rollback the header shows "1 change not deployed" and primary "Deploy changes", which redeploys the value you just rolled away from ([shot](after-rollback-1440-light.png)). | Pick one truth. If the server keeps stored variables, change the copy to "Runs #1's image and variables. Your saved variables stay as they are; Deploy changes would apply them again." and label the drift "Saved variables differ from the running release". If it restores them, refetch variables and preview after the rollback succeeds. Either way, after a rollback the primary should be "Redeploy", and the drift is a quiet warning. |
| F04 | major | Deployments table after rollback · `features/resources/deployments-tab.tsx:181`, `components/ui/data-table.module.css:5-7` | After rolling back from a row's ⋯ menu, the table is scrolled sideways and the Deploy (#) column is hidden ([shot](after-rollback-1440-light.png)). Focus returns to the ⋯ trigger in the last column of an `overflow-x: auto` wrapper and scrolls it. | After the rollback navigates, reset `scrollLeft = 0` on the table wrapper and focus the new deployment's row link (first column) instead of the old row's menu trigger. Also make the `#` column sticky (`position: sticky; left: 0; background: inherit`) so it can never scroll away. |
| F05 | major | Global palette · `components/shell/live-shell.tsx:70` (only projects and servers), `features/canvas/canvas-screen.tsx:785` (resources only on a canvas) | Ctrl+K can't find an app unless you're already on its project. "hel" ranks "Connect GitHub" first ([shot](palette-search-hel-1440-light.png)). | Register every resource the person can see in `live-shell.tsx` (name, project · environment as `hint`, opens `/projects/{p}?environment=…&resource=…`). Rank by prefix, then word start, before subsequence (the add list already does this: reuse its scorer). With an empty query, show only Go to + Recent (last 5 opened) and hide the 24 settings pages until something is typed. |
| F06 | major | Server → Terminal · `features/servers/server-operations.tsx:142,161` | For the owner, the tab draws a 540px empty terminal, a red-dot warning, and below the fold "needs the host_shell:open permission", with nothing to click ([shot](server-terminal-1440-light.png)). | When `!canOpen`, don't render `TerminalFrame`. Render `EmptyState` titled "Host shell is off", body "Instance admins with Host shell permission can open it.", action "Allow host shell" (→ Settings → Instance → Terminals and logs) for admins, and nothing for others. Replace the red danger dot on the "Root shell…" notice with no dot: it is a caution, not a status. |
| F07 | major | Domains tab · `features/resources/domains-tab.tsx:244` | *Superseded by the private-by-default rule ([n56](../../decisions.md#n56), 2026-12-08): a new app gets no domain on its own; the empty Domains tab says it is private, shows its private address and offers "Generate domain".* A new app has no reachable address. "Point a DNS record…" is the only path, although Kubeify has generated names (Instance → Domains). | When generated names are configured for the environment, add a generated domain on first deploy by default and show it in the panel header meta. Otherwise the empty state gets one primary, "Generate a domain", plus the current text as the alternative. |
| F08 | major | Servers after join · `features/servers/add-server-dialog.tsx` | After the agent enrolls and the dialog closes, the list behind it still reads "No servers yet" ([shot](servers-after-join-stale-1440-light.png), seen on a repeat join; re-verify with a fresh agent). | When the dialog sees the join complete, `invalidate("/servers")`, and close it into the new server's page ("Open core-1") instead of a bare Done. |
| F09 | major | Empty canvas, no servers · `features/canvas/canvas-screen.tsx:542` | A new owner can create a project and an app before any server exists; it fails at deploy. | When the org has 0 online servers, the empty canvas's `EmptyState` becomes "Add a server first" with primary Add server (opens the same dialog), and New resource turns secondary. Same check on the projects empty state. |
| F10 | minor | Tile and panel times · `lib/format.ts:33` | "In a moment" on a deploy that already finished (server clock slightly ahead). | Clamp future times under 5 minutes to "Just now": `if (abs < 45 \|\| (seconds > 0 && seconds < 300)) return "Just now"`. |
| F11 | minor | Panel header meta · `features/resources/resource-screen.tsx:266` | Shows the full `image@sha256:…` (two lines in a 620px panel), while the page header uses `sourceSummary` ([shot](panel-overview-1440-light.png)). | Use `sourceSummary(resource.spec)` (tag + short digest, the tile's `whoami:v1.11.0@2006897`) with the full reference in a `title` and the Copy button. |
| F12 | minor | Overview while loading · `features/resources/overview-tab.tsx:316` | "Shown once replicas are running." appears while replicas are still loading, for a running app; the skeleton shows 4 rows for 1 replica. | Show the copy only when the replica list loaded and is empty. While loading, use `SkeletonLines lines={Math.max(1, readyCount)}`. |
| F13 | minor | Status sentence during drain (the API's replica summary, `crates/server/src/api/resources.rs:171`, rendered by the panel header) | "Running, 2 of 1 healthy" while an old replica drains. | Count only replicas of the current release in `healthy`, and append ", 1 draining" while old ones remain. |
| F14 | minor | Deploy log line 1 (server side, `deployment #N … on server <uuid>`) | Names the server by UUID. | Log the server name: "on core-1". |
| F15 | minor | "deployed by rune@fjordline.example" · `features/resources/overview-tab.tsx:174`, `deployments-tab.tsx:461,483` | Email where the person's name exists. | Prefer the member's display name and keep the email in a `title`. |
| F16 | minor | `/servers/<bad id>` · `features/shared/load-error.tsx:7` | 400/404 shows "Something went wrong. Try again." with a useless Try again ([shot](deeplink-server-404-1440-light.png)). | In `LoadError`, treat `ApiError` 404 and 400 (invalid id) as not found: title "Server not found", body "It was removed, or you don't have access.", action "Go to Servers" (like the project and resource pages). |
| F17 | minor | `?environment=<unknown>` · `features/canvas/canvas-screen.tsx` (environment resolution) | Renders production while the URL says `staging`. | `router.replace` to the resolved environment's slug, and toast "No environment named staging; showing production". |
| F18 | minor | Logs tab · `features/resources/logs-tab.tsx:87-89` | Two search boxes ("Filter lines" server-side plus the viewer's "Search log") and 56px of dead space ([shot](panel-logs-1440-light.png)). | Keep one: the server filter in the viewer's toolbar slot (`LogViewer` gets a `toolbar` prop), regex as a `.*` toggle button inside the input, and the stream / level / range selects on the same row. Drop the viewer's own search on this tab. |
| F19 | minor | Add panel on an empty environment · `features/canvas/canvas-screen.tsx:533-545` | The empty state with its own "New resource" stays visible beside the open add panel ([shot](image-step-1440-light.png)). | Don't render the `EmptyState` while `addOpen` (the ghost tile already shows what's coming). |
| F20 | minor | Postgres step · `features/create/database-step.tsx:149` area | You pick PostgreSQL in the list, then the step asks for the engine again with six bordered cards ([shot](postgres-step-1440-light.png)). | When opened with `engine=`, show the engine as a line ("PostgreSQL 17 · Change") and put the version segmented control beside it; show the card grid only if `engine` is absent. |
| F21 | minor | Detection error copy (server, `crates/server/src/api/detect.rs`) | Points to a config key (`deploy.allowed_internal_hosts`) instead of the setting. | Name where to change it in the UI, or say "Ask an instance admin to allow private hosts." |
| F22 | minor | Backups → resource · `features/backups/resource-backups.tsx` | Primary "Back up now" is enabled with no destination; the notice's "Add destination" is the real next step ([shot](backups-resource-1440-light.png)). | With 0 destinations, the page primary is "Add destination", and Back up now is disabled with "Add a destination first" beside it. Hide the Schedules, Backups and Restores tables (render one `EmptyState`) until a destination exists. |
| F23 | minor | Self-backup problems · `features/backups/self-backup.tsx:215`, `components/ui/status.tsx:28` | "No self-backup destination is configured., Add…" (title keeps its period, then Status appends ", detail") ([shot](backups-kubeify-1440-light.png)). | Strip the trailing period in `splitProblem`'s title (as `capitalize` already does at line ~224), and in `Status` render the detail as `. ${detail}` with the detail in `--color-text-2`, not a comma. Render all problems the same way (first one isn't special): one `Notice` per problem, or one list. |
| F24 | minor | Back inside the add panel (`features/create/add-panel.tsx`) | Back from a step (Docker image) closes the whole panel; the list is skipped. Panel tabs replace history; full-page tabs push. | Push one entry for list → step (Back returns to the list). Make panel tab changes push like full-page tabs, so Back returns to the previous tab in both views. |
| F25 | polish | Rollback dialog · `features/deploy-controls/trigger.tsx` | The "Emergency rollback" checkbox is always shown, with a confusing parenthetical "(not allowed sources, policy or quotas)". | Show it only when a freeze or approval would block the rollback; copy "Skip approval and freeze windows. Recorded in the audit log with your reason." |
| F26 | polish | Rolled-back header · `features/resources/resource-screen.tsx` | After rolling back to #1, the secondary reads "Roll back to #2" (a roll-forward). | When the target is newer than current, label it "Return to #2". |

### Padding and cramped text (complaint 1)

The kit puts text on the page's one left edge with no inset (by design, `docs/design.md` "One left edge"). The issues are vertical: text placed right under a hairline, and frames whose content touches their edge.

| id | sev | screen · code | what's wrong | fix |
|---|---|---|---|---|
| P01 | major | Settings tabs (resource, server, settings pages) · `components/ui/section.module.css:38-44` | The first `layout="aside"` section draws `border-top` right under the tab strip's own rule (or under nothing), which reads as an orphan line ([panel](panel-settings-1440-light.png), [server](server-settings-1440-light.png), [settings](settings-landing-1440-light.png)). | `.section[data-layout="aside"]:first-child { border-top: 0; padding-top: 0; }` (the tab strip or page head already separates it). |
| P02 | major | Servers page · `features/servers/servers-screen.tsx:102` | The Clusters section title sits 0px under the servers table's last rule ([shot](servers-list-1440-light.png)). | Make the wrapper `<div className={styles.blocks}>` and set `.blocks { gap: var(--space-7) }` (40px between sections, per the rhythm). Better (see N4): hide Clusters on a Docker-only install behind a "Kubernetes" row in the page's ⋯ menu. |
| P03 | minor | Notes under tables · `features/resources/resources.module.css:20-22` (`.after`), `domains-tab.tsx:247`, `environment-tab.tsx:161`, `features/backups/resource-backups.tsx:188` | Footnotes sit 8px under the table's bottom hairline, so text touches the rule ([domains](panel-domains-1440-light.png), [env](panel-environment-1440-light.png)). | `.after { margin-top: var(--space-4) }` doesn't apply because the table wrapper collapses. Give the notes `padding-top: var(--space-3)` and put them inside the `Section` after a 12px gap. Shorten the env hint to one line ("Reference others with `${{ name.KEY }}`; type $ to pick.") and move the full syntax into the Add variable dialog. |
| P04 | minor | Empty canvas · `features/canvas/canvas.module.css:19-33` | The empty state's top rule floats 32px under the top bar with no header above it; the canvas header disappears ([shot](canvas-empty-1440-light.png)). | Keep the canvas header (Canvas/Table disabled, "production · 0 resources", New resource) on an empty environment, and give `.stageNotice[data-empty-notice]` a top margin of the header height. Or drop the band's top border when it is the first child (`.stageNotice > section:first-child { border-top: 0 }`). |
| P05 | minor | Activity panel heading · `features/canvas/canvas.module.css:670` | The programmatically focused `h2` draws the 2px focus ring tight around the text, like a boxed tag ([shot](activity-panel-1440-light.png)). | `.activityTitle:focus { outline: none }` and keep the ring only for `:focus-visible` with `outline-offset: 4px`, as `.panelTitle:focus-visible` does (`resources.module.css:352`). |
| P06 | minor | Phone top bar env switcher · `features/canvas/canvas.module.css:77-90` | The phone touch rule makes `.envButton` 44px tall inside the 48px bar, so it touches the top and bottom ([shot](canvas-empty-390-dark.png)). | Keep `height: 2rem` on phones and grow the hit area invisibly: `.envButton::after { content: ""; position: absolute; inset: -6px 0; }` (the `.link` trick from the kit). |
| P07 | minor | Settings sub-nav · `features/shared/subnav.module.css:30-35` | Group labels ("Organization", "Instance") are indented 8px past the item text ([shot](settings-github-subnav-1440-light.png)). | `.groupLabel { padding: 0 }` (the list has `margin: 0 -8px` and links `padding: 6px 8px`, so text lands on x = 0; the label must too). |
| P08 | minor | Registry sign-in fold · `features/create/image-step.tsx:132-139` | Registry and User inputs are misaligned by 11px (one field has a hint, the grid aligns to the start). | Put both fields in a grid with `align-items: start` and give User the same hint line ("Empty for a public image"), or move Registry's hint under the pair. |
| P09 | polish | Add-server dialog | The command block wraps the long URL mid-token; the CA pin line wraps a 95-char fingerprint across two lines. | `white-space: pre-wrap; word-break: break-all` only inside the token; or put `--server` and the fingerprint on their own lines. Shorten the pin copy: "Pins CA 87:89:…:E8:CE" with Copy. |
| P10 | polish | Setup intro · `features/auth/auth.module.css:49` (`.lead`), `app/globals.css:61` | The two-sentence lead wraps at about 300px in a 360px column ([shot](setup-1440-light.png)); most likely the global `p { text-wrap: pretty }` breaking early. | Set `.lead { text-wrap: wrap }`, or shorten it to one line ("The owner can change every setting."). |
| P11 | polish | Panel header on phones (`resources.module.css` `.panelRow` / `.panelActions` container query) | The More actions button sits alone at the left of the action row ([shot](panel-390-dark.png)). | In the `max-width: 35rem` container query, order the row as Roll back, Redeploy (flex 1) and ⋯ at the end, all on one line. |
| P12 | polish | Fold summaries · `features/create/create.module.css:523-531` | Summaries like "Automatic, most free memory" are mono. | `font-family: inherit`; keep mono only for a path or image inside them (`root /`). |

### Side stripes and accent bars (complaint 2)

The add list's stripe is one of seven bar-shaped accents. The palette, the menus and the Settings sub-nav already mark the current item with fill alone, and that's the treatment to standardize on: **the current or highlighted row = `--color-fill-hover` + full-strength text and icon + a trailing cue (↵ or chevron) where the row is actionable**. Bars are kept only where they mean progress along a line (deploy stages) or which tab you're on (tabs, underlined at the bottom).

| id | sev | where · code | now | replace with |
|---|---|---|---|---|
| S01 | major | Add-resource list highlighted row · `features/create/create.module.css:207-210` | `box-shadow: inset 2px 0 0 var(--color-ink)` on a 4px-rounded row: a bracket ([zoom](add-list-row-stripe-zoom.png)). | Delete the box-shadow. `.row[data-highlighted] { background: var(--color-fill-hover) } .row[data-highlighted] .rowIcon { color: var(--color-text) }`, and keep the ↵ glyph (already only on the highlighted row) as the cue. Same as `command-palette.module.css:223`. |
| S02 | minor | Add-list search row focus · `create.module.css:133-135` | 2px ink underline across the whole panel width while the input is focused (it is focused whenever the list is open, so it's always on). | Remove it. The search row already has a hairline bottom border; on `:focus-within` change that border to `--color-border-strong`. The caret is the focus cue, as in the palette. |
| S03 | minor | Rail current item · `components/shell/shell.module.css:132-143` | 2px ink bar at x = 0, flush with the screen edge, beside a filled square. | Delete `::before`. Current = `background: var(--color-fill-hover); color: var(--color-text)` plus the label under the icon in 500 weight (see N1). Fill + label is enough; nothing else in the shell uses a side bar. |
| S04 | minor | Data-table selected row · `components/ui/data-table.module.css:136-145` | Ink 2px mark just outside the first cell plus the fill (the panel's Deployments list). | Drop the `- 2px … var(--color-ink)` shadow; keep the fill extension. Add `.row[data-selected] > :first-child { font-weight: var(--weight-medium) }` so the open row is still identifiable without color. |
| S05 | minor | Log viewer current match · `components/ui/log-viewer.module.css:202-204` | `inset 2px 0 0 var(--color-ink)` on the current search hit's line. | Remove the stripe; tint the whole line `background: color-mix(in srgb, var(--color-text) 6%, transparent)` and keep the stronger `mark` (26%). The line number turns `--color-text` (from `text-3`). |
| S06 | minor | Compose editor error line number · `create.module.css:921-927` | `inset 2px 0 0 var(--color-danger)` on the gutter number. | Remove it. Tint the gutter cell and the line with the 8% `--color-bad` mix the log and diff use (`docs/design.md` "Log and diff tints"), and keep the number in `--color-bad-text` 600. |
| S07 | polish | Deploy stages, proportional · `components/ui/deploy-stages.module.css:91-102` | Each stage has its own 2px top bar separated by 2px gaps, so they look like a row of tab underlines. Skipped stages still take 70px. | One continuous track: `column-gap: 0`, and draw the bar as a `::before` per stage with no gap, so finished stages read as one ink line, the failed one in `--color-bad`, and pending ones as the hairline. Collapse "Skipped" stages into the next stage's caption ("Build and push skipped") instead of giving them columns. |
| S08 | polish | EnvironmentBand current env · `components/ui/environment-band.module.css:29-40` | Ink 2px top bar. The component is only used by `/_gallery` now (the top-bar switcher replaced it). | Delete the component and its gallery section rather than restyle it. |

Kept as they are: ResourceTabs' ink underline (it is the tab pattern), the open canvas tile's 1px ink ring (an outline of one object, not a stripe), and the Settings sub-nav current item (fill only).

### Navigation and noise (complaint 3)

| id | sev | where · code | what's wrong | fix |
|---|---|---|---|---|
| N1 | major | Rail · `components/shell/sidebar-nav.tsx:12-55`, `shell.module.css:95-143` | Four unlabeled icons; the meaning sits in a 300ms tooltip. Account pages highlight nothing. | Labels under the icons (see the navigation proposal). |
| N2 | major | Settings landing · `app/(app)/settings/page.tsx:12-31`, `features/settings/nav.ts:52-55` | `/settings` opens on theme + version ("This browser → Preferences"). | `/settings` = an overview (see the navigation proposal); Preferences moves into Account. |
| N3 | major | Settings sub-nav · `features/settings/nav.ts:16-50` | 23 links; two named "Certificates"; instance links shown inline to every admin. | Regroup (see the navigation proposal). |
| N4 | minor | Servers page · `features/servers/servers-screen.tsx:134` | Kubernetes Clusters table and two buttons on every Docker-only install. | Show the Clusters section only when a cluster exists; otherwise one line in the page's ⋯ menu ("Create a Kubernetes cluster…", "Import a cluster…"). |
| N5 | minor | Projects with 0 projects · `features/projects/projects-screen.tsx:128-136` | Filter + Active/Recently deleted shown above an empty list. | Render the toolbar only when there is at least 1 active or deleted project. |
| N6 | minor | Canvas hint strip · `features/canvas/canvas-screen.tsx:609-630`, `canvas.module.css:562` | A permanent "↑↓←→ select ↵ open esc close" strip in the corner. | Show it only while a tile has keyboard focus (`:focus-within` on the canvas), or move it into the palette's `?` help. |
| N7 | polish | Add panel chrome · `features/create/add-list.tsx:243`, panel header | "esc close" plus an X, and a footer "From the canvas: N". | Keep the X with `aria-keyshortcuts="Escape"` and a tooltip "Close (Esc)"; drop the "esc close" text and the "From the canvas" footer item. |
| N8 | polish | Duplicate titles | The top-bar crumb repeats the page title on every top-level page ("Fjordline / Projects" + H1 "Projects"); backups resource crumb "Backups / ledger / Backups". | On top-level pages the crumb is just the org; on the resource backups page drop the trailing "Backups" crumb. |
| N9 | polish | Environment switcher menu · `features/canvas/` switcher | No way to add an environment from it ([shot](env-switcher-1440-light.png)). | Add a separator and "New environment…" (opens the same dialog as Project settings → Environments). |
| N10 | polish | Environment tab · `features/resources/environment-tab.tsx` | Four tables, three empty ("Shared groups", "From the environment"). | Show Shared groups and From the environment only when non-empty; otherwise one quiet line under Variables: "No shared groups or environment variables. Manage them in Project settings." |

### Builds (complaint 4, UI only)

| id | sev | where | what's confusing | suggestion |
|---|---|---|---|---|
| B1 | major | Server Settings → "Name and labels" · `features/servers/server-screen.tsx:87,120` | Whether a server builds is a magic label typed by hand (`role=builder` is the placeholder), so it's undiscoverable and easy to typo. | A "Builds" row in the server's Settings: radio "Build this server's apps" (default) / "Build for every server (build server)" / "Don't build here". Show the effective choice on the server Overview ("Builds: its own apps") and in the servers table as a column or tag. |
| B2 | minor | "Dedication" section, add-server dialog "Other orgs' apps or builds may run here" (`add-server-dialog.tsx:161`) | "Dedicated" already means "exclusive to one org". A "dedicated build server" would collide. | Rename the org concept to "Exclusive to an organization" and keep "build server" for the build role. |
| B3 | minor | Create flow "Runs on" fold (`features/create/parts.tsx:101`) and "Builder" field (`build-step.tsx:252`, `source-fields.tsx:238`) | "Detection and builds use it too" contradicts a separate build server; "Builder" means Dockerfile vs Railpack, not a machine. | Rename the field to "Build with" (Dockerfile / Railpack / Auto). Under the server fold, add one line from the API: "Builds on core-1" or "Builds on build-1 (build server)". |
| B4 | minor | Deploy failure "no build server is available" | No link to fix it. | Make the failure line's action "Make core-1 a build server" (opens B1's setting) for admins. |

## Navigation simplification

**N1, the rail with labels.** At 56px, labels fit at `--text-xs` under 18px icons. The current item is marked by fill plus label weight; no side bar.

```
┌──────┐
│  K   │  org (switcher when 2+)
│──────│
│ ▣    │  ← current: fill-hover square behind icon + label in text/500
│Projects
│ ▤    │
│Servers   others: icon text-3, label text-2/400
│ ▥    │
│Backups
│ ⚙    │
│Settings
│      │
│  RH  │  account (menu: Account, Preferences, Sign out)
└──────┘
```

CSS: `.railItem { width: 3rem; height: auto; padding: 6px 0 4px; grid-template-rows: 18px auto; gap: 2px; font-size: 11px; line-height: 14px; }`. The tooltip keeps only the chord ("G P"). Account pages mark nothing in the rail; the avatar button gets the fill when `pathname.startsWith("/account")`.

**N2/N3, the Settings landing and grouping.** `/settings` becomes a one-screen overview of what matters to an org owner, each row linking to its page. The sub-nav shrinks to the organization's pages; instance pages move under one entry; personal preferences move to Account.

```
Settings                                         (topbar: Fjordline / Settings)
┌───────────────┬────────────────────────────────────────────────────────────┐
│ Organization  │  Fjordline                                     Rename      │
│   Overview  ◀ │  ───────────────────────────────────────────────────────── │
│   Members     │  Members        1 person · 0 invites           Invite      │
│   GitHub      │  GitHub         Kubeify (acme) · connected     Manage      │
│   Notifications│ Notifications  No channels                    Add channel │
│   Security    │  Security       Runtime policy · Roles · Audit log         │
│   Domains and │  Domains        No certificates · no DNS provider          │
│   certificates│  ───────────────────────────────────────────────────────── │
│   Registry    │  Instance       Kubeify 1.1.0 · Updates: up to date   Open │
│               │                 (instance admins only)                     │
│ Instance  ›   │                                                            │
└───────────────┴────────────────────────────────────────────────────────────┘
```

- **Organization** (7): Overview (new `/settings`), Members (Roles as a tab inside it), GitHub, Notifications, Security (Runtime policy, Audit log and Terminal sessions as tabs), Domains and certificates, Registry and Git.
- **Instance** (admins only): one link, "Instance ›", that opens `/settings/instance` with its own sub-nav (the 12 pages as they are), so they never mix with the org list. Rename them to remove the clash: "Panel and generated domains", "Instance certificates (ACME)".
- **This browser → Preferences** goes away: theme and single-key shortcuts move to Account → Preferences (and stay in the palette as "Change theme…"); server version and commit move to the Instance overview and the account menu footer ("Kubeify 1.1.0").
- Phones: the index shows the overview rows (not a 23-link list); each row is the link.

**Sub-nav current state.** Keep the fill-only current item (`subnav.module.css:57-61`). Fix the 8px label offset (P07) and add `font-weight: 500` only to the current item, as today. For tabs inside a settings page (Members | Roles, Security's three), use `ResourceTabs` with its bottom underline, not a second sub-nav.

## Implementation batches

Three independent batches by file area. No file appears in two batches. Run them in parallel. Each batch also updates its gallery mock if it has one, and the affected e2e expectations.

**Batch A: shell, navigation, settings, palette, projects list**
Files: `components/shell/*` (rail labels, S03, account active state, N8 crumbs), `components/command/*` and `components/shell/live-shell.tsx` (F05), `features/settings/*`, `features/shared/subnav.*`, `app/(app)/settings/**`, `app/(app)/account/**` (N2, N3, P07, Preferences move), `features/projects/projects-screen.tsx` (F01, N5), auth screens (P10).
Findings: F01, F05, N1, N2, N3, N5, N8, P07, P10, S03.

**Batch B: project canvas, add panel, resource panel and tabs, deploy controls**
Files: `features/canvas/*`, `features/create/*`, `features/resources/*` (including `resources.module.css`), `features/deploy-controls/*`, `lib/format.ts`.
Findings: F02, F03, F04 (the focus and scroll reset part in `deployments-tab.tsx`), F07, F09, F10, F11, F12, F15, F17, F18, F19, F20, F24, F25, F26, P03, P04, P05, P06, P08, P11, P12, S01, S02, S06, N6, N7, N9, N10, B3.

**Batch C: kit, servers, backups, operations**
Files: `components/ui/*` (`section.module.css` P01, `data-table.module.css` S04 and the sticky first column for F04, `log-viewer.module.css` S05, `deploy-stages.module.css` S07, `status.tsx` F23, `environment-band.*` S08 plus its gallery section), `features/servers/*` (F06, F08, P02, N4, B1, B2, P09), `features/clusters/*`, `features/backups/*` (F22, F23), `features/shared/load-error.tsx` (F16), `features/operations/*`.
Findings: F04 (table part), F06, F08, F16, F22, F23, P01, P02, P09, N4, S04, S05, S07, S08, B1, B2, B4.

Server-side (any batch, or a small Rust follow-up): F13 (replica summary during a drain), F14 (log line names the server), F21 (detection error copy), and whatever F02/F03 need if the preview or rollback semantics live in the API.

## Method notes

- Runtime: `web/playwright.core-flows.config.ts`'s global setup, kept alive by a throwaway hold spec, on ports 3640/3641/18640 with `TMPDIR` isolated. The agent enrolled with the token copied from Add server. Nothing ran outside Docker.
- Not covered: a real Git build (the harness has no build server by design), a protected environment with an approval, multiple orgs, invites, and restoring a backup (covered by `tests/core-flows`).
- The machine was under heavy load (load average 60–75) during the run. One screenshot timed out once and passed on retry, so I didn't report it.
