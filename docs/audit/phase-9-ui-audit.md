# Phase 9 UI audit

Scope: every dashboard screen (projects, a project, its Activity, a resource's seven tabs, servers, a server and its tabs, backups, approvals, settings and its subpages, account) and the design gallery, against the impeccable audit (accessibility, performance, theming, responsive, implementation integrity), the Vercel Web Interface Guidelines and `docs/design.md` (option 01, Swiss monochrome). Date: 2026-12-03.

How it was checked:

- **Rendered, on a phone.** `tests/e2e/phase-9-mobile/mobile.spec.ts` opens every main screen at 375 px (the drawer at 360 px) with touch emulation against the real API and checks three things on each: nothing scrolls sideways, no control is under 44 × 44 px (inline links inside a sentence are exempt, WCAG 2.5.8; a covering row link counts its row; a switch counts its label row), and axe (WCAG 2.2 AA + best practice) passes in light and dark. The probe found the touch-target problems below; screenshots of every screen are in `docs/screenshots/phase-9/mobile/`.
- **Rendered, on a desktop.** The existing suites run axe in both themes on every page and gallery mock at 1280 px and capture 1440 / 390 screenshots; the full suite was rerun after the fixes.
- **Code.** A pass over `web/src` for the Vercel anti-patterns (`transition: all`, `outline: none` without a replacement, `...`, click handlers on `div`/`span`, `autoFocus`, zoom blocking, images without dimensions, hard-coded locales, placeholder copy) and `impeccable detect` over all of `web/src` (no findings).

## Health score

| # | Dimension | Before | After | Key finding |
|---|---|---|---|---|
| 1 | Accessibility | 3 | 4 | Touch targets of 16–40 px on phones; duplicate landmark name after a toast |
| 2 | Performance | 3 | 3 | Lists virtualize past 50 rows; Activity pages 50 at a time with a cursor |
| 3 | Theming | 4 | 4 | Every color is a token; contrast checked in both themes (`pnpm check:contrast`) |
| 4 | Responsive | 2 | 4 | Dialogs offset off-screen on phones; controls sized for a mouse |
| 5 | Implementation integrity | 3 | 4 | Activity missed Phases 5–9; a dead "arrive in Phase 8" tab |
| **Total** | | **15/20** | **19/20** | |

Implementation integrity verdict: **pass.** The app expresses one system (ink accent, hairlines, Geist, status dots, sentence case) consistently; the detector reports nothing. The failures were coverage (Activity) and phone sizing, both systemic and fixed at the system level rather than per screen.

## Findings

Severity: P0 blocks a task, P1 is a WCAG AA failure or a major gap against the spec, P2 is a real annoyance with a workaround, P3 is polish.

| # | Sev | Finding | Where | Fix |
|---|---|---|---|---|
| 1 | P1 | The Activity feed ignored most of Phases 5–9: domains, certificates, pod restarts, Kubernetes overrides and drift, freeze windows, quotas, runtime policy, notification rules, preview secrets. The wording for freeze windows, quotas and runtime policy existed in the UI, but the API never returned those families. | `crates/server/src/api/activity.rs` | Kinds (`deploys`, `approvals`, `config`, `domains`, `backups`) mapped to every project-scoped action family; org certificates join a project's feed when every name they cover is one of its domains. Integration test `later_phases_filters_and_access`. |
| 2 | P1 | Activity had no filters and no way to read past the latest 40 events (spec §12). | project overview | `/projects/{id}/activity`: Kind, Environment and Who filters in the URL, cursor paging ("Show older"), filters pushed into SQL so pages stay full. The overview keeps the latest eight with "View all". |
| 3 | P1 | Touch targets on phones were 16–40 px: buttons (28–32), inputs and selects (32), segmented items (26), table sort headers (16), menu items (32), nav and breadcrumb links (20–32), tabs (31 wide), icon buttons (24–40), copy buttons (24), the log toolbar (28), switches (16). Sort headers at 16 px fail WCAG 2.5.8 (24 px minimum) outright. | the whole kit | A phone/touch layer (`max-width: 56.25rem` or `pointer: coarse`): `--control-height` is 44 px and every control follows it; switches take their label row; standalone links grow their hit area with balanced padding and negative margin so nothing moves. Desktop density is unchanged. |
| 4 | P1 | A dialog rendered as a direct child of `main` picked up the page's gutter and top margin: on phones the sheet started 16 px in and its buttons ran off the right edge; on desktop it was shifted and its width capped. | `shell.module.css` (`.main > :not([data-topbar])`) | Overlays carry `data-layer`; the shell's page rules skip them. The mobile spec asserts the sheet covers the viewport and its submit is in view. |
| 5 | P2 | Dialogs on phones were bottom sheets capped at 88 % height; long forms scrolled with the buttons scrolled away. | `dialog.module.css` | Full-screen sheets below 768 px; the body scrolls, the footer stays at the bottom with full-width 44 px buttons. |
| 6 | P2 | Variable events read "changed the variable **web**": the item named the owner, not the variable. | project overview | The API keeps the variable's name (`metadata.variable`, never its value); the feed reads "changed `LOG_LEVEL` in web". |
| 7 | P2 | After any toast on a project page, two landmarks were named "Notifications" (ui-sdk's toast region default and the project's Notifications section): axe `landmark-unique`. | `toast.tsx` | The toast region is labelled "Status messages". |
| 8 | P2 | Feed items had no way to reach the object except a separate "Deployments" or "Request" link under some of them. | Activity | The object's name is the link (deploy → the deployment or the Deployments tab, domain → Domains tab, certificate, backup, request, environment → deploy controls or previews, project quota/policy, notification rules). |
| 9 | P3 | Activity times and days were formatted with fixed `en-GB` / `en-US` locales. | Activity | `Intl.DateTimeFormat` with the browser's locale, 24-hour times. |
| 10 | P3 | Failed deploys, certificate issues, backups and restores used the warning dot. | Activity | Failures are `danger`; missed, partial, expiring, drift corrected and rejections stay `warning`. |
| 11 | P3 | The Activity day labels would have been `h3` directly under the page's `h1` on a page of their own. | `activity.tsx` | `ActivityFeed headingLevel={2}` on the feed page. |
| 12 | P3 | The log viewer's search had a fixed 17.5 rem width; on a phone the toolbar was cramped. | `log-viewer.module.css` | The toolbar wraps on phones and the search takes the row. |
| 13 | P3 | `.linkButton { padding: 0 }` cancelled the link hit area for "Change retention". | `resources.module.css` | `padding-inline: 0`. |
| 14 | P3 | Six e2e specs hard-coded `http://localhost:3100`, so isolated runs failed. | `tests/e2e/*.spec.ts` | `process.env.E2E_BASE_URL ?? …` like the rest. |

Counts: **P0 0, P1 4, P2 4, P3 6 — all 14 fixed.**

## Removed

- **"OS packages, Docker, containerd and agent updates, with maintenance windows, arrive in Phase 8."** and the `LaterTab` component that showed it (`features/servers/server-screen.tsx`): the Updates tab ships; the component was only still rendered by the gallery's sample server, which now says the tab is shown on a real server.
- **The inline 40-item Activity list and its verb table in the project overview** (`project-overview.tsx`), replaced by `ActivityPreview` plus the one feed page; the wording moved to `features/activity/model.tsx`.
- **The second "Audit log" link** on the project overview: it lives on the Activity page only.
- **The "Deployments" / "Request" detail links under feed items**, replaced by linking the object's name.

No dead routes, duplicate nav entries or other phase placeholders were found: the sidebar is exactly Projects, Servers, Backups, Settings; every route under `src/app/(app)` is linked from the UI or the palette; `grep "Phase [0-9]"` over `src/` finds only code comments and gallery card titles.

## Kept, with the reason

| What | Why it stays |
|---|---|
| Sentence case on buttons and headings (the Vercel guideline asks for Title Case) | The owner's direction (option 01) and `docs/design.md`; Title Case is on the avoid-list. |
| Per-resource Deployments list, backup points, restores, server update history, Kubeify self-backup history | They are what you act on (rollback targets, restore sources, run logs), not history pages. Activity links into them. |
| Approvals inbox, "Recent" tab (`/projects/approvals`) | An approver's work queue across every project; Activity is one project's record. |
| Org and instance audit logs | Need `audit:read`, show request details and diffs and export; Activity deliberately leaves those out. |
| Settings → Certificates / Registry / Audit log next to Instance → Certificates / Registry / Audit log | Different scopes and permissions (org vs instance admin), not duplicates. |
| The environment band and the Environments table on a project page | The band switches environment and shows live status; the table holds rename, deploy controls, previews and delete. Flagged for the owner: if they read as the same list, the table's actions could move into the band's menu. |
| 23 `autoFocus` props | Each is the single first field of a dialog the person just opened (Vercel allows this); browsers on phones don't raise the keyboard on programmatic focus. |
| 15 `outline: none` | Each has a visible replacement: text inputs draw a 1 px ink edge plus a 1 px ring, row links draw the ring on their covering `::after`, and dialog/drawer/main containers take focus only to move it, not to show it. |
| `toLocaleString("en-US")` for counts in the logs tab | Consistent thousands separators next to byte units; low value, not changed in this pass. |
| The impeccable surface brief `web/.impeccable/surfaces/src-app.md` | It still describes the rejected "survey sheet" direction. The skill reports stale context instead of rewriting it during another task; the owner should replace it (or delete it) so future runs read 01-mono. |

## Positive findings

- No axe violations at 375 px in either theme on any main screen, and none at desktop width in the suites that ran (two unrelated failures, in Phase 5 certificates and Phase 8 self-update, stop before their axe checks; see the report).
- No sideways page scroll on any screen at 360–430 px; wide tables drop optional columns and the resource tabs scroll inside their own strip.
- Every color is a token with a designed dark value; `pnpm check:contrast` passes in both themes.
- `prefers-reduced-motion` zeroes the duration tokens, so dialog, drawer and toast motion stop without losing state changes.
- Tabular numbers on `body`; `theme-color` follows the chosen theme; `touch-action: manipulation` and a transparent tap highlight are set globally.
- Empty, loading and error states come from the kit (`EmptyState`, `SkeletonLines`, `LoadError`) on every screen walked, and every destructive action goes through `DestructiveConfirm`.

## For other owners

- Backups (Phases 7–8): the Activity metadata allow-list includes `error` for backup events. Error strings from destination clients can carry hostnames or paths; consider mapping them to a code (as deploys do with `error_code`) before they reach a feed readable with `project:read`.
- Kubernetes (Phase 6): `pod.restart` and `resource.kubernetes_overrides` / `resource.kubernetes_drift` now show in Activity; new Kubernetes actions need a line in `features/activity/model.tsx` (unknown actions fall back to the raw action name).
