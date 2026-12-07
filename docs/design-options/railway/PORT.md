# Port brief: build variation A into the web app

The owner approved variation A (`docs/design-options/railway/a-canvas/`) after four council rounds. Build it into the real app in `web/`. The prototype is the **visual and interaction blueprint**, not code to copy: rebuild it with the existing kit, ui-sdk and the real API.

Read first: `web/AGENTS.md` (Next.js 16 is not the version you know; ui-sdk rules), `docs/design.md`, `web/PRODUCT.md`, `docs/design-options/railway/BRIEF.md`, the prototype `a-canvas/index.html` + `README.md` + `shots/*.png`, and the council reviews summarized below.

## Scope (build exactly this)

1. **Shell.** The labeled sidebar becomes a ~56px icon rail (Projects, Servers, Backups, Settings; tooltips with the label and its `G` chord; workspace/org switcher at the top, account at the bottom). A ~48px top bar carries the crumb (`org / project`, project switcher replacing the old nested project list), the environment switcher on project pages, the approvals indicator ("1 waiting for approval", `A`) and the ⌘K search. Phones: a bottom tab bar with the same four destinations. Spec §12 wording ("sidebar") is bent deliberately: the rail is the sidebar; update `docs/design.md` and `web/PRODUCT.md` to say so.
2. **Environment switcher.** Real menu (ui-sdk), each environment with its status dot and the protected lock, keyboard operable (arrows, Home/End, Enter, Esc returns focus), switching is a route change.
3. **Project canvas** (the project page, per environment). Resources as compact tiles (name, type icon, image tag / schedule / version, last deploy, status dot + plain sentence) on a quiet dotted grid. Deterministic auto-layout (columns by dependency depth, databases beside their dependents); no stored layout, no drag-to-arrange. Pan by drag/wheel, zoom controls, Fit fits the area the panel leaves visible. Keyboard: arrows move selection spatially, Enter opens, Esc closes.
   - **Edges come from variable references.** Variables expose `references` (e.g. `${{ postgres.DATABASE_URL }}`, see `web/src/lib/api/schema.ts`), and compose services have `depends_on`. Draw an edge A → B when A's variables reference B (or a compose `depends_on`). No source → no edge. Edges use `--color-control-edge` (≥3:1), the open resource's edges `--color-text-2`. If loading variables for every resource is too expensive for a canvas, say so and propose the cheapest honest source (no backend change unless you stop and report first).
   - **Live deploy state on the tile**: while a deploy runs, a thin stage bar (Queued / Build / Push / Roll out / Healthy) with elapsed time, driven by the existing deployment events stream (`web/src/features/resources/deployments-tab.tsx`). No spinners.
   - A tile shows a "Deploy waiting for approval" strip when a request is pending for it.
4. **Resource panel beside the canvas.** Clicking a tile opens the resource in a non-modal panel (~45% width, min 420px) with the existing seven tabs and their existing content (`features/resources/*`). The canvas stays visible and refits. Header: name, status, type, image; Roll back (secondary) and Redeploy (the one primary). Deep links stay: every resource tab keeps a shareable URL, and the existing `/resources/[resourceId]` routes keep working (redirect into the panel or render it; your call, document it). Opening focuses the panel heading; Esc returns focus to the tile. Expand button to full page.
5. **Canvas / Table toggle (`V`)** in the canvas header: the same resources in `DataTable` (name + image, type, status, depends on, deployed). Keyboard ↑/↓ + Enter.
6. **Approvals and activity panel** in the same right-hand slot, opened from the top-bar indicator (`A`). Reuse `ProjectRequests` / `RequestCard` from `features/deploy-controls/requests.tsx` and the existing activity feed. Approve lives only there (plus the request pages that already exist).
7. **Keyboard and palette.** Only shortcuts that work are shown: `G` then `P/S/B/,`, `A`, `V`, arrows/Enter/Esc on the canvas, ⌘/Ctrl+K. Register real commands in the existing command registry (`components/command/`): open resource, open tab, redeploy/roll back (go to the button or run with the existing permission-checked flow), switch environment, toggle view. `aria-keyshortcuts` matches.
8. **Phones.** The canvas becomes a list (approval card on top), the panel becomes full-screen and modal (dialog semantics, rest inert, focus trapped, Back closes), the palette hides the view toggle.

Tokens: keep `web/src/styles/tokens.css` (ink is the only accent). Add only canvas tokens (grid dot, edge) and run `pnpm check:contrast`. Follow the avoid-list in `docs/design-options/BRIEF.md`.

**Out of scope (do not build):** sparklines or per-resource metric history, stored canvas layout or dragging, deploy duration predictions or queue semantics, project thumbnails with fake data, any backend change (stop and report if you think one is needed), anything Coolify-like.

## Acceptance (must pass, from the council)

- Resource panel always shows the selected resource; deployment history and roll-back target are scoped to the selected environment.
- Breakpoint crossing (900px) while things are open, in both directions: panel modality (dialog/inert) is applied/removed, **keyboard focus is preserved** (never lands on `body`; focused control maps to its counterpart or to the panel heading), the palette re-filters and keeps the highlighted command's identity (or clears the highlight, never moves it to a different command), an open activity drawer's state is reconciled.
- Table view ends at the panel edge at every desktop width and scrolls horizontally.
- Selected tab scrolls into view after any re-render or resize; log toolbar fits at 390px; deployments list keeps the commit message at ≤1200px; build identity (image + SHA) stays visible in the deploy detail at 900/1200/390.
- No horizontal page scroll at 390px on Projects, Servers, project canvas and resource panel.
- WCAG 2.2 AA both themes (`pnpm check:contrast`, the axe checks in the e2e suite), visible focus, reduced motion respected.

## Working rules

- Work in this worktree on branch `chark1es/railway-inspired-ui`. Commit in logical steps (shell; canvas; panel; table + palette; phones; docs + screenshots). **No Co-Authored-By or any Claude attribution lines in commit messages.** Do not push.
- The worktree has no `web/node_modules`: run `pnpm install --frozen-lockfile --offline --store-dir /home/chark1es/kubeify/web/.pnpm-store` in `web/` (the global pnpm store is corrupted; use that local store).
- Gates: `pnpm lint`, `pnpm typecheck`, `pnpm check:contrast`, `pnpm build`, and the Playwright suites affected by the shell, navigation, projects, resources, command palette, responsive, accessibility and screenshots specs. Update selectors/expectations in existing specs where the shell changed; add specs for the canvas, panel, table toggle, environment switcher, shortcuts and the breakpoint acceptance items. For e2e isolation (ports, TMPDIR, Postgres container, `E2E_BASE_URL=http://localhost:<port>`, `KUBEIFY_DATABASE_CONNECT_TIMEOUT=30s`), read `/home/chark1es/.claude/projects/-home-chark1es-kubeify/memory/parallel-web-e2e-and-docker-desktop.md` and `.../shared-test-postgres-connections.md`, `.../cargo-test-binary-location.md`, `.../fresh-worktree-cold-build.md` (the server binary build is slow the first time).
- Update the `/_gallery` sample screens (`web/src/app/(mock)/_gallery/screens/*`) so the project, resource, deploy-log and servers screens show the new design with sample data, and capture screenshots of the **running app** into `docs/screenshots/railway/` (dark and light at 1440×900: projects, canvas, panel on Overview, panel on Deployments with a live log, table view, palette, servers; plus canvas and panel at 390 dark). Look at every screenshot and fix what's off.
- Never run installers or host-modifying steps on this workstation; no sudo; no destructive Docker beyond your own test containers.
