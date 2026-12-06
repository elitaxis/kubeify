# Railway-inspired variations: shared brief

The owner asked: "Improve the UI to follow a UI like Railway. Make it a UI that Theo (t3.gg) would like / approve of." We are producing **three variations** as static prototypes, screenshotted, so the owner can compare them and a review council can judge them on the code and on Theo's taste.

Read first: `docs/design-options/BRIEF.md` (the original brief: the avoid-list and the exact sample content), `docs/design.md` (current design system, option 01 Swiss monochrome), `web/src/styles/tokens.css`, `web/src/components/shell/` and `web/src/components/ui/` (the real app's shell and kit). Look at `docs/design-options/01-mono/shots/*.png` to see where the product is today. Don't open the other `railway/` variation folders (independence matters).

## What "like Railway" means here

Take Railway's *structure and interaction model*, not its brand:
- A project is a **canvas**: services (apps, databases, cron jobs) are nodes on a quiet dotted grid, with lines for the connections between them. You see the whole system at a glance, with status on each node.
- Clicking a node opens the service in a **panel beside the canvas** (the canvas stays visible), with its own tabs. Our resource tabs are fixed by spec: Overview, Deployments, Logs, Terminal, Environment, Domains, Settings.
- An **environment switcher** in the top bar (production / staging / preview-482), with the project name as the crumb.
- Dark-first, calm, dense, very little chrome. Deploy state is live and obvious on the node (building, deploying, healthy, crashed).
- Cmd/Ctrl+K reaches everything.

Do not copy Railway's logo, purple brand color, illustrations, copy or exact layouts. Clean-room: never look at or imitate Coolify.

## Theo's taste (as publicly known; use your own knowledge, flag uncertainty)

Theo Browne (t3.gg, creator of create-t3-app and T3 Chat) reviews dev tools on video. What he consistently rewards and punishes:
- **Speed you can feel.** Instant navigation, no spinners where data could be shown, no layout shift, optimistic updates, skeletons only when unavoidable. Motion is short and functional.
- **Keyboard-first.** Command palette, visible shortcuts, everything reachable without the mouse.
- **Good defaults, few clicks.** The common path (deploy, see logs, roll back) is one obvious action. No wizards for simple things, no modal stacks, no settings mazes. He mocks the AWS console.
- **Dense and honest.** Shows real information (commit, who, how long, what failed) instead of marketing filler. Error states that say what broke.
- **Modern dev-tool aesthetic.** Dark by default, Vercel / Linear / Railway-grade craft, crisp type, monospace for code values. Not enterprise, not cute.
- Dislikes: Kubernetes-style YAML exposure where a simple control would do, "AI slop" looks, gratuitous gradients, things that look like a template.

## Hard constraints (still apply)

- Top-level destinations are exactly **Projects, Servers, Backups, Settings**, plus Cmd/Ctrl+K search and an account/org area. Spec §12 wants a sidebar; a slim rail counts. If your variation uses a top bar instead, say so in your README so the owner can decide.
- One accent. **No purple, violet, plum or purple-blue gradients** (the owner rejected that). The current product's accent is ink (near-black / near-white); you may keep it or choose one other restrained accent and justify it.
- Light and dark both designed (dark is the hero), WCAG 2.2 AA text contrast, visible focus, sentence case, no emoji, no filler copy, status as a small indicator plus a plain label.
- Each action in one obvious place, one primary action per view.

## Screens (identical content across variations)

Use the sample content from `docs/design-options/BRIEF.md` "Screens to mock" (larchwood, harbor-api, atlas-docs, billing; api deploy #1482; deploy #1483 log; servers ams-1, ams-2, fra-1). Canvas connections for larchwood production: web → api, api → postgres, worker → postgres, nightly-report → postgres. Build these screens:

1. `projects` — projects list (each project shows a small preview of its services and their status).
2. `canvas` — larchwood, production selected: the canvas with the five nodes, the pending approval ("Deploy api 4.12.1 to production", mira, 7 min ago, WORKER_CONCURRENCY 4→8, DATABASE_POOL_SIZE 10→20, needs 1 Maintainer approval) and the activity feed placed where they belong in this model.
3. `service` — the canvas with the `api` panel open on Overview (content from the original brief's screen 3).
4. `deploy` — the `api` panel on Deployments with deploy #1483 in progress at Build and its log (~40 realistic lines, search, follow toggle).
5. `servers` — servers list.
6. `palette` — the command palette open over the canvas, with a query typed and grouped results (resources, actions such as "Redeploy api", navigation), shortcuts shown.

## Deliverables (in your own folder `docs/design-options/railway/<slug>/`)

- `index.html` — one self-contained file (inline CSS/JS, Geist and Geist Mono from Google Fonts, no frameworks), a screen switcher reachable via `#<screen>` hash and a `?theme=light|dark` param, responsive enough to look right at 1440px and 390px (on a phone the canvas becomes a list and the panel becomes a full screen).
- `README.md` (≤250 words): the idea, tokens for both themes (hex), type, spacing/radius, the accent decision, which spec constraint (if any) it bends, and **how it maps onto the real app**: which files in `web/src/components/shell/`, `web/src/components/ui/` and `web/src/styles/tokens.css` would change, what is new (canvas, panel), and the rough size of that change.
- `shoot.mjs` + `shots/`: Playwright screenshots, `shots/<screen>-<dark|light>.png` at 1440×900 (viewport, not full page, for canvas/service/deploy/palette; full page for projects/servers), plus `shots/canvas-mobile-dark.png` and `shots/service-mobile-dark.png` at 390×844. Resolve Playwright from the web app the same way `docs/design-options/01-mono/shoot.mjs` does (the worktree's `web/node_modules` may be missing: if so, run `pnpm install --frozen-lockfile --offline --store-dir /home/chark1es/kubeify/web/.pnpm-store` in `web/`, or import from `/home/chark1es/kubeify/web/node_modules`). Wait for fonts before shooting.
- Then **look at your own screenshots** and iterate until they meet the bar: would a senior product designer ship this, and would Theo say it looks like a real, fast, modern dev tool?

## Rules

- Write only inside your own folder. Don't touch `web/`, the crates, or other folders. Don't commit or push. Don't install anything globally; no sudo.
