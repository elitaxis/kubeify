# Kubeify design options — shared brief

The owner rejected two UI attempts:
1. Phase 0 shell: "looks and feels way too generic."
2. The "survey map" redesign (commit `305fdba`, screenshots in `docs/screenshots/redesign/`): "It looks and feels AI generated. I want it to feel **modern, clean and organized**. The UI just doesn't sit well with me."

We are producing **six distinct design options** as static prototypes so the owner can pick one. Each option is built by a different designer, from a different direction (given in your task). Same content in all six, so they compare fairly.

## What "AI-generated" means here — avoid all of it
- Forced metaphors and themes (maps, contour lines, "stations", topography, blueprints, terminals-as-decoration).
- Gimmick "signature details" that need explaining; decorative SVG flourishes; gradient blobs; glows; glassmorphism.
- Purple/violet/plum accents, purple-to-blue gradients.
- Explanatory filler copy ("Everything you deploy lives in a project."), numbered how-to lists on every empty state, banners stating the obvious.
- Title Case Everywhere, emoji, sparkle icons, cute microcopy.
- Every element boxed in a bordered card; uniform rounded-xl everything; heavy shadows.
- Oversized hero typography inside an app; low information density pretending to be "calm".

## What we want
Modern, clean, organized — the feel of a carefully made professional tool (think the craft level of Linear, Vercel, Railway, Stripe Dashboard, Raycast, Height, Plain) **without cloning any of them**. Clear hierarchy, crisp alignment on a real grid, consistent spacing rhythm, restrained color with one accent, typography that does the organizing, information density appropriate for an ops tool, sentence case, short plain labels. It should look like a real product a senior product designer shipped, not a concept piece.

## Hard constraints (from `docs/spec.md` §12)
- Top-level navigation: exactly **Projects, Servers, Backups, Settings** (a sidebar per spec; its form is your call — full, slim, inset, etc.). Plus a global search / command palette trigger (Cmd/Ctrl+K) and an account/org area.
- One accent color. A single type scale. Light **and** dark themes, both designed deliberately; WCAG AA contrast for text.
- Status always visible but quiet: small indicator + plain-language label ("Running, 3 of 3 healthy").
- Resource page tabs: Overview, Deployments, Logs, Terminal, Environment, Domains, Settings. Every action in exactly one obvious place; one primary action per view.
- Clean-room: never look at or imitate Coolify.

## Screens to mock (identical content across options)
Build these as **one self-contained static HTML file** with a small screen switcher (and a light/dark toggle) so the owner can flip between them:

1. **Projects list** — 4 projects: `larchwood` (3 environments, 12 resources, production degraded: 1 of 5 resources degraded), `harbor-api` (2 envs, 6 resources, all healthy), `atlas-docs` (1 env, 2 resources, all healthy), `billing` (2 envs, 4 resources, a deploy in progress). Primary action: New project.
2. **Project overview** (`larchwood`): environments production (protected; 5 resources, 1 degraded), staging (5, all healthy), preview-482 (deploying from pull request #482); resource table for production: api (App, Running 3 of 3 healthy, deployed 42 min ago), web (App, Running 2 of 2, 3 h ago), worker (App, Degraded 1 of 2 healthy, 42 min ago), postgres (Database, Running primary + 1 replica, 14 days ago), nightly-report (Cron job, Idle, next run 02:00 UTC). A pending approval: "Deploy api 4.12.1 to production", requested by mira 7 min ago, changes WORKER_CONCURRENCY 4→8 and DATABASE_POOL_SIZE 10→20, needs 1 Maintainer approval. An activity feed: mira requested deploy (14:21), worker marked degraded (13:58), tomasz deployed api 4.12.1 to staging (13:40), ade changed 2 variables on api in staging (13:31), yesterday: lin's deploy of web 2.8.1 to production failed at build (18:12), postgres backup restored into staging and verified (02:14).
3. **App resource page** (`api` in production, Overview tab): status Running 3 of 3 healthy; image ghcr.io/larchwood/api:4.12.1, deploy #1482 by tomasz 42 min ago, commit 9c1e4b2 "Cache tenant lookups for 30 s", took 3m 53s with stages Queued 0:02 / Build 1:48 / Push 0:21 / Roll out 1:12 / Healthy 0:30; replicas api-7f9c4-2xk8q (ams-1, ready, 0 restarts, 312 MB), api-7f9c4-9wmtn (ams-2, ready, 0, 298 MB), api-7f9c4-r4j1d (ams-2, ready, 1, 305 MB); CPU 38% of 1.5 cores, memory 0.9 of 1.5 GB; public URL https://api.larchwood.example, internal http://api.production.internal:8080, health check GET /healthz every 10 s. Actions: Redeploy (primary), Roll back to #1481. Notice that a newer deploy awaits approval.
4. **Deploy log** (deploy #1483, in progress at Build): stage progress + a monospace log with ~40 realistic lines (BuildKit steps, cache hits, a warning line), search box, follow toggle.
5. **Servers list** — 3 servers: ams-1 (Healthy, 4 vCPU, CPU 31%, mem 58%, disk 41%, Docker 29.9.3, 14 workloads), ams-2 (Healthy, CPU 47%, mem 71%, disk 63%, 11 workloads), fra-1 (Warning: disk 88% full, CPU 12%, mem 34%, 4 workloads; 2 updates available). Primary action: Add server.
6. **Sign in** — email + password, "Continue with GitHub" and "Continue with SSO" (OIDC), passkey option.

## Deliverables (in your own folder `docs/design-options/0N-<slug>/`)
- `index.html` — self-contained (inline CSS/JS; web fonts from Google Fonts or system fonts only; no frameworks/CDNs beyond fonts), screen switcher + theme toggle (respect `prefers-color-scheme` initially), responsive enough to look right at 1440px and 390px.
- `README.md` — the direction in ≤150 words: principles, type (fonts and why), color tokens for both themes (hex), spacing/radius scale, what makes it feel organized.
- Screenshots via Playwright (use the install in `/home/chark1es/kubeify/web/node_modules` — e.g. a small Node script run with `node` that imports `@playwright/test`'s `chromium`; Chromium is already installed in the user cache): `shots/<screen>-<light|dark>.png` at 1440×900 full-page for all 6 screens, plus `shots/project-mobile-light.png` at 390px. Keep scripts in your folder.
- Then **look at your own screenshots** and iterate until it genuinely meets the bar above.

## Rules
- Only write inside your own `docs/design-options/0N-<slug>/` folder. Don't touch `web/`, Rust crates, or other options' folders. Don't look at the other options' folders (independence matters).
- Don't install anything globally, no sudo, no destructive Docker. Don't commit or push.
