# Council review brief: Railway-inspired variations

You are one of three independent reviewers. **Read-only: do not modify, create or delete any file, do not commit, do not run installs.** Repo root: `/home/chark1es/.t3/worktrees/kubeify/chark1es-943f0efc-e9bc546c0f368cbf`.

The owner of Kubeify (a self-hosted Docker/Kubernetes deploy platform) asked: "Improve the UI to follow a UI like Railway. Make it a UI that Theo (theo from t3.gg) would like / approve of." Three designers each built one static prototype. You judge them on **the code** and on **Theo's own preferences and design taste**.

Read:
- `docs/design-options/railway/BRIEF.md` — the brief all three worked from (includes a summary of Theo's taste; add what you know yourself, and say where you are unsure).
- The three variations, each with `index.html`, `README.md` and `shots/*.png` (1440×900 dark and light, plus 390px phone shots):
  - `docs/design-options/railway/a-canvas/` — canvas with a slim rail, keeps today's monochrome ink tokens.
  - `docs/design-options/railway/b-command/` — keyboard-first, dark hero, cyan accent, split pane, canvas/table toggle.
  - `docs/design-options/railway/c-workspace/` — no sidebar, top-bar tabs, rich nodes with sparklines, floating sheet.
- Look at the screenshots if you can view images; otherwise judge from the HTML/CSS.
- For feasibility, the real app: `web/src/styles/tokens.css`, `web/src/components/shell/`, `web/src/components/ui/`, `docs/design.md`, `web/PRODUCT.md`. The real app is Next.js 16 + `@ui-sdk/react`, a pure frontend over a Rust API.

For **each** variation give:
1. **Score /10** overall, plus one line each on: Theo fit (speed, keyboard, density, dev-tool aesthetic, no slop), Railway fidelity (canvas, panel, environment switcher), code quality of the prototype (structure, tokens, accessibility, contrast, responsive), and feasibility of porting it into `web/` (what changes, risk, size).
2. **Must-fix issues** (concrete, with file/selector or screenshot name), ranked. Only real problems; no wishlist features.

Then:
3. **Your pick** for the owner to implement, and why, in 3–5 sentences. If the best answer is a combination, name exactly which parts to take from which variation, and keep it small.
4. **Scope warnings**: anything a designer added that we should *not* build (invented features, fake data, things with no API).

Keep the whole review under 900 words. Be direct; disagreement with the brief is welcome if you justify it.
