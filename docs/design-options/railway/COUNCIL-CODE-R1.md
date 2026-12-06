# Council code review, round 1: the Railway-style UI in `web/`

You are one of three independent reviewers. **Read-only: do not modify, create or delete any file in the repo, do not commit, do not run installs or builds that write into the repo.** Repo root: `/home/chark1es/.t3/worktrees/kubeify/chark1es-943f0efc-e9bc546c0f368cbf`.

Variation A (`docs/design-options/railway/a-canvas/`) was approved and has been built into the real app per `docs/design-options/railway/PORT.md` (scope items 1–8, out-of-scope list, acceptance criteria). Review the implementation: `git diff 86b7a35..HEAD -- web/ docs/design.md` (7 commits, ~4.6k lines in `web/src`, plus e2e specs in `web/tests/e2e/`, notably `canvas.spec.ts` and `support/sample-api.ts`). Screenshots of the running app: `docs/screenshots/railway/*.png`. Gates already pass: lint, typecheck, `check:contrast` (80/80), `next build`, Playwright main 159/159 and phase suites 70/70.

Judge on two axes:
1. **The code**: correctness bugs (state, routing, URL params, focus, data fetching, races, permission handling, error/empty/loading states), adherence to PORT.md and `web/AGENTS.md` (ui-sdk for behavior, kit components, no business logic in Next.js), accessibility, performance (the canvas fetches `/resources/{id}/variables` per resource for edges, plus a deployment events stream per running deploy: is that acceptable, and is it bounded?), test quality (do the specs really verify the acceptance items, or only mocks of themselves?).
2. **Theo's taste** (see `docs/design-options/railway/BRIEF.md`): does the running app feel fast, keyboard-first, dense, honest, Railway-grade? Judge from the screenshots and the interaction code.

The implementer flagged two deviations; give a verdict on each:
- The axe helper now runs with the sticky top bar/tab bar in normal flow (axe flagged "partially obscured" targets under the sticky bars). Acceptable, or a hidden real problem?
- Project management (environments, deleted items, members, delete project) moved to a new `/projects/{id}/settings` page reachable from the project switcher and palette.

Reply (under 900 words) with:
- **Score /10.**
- **Must-fix defects**, ranked, each with file:line and a concrete failure scenario. Only real defects in this diff (correctness, a11y, acceptance criteria not met, out-of-scope things that were built). No wishlist features; scope is closed.
- **Nits** (at most 5).
- **Verdict:** ready to merge / ready with the listed fixes / not ready.
