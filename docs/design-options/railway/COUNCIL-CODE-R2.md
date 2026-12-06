# Council code review, round 2: fixes to the Railway-style UI

**Read-only: do not modify, create or delete any file in the repo, do not commit, do not run installs or builds that write into the repo.** Repo root: `/home/chark1es/.t3/worktrees/kubeify/chark1es-943f0efc-e9bc546c0f368cbf`.

Round 1 brief: `docs/design-options/railway/COUNCIL-CODE-R1.md` (scores: GLM 8.5 ready, DeepSeek 7 ready-with-fixes, Sol 6 not ready). The fixes are in `git diff e5a2580..HEAD` (5 commits). Items fixed:

- A. Phone modal focus: crossing to ≤900px moves focus into the dialog from outside; skip link inert while modal; loading/error panel headers have back/close; focus moves from the loading heading to the loaded one.
- B. Deleted-resource restore checks `resource:delete` per environment again.
- C. WCAG 2.1.4: a "Single-key shortcuts" preference (Settings → Appearance) turns off `G`/`A`/`V` and their hints; ⌘/Ctrl+K always on; never fire while typing.
- D. Edges read variables through the cache (`useApiMany`) so Environment-tab invalidation refreshes them; max 4 concurrent, aborted on change/unmount, not fetched on phones.
- E. `?deployment=` loads by id or says "Deploy not found"; truncated list links to the full page. (Commit *message* can't be shown: the API only carries the SHA. Accepted; no backend change in this work.)
- F. Tile live state resets on deployment change; one layout mounted per breakpoint; one shared events socket per deployment; elapsed from `started_at` when available.
- G. Arrow navigation pans the selected tile into view.
- H. Closing panels uses `router.replace`.
- I. Fixture: unique per-environment ids; staging history spec.
- J. Palette tab commands registered once.
- K. `axeWithStaticChrome` scrolls to top first.

Decided and **not** changing: Approve/Reject in the resource Overview/Deployments tabs (pre-existing behavior), switcher polling, the viewer approval count, the unknown-environment notice, the hand-rolled focus trap.

Gates (reported by the implementer): lint, typecheck, contrast 80/80, both builds, Playwright main 171/171, phases 70/70.

**Scope is closed.** Check that your round-1 must-fixes are resolved (with evidence in code), and look for real defects the fixes introduced (shared socket lifecycle, `useApiMany` caching/abort, preference application before first paint, focus logic). No new features or polish.

Reply (under 500 words): **Score /10**; round-1 items **not resolved** or "none"; **new defects** introduced by the fixes (file:line + failure scenario) or "none"; **Verdict**: ready to merge / ready with the listed fixes / not ready.
