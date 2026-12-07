# Council code review, round 3: verify the round-2 fixes

**Read-only: do not modify, create or delete any file in the repo, do not commit, do not run installs or builds that write into the repo.** Repo root: `/home/chark1es/.t3/worktrees/kubeify/chark1es-943f0efc-e9bc546c0f368cbf`.

Round 2 (`docs/design-options/railway/COUNCIL-CODE-R2.md`): GLM 9 ready, DeepSeek 8.5 ready, Sol 7.5 ready with fixes. The fixes are in `git diff 8d14cbc..HEAD` (4 commits):

1. `useApiMany` holds the 4-request cap across batch changes; every request carries the current batch's signal; nothing survives unmount.
2. An abort while reading the JSON body is rethrown, never cached as `undefined`.
3. Malformed or 400/404/422 `?deployment=` shows "Deploy not found" (no Retry); empty behaves as absent.
4. Inside the canvas panel, tab changes replace history (open pushes; tabs and close replace).
5. The shared events stream buffers up to 5000 log frames for late joiners; the deploy log orders by line number.
6. Turning single-key shortcuts off disarms a pending `G`.
7. No hydration mismatch with shortcuts off (hook reads "on" until hydration; hints hidden pre-paint by CSS on `html[data-single-key-shortcuts=off]`).
8. Test helper counts only currently open sockets.
9. Palette keeps "Open {resource}" and "{resource} settings" while the panel is open, without duplicates.

Gates (implementer): lint, typecheck, contrast 80/80, both builds, Playwright main 178/178, phases 70/70.

**Scope is closed.** Check your round-2 items are resolved and that these fixes introduced no real defects. No new features or polish.

Reply (under 350 words): **Score /10**; items **not resolved** or "none"; **new defects** (file:line + scenario) or "none"; **Verdict**: ready to merge / not ready.
