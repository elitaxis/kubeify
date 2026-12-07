# Council code review, round 4: verify the round-3 fixes

**Read-only: do not modify, create or delete any file in the repo, do not commit, do not run installs or builds that write into the repo.** Repo root: `/home/chark1es/.t3/worktrees/kubeify/chark1es-943f0efc-e9bc546c0f368cbf`.

Round 3 (`docs/design-options/railway/COUNCIL-CODE-R3.md`): GLM 9 ready, DeepSeek 9 ready, Sol 8 not ready with three items. The fixes are in `git diff d15af61..HEAD` (4 commits, about 280 lines):

1. **Panel history, generally.** Any navigation that stays inside the same open canvas panel (tab changes, "All deployments" in `overview-tab.tsx`, palette commands such as "Open api" / "api settings", deploy deep links) replaces the history entry through one mechanism (`web/src/lib/navigation.ts`). Only opening the panel from the canvas pushes; closing replaces.
2. **`useApiMany` invalidations.** A key owned by the active edge batch that is invalidated reloads only through that batch's slots and abort signal, so the cap of 4 concurrent requests holds (`web/src/lib/data.ts`).
3. **Chord across an off/on toggle.** Turning single-key shortcuts off clears a pending `G`, so `G` → off → on → `P` does not navigate (`web/src/components/shell/shell-shortcuts.tsx`).

New e2e specs cover all three (`web/tests/e2e/canvas.spec.ts`).

**Scope is closed.** This is a verification round: check that these three items are resolved and that the fixes introduced no real defects (correctness, a11y, history, races). No new features, polish or wishlist items. Earlier decisions stand (Approve/Reject staying in the resource tabs, switcher polling, the hand-rolled focus trap).

Reply (under 300 words): **Score /10**; items **not resolved** or "none"; **new defects** (file:line + concrete scenario) or "none"; **Verdict**: ready to merge / not ready.
