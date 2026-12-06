# Council review, round 2: refined variation A

You are one of three independent reviewers. **Read-only: do not modify, create or delete any file, do not commit, do not run installs.** Repo root: `/home/chark1es/.t3/worktrees/kubeify/chark1es-943f0efc-e9bc546c0f368cbf`.

Context: `docs/design-options/railway/COUNCIL.md` (round 1 brief) and `docs/design-options/railway/BRIEF.md`. In round 1 all three reviewers picked variation A (`docs/design-options/railway/a-canvas/`, scores 8, 8, 8.5). It has since been refined in place to fix the round-1 must-fixes:

1. Panel bound to the selected resource (per-resource head, Overview, Deployments); phone back button closes it.
2. Environment switcher is a real keyboard menu with status dots, and switching changes the canvas (staging all healthy, preview-482 building).
3. Canvas fits the visible area at 900–1200 px with the panel open; pan by drag/scroll.
4. Only shortcuts that work are shown (arrows, Enter, Esc, G then P/S/B/,, A, V, Cmd/Ctrl+K); `aria-keyshortcuts` matches.
5. Command palette is a real combobox (input, live filter, aria-activedescendant, Enter runs, focus trap/return).
6. Panel focus to heading on open; Esc returns focus to the node.
7. Backups/Settings go to placeholder screens; no `aria-current="false"`.
8. Edges use control-edge colour: 3.38:1 light, 3.53:1 dark (open resource 7.65 / 8.41).
9. Deploy #1483 has its own commit `e71d0c3` / `api:4.12.2`.
10. Borrowed from B: Canvas/Table toggle (`V`) with a "Depends on" column.
11. Borrowed from B: live build stage bar on the api node during #1483.

README now states: approvals reuse `RequestCard`/`ProjectRequests` from `web/src/features/deploy-controls/requests.tsx`; deterministic auto-layout, no stored layout; edges only from API-backed relationships, otherwise none; table backs onto `DataTable`.

Review `a-canvas/index.html`, `README.md` and the re-shot `shots/*.png` (now including `table-*.png`). Check that each round-1 must-fix is actually resolved (open the code; you may run the page headlessly with Playwright from `/home/chark1es/kubeify/web/node_modules` if you want, writing nothing into the repo), judge it again on Theo's taste and Railway fidelity, and on whether it's a sound blueprint for porting into `web/`.

Reply (under 600 words) with:
1. **Score /10.**
2. Round-1 items you consider **not resolved** (with evidence), if any.
3. **New must-fix issues** only if they are real defects that would carry into the port. No new features, no wishlist: scope is closed. Say "none" if none.
4. **Verdict:** is this ready to be the blueprint for implementing the real app? yes / yes with the listed fixes / no.
