# Port brief: build the add-a-resource flow into the web app

The council approved the create-flow prototype (`docs/design-options/railway/create-flow/`, rounds 1–2: Sol 7.5 → 8, DeepSeek 7.5 → 8, GLM 9 → 9, all "build with the listed fixes"). Build it into `web/` on top of the Railway canvas (PR #13) and the Railpack backend (`docs/design-options/railway/create-flow/RAILPACK.md`: `builder`, `build_command`/`start_command`, `$PORT`, `POST /environments/{id}/source/detect`, `pushed_at` on GitHub repositories). The prototype is the **visual and interaction blueprint**, not code to copy: rebuild it with the kit, ui-sdk and the real API.

Read first: `web/AGENTS.md` (Next.js 16 is not the version you know; ui-sdk rules), `docs/design.md`, `web/PRODUCT.md`, `docs/design-options/railway/BRIEF.md`, this folder's `README.md`, `index.html` and `shots/*.png`, `RAILPACK.md`, and the canvas port brief `docs/design-options/railway/PORT.md` (same working rules).

## Scope (build exactly this)

1. **Entry points.** "New resource" in the canvas header, the empty-canvas call to action, `N` (via the existing shortcut hook, respecting the single-key shortcuts preference), and palette commands ("New resource", "Deploy a repo", "Add PostgreSQL", …). All open the add panel in the canvas's right-hand panel slot, reflected in the URL (e.g. `?new=` / `?new=github&repo=…`) so Back/Forward and reloads work like the resource panel (opening pushes, steps inside replace).
2. **Add list.** One ranked, keyboard-searchable list: GitHub repositories (latest `pushed_at` first, "pushed X ago"), database engines from `/databases/catalogue`, Docker image, Docker Compose, Git URL, volume. Ranking: label prefix, then word start, then substring; hidden keywords last (`pos` → PostgreSQL, `doc` → a repo named docs).
3. **Repo path (the hero).** Detection card from `source/detect` (Railpack: providers/framework/versions/commands; Dockerfile: path; `problems` with hints), rerun on repo/branch/root/builder change with stale answers discarded. Name, branch and environment inline. Collapsed: build and run (root, builder, build/start command), variables (paste a `.env`), server. Deploy disabled with the reason shown until detection for the current inputs settles. A dashed ghost tile on the canvas mirrors the name while editing; **the canvas viewport is not changed by the ghost tile**.
4. **Deploy coordination.** Create → import variables → deploy, each step shown. End states as the API returns them: queued, awaiting approval (protected environment: the button reads "Request deploy", then the pending request is shown), refused (deploy freeze etc.). If a step after create fails, the resource is kept and **Resume** continues from the failed step, bound to the created resource **and its environment** (switching the top-bar environment must not retarget it), and is still offered after closing and reopening that resource (derive from server state: a resource with no deployment yet). On success the panel becomes the resource's Deployments tab with the live log (existing components).
5. **Database.** Engine → default version → Create (`POST /environments/{id}/databases`). Show actual readiness from the API (deploying/waiting for approval/ready, consistent between tile and Overview) and `connection.reference` with copy.
6. **Docker Compose.** Paste or from a repository (repo + path picker). `compose/validate` is the authority; service list in the server's start order; unset variables counted once, required blanks block Deploy; in paste mode map exact field paths to lines, otherwise path + message. One tile per stack listing its services.
7. **Image.** Reference + optional port (empty = no traffic, like a worker); Deploy disabled while empty. No registry lookup.
8. **GitHub not connected.** Inline: start the existing manifest/installation flow in a new tab (gated by `provider:manage`), show the waiting state, and continue only when the installation/repository sync actually reports it (poll the existing endpoints), not on tab focus.
9. **Permissions.** Effective permissions and environment policy decide every entry (list, palette commands, each form, Approve buttons): shown, not hidden, with who can act.
10. **More options** opens the existing full form (`new-resource-screen.tsx`) with what was entered so far, e.g. for private Git deploy keys. It must work on phones.
11. **Phones.** Full-screen modal panel (dialog semantics, rest inert, focus trapped including `<summary>` foldouts, Back closes, focus returns to the visible opener), no autofocus of the search.

**Out of scope:** templates/marketplace, image registry lookups or EXPOSE detection, a combined create+deploy endpoint, compose line numbers from the server, any new backend change (stop and report if one is needed), anything Coolify-like.

## Acceptance (from the council)

- `N ↵ ↵` can never deploy past a known detection problem or with stale detection.
- Deploy shows queued before building; awaiting approval and refused are reachable and correct.
- Resume: survives closing/reopening the panel, never retargets to another environment.
- Focus: Esc/Back restores the invoking control and the list query; ⌘/Ctrl+K opened from a field and closed with Esc returns to that field; Ctrl/⌘+Enter submits only the active visible form; Esc in a filled textarea leaves the editor first.
- Only shortcuts that work are shown (canvas and table hints included); `aria-keyshortcuts` matches.
- A Deployer cannot approve a production request; approval rules come from policy.
- WCAG 2.2 AA both themes (`pnpm check:contrast`, axe in e2e), visible focus, reduced motion, no horizontal scroll at 390px.

## Working rules

Same as `docs/design-options/railway/PORT.md`: commit in logical steps, **no Co-Authored-By or any Claude attribution lines**, do not push; pnpm via `--offline --store-dir /home/chark1es/kubeify/web/.pnpm-store`; gates `pnpm lint`, `pnpm typecheck`, `pnpm check:contrast`, `pnpm build`, gallery build, Playwright main + phase suites (isolated per the memory notes), revert screenshot churn you didn't intend. Add e2e specs (with `tests/e2e/support/sample-api.ts` mocks for detect/compose/databases/GitHub) for every acceptance item. Update the `/_gallery` screens, and capture the **running app** into `docs/screenshots/railway/create/` with the same names as the prototype shots (dark + light 1440×900, plus 02/04/06 at 390 dark). Look at every screenshot and fix what's off.
