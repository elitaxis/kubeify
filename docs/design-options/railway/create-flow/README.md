# Create flow: add a resource from the canvas

**Flow.** `N`, New resource, the empty canvas and ⌘K open one searchable list in the resource panel slot; the canvas stays visible. Choose a row, review one form, press one primary button: the panel becomes the new resource. Esc goes back.

| Path | Keys | Clicks |
|---|---|---|
| Repo → building | `N` `↵` `↵` (newest repo), or `N` *doc* `↵` `↵` | 3 |
| Postgres → ready | `N` *pos* `↵` `↵`, or ⌘K *postg* `↵` `↵` | 3 |
| Image / Compose | `N` *ima* `↵`, paste, Ctrl `↵` | 3 + paste |

**API per step.**
- List: installations, `…/repositories`, `/databases/catalogue`.
- Repo: `POST /source/detect`, rerun on root or branch change. Deploy needn't wait: `auto` decides at build time.
- Deploy: `POST /resources` (git + `builder`) → `variables/import` → `POST /resources/{id}/deploy`.
- Database: `POST /databases`; Connect shows `connection.reference`.
- Compose: `compose/validate`, debounced as you type.
- Connect: `github/apps/manifest`.

**Departures.**
- The hero flows run in staging, because production is protected (shown in step 16).
- A compose stack is one tile, listing its services, because that's how the API models it.

**Left out.** Templates, cron jobs, health/volumes/files/hooks (later, in Settings), domains, metrics, build server choice.

**API gaps.**
1. `pushed_at` on `GithubRepositoryView`, for latest-push-first.
2. Line numbers on compose errors (pasted files are mapped in the browser).
3. `source/detect` accepting an image (EXPOSE port, public or private).
4. Optional: `deploy` and `variables` on `CreateResourceRequest`, so Deploy is one atomic call.

**Mapping to `web/`** (~1,500 lines):
- `canvas-screen.tsx`: `?new=` opens the panel. `N` uses `useShortcut`, like `V` and `A`. Palette commands.
- New `features/create/`: `add-panel`, `add-list` (shared with the empty state), `detect-card`, `database-step`, `compose-step` (gutter editor), `image-step`, `connect-github`.
- `tile.tsx`: a ghost tile.
- `source-fields.tsx`: `builder`, build and start commands.
- `new-resource-screen.tsx` remains for deep links.
