# Create flow: add a resource from the canvas

**Flow.** `N`, New resource, the empty canvas and ⌘K/Ctrl+K open one ranked list in the resource panel slot. Pick a row, check one short form, press one button; the panel becomes the new resource. Esc steps back.

| Path | Keystrokes | Clicks |
|---|---|---|
| Newest repo → building | `N` `↵` `↵` = 3 | 3 |
| Named repo → building | `N` `d` `o` `c` `↵` `↵` = 6 | 3 |
| Postgres → ready | `N` `p` `o` `s` `↵` `↵` = 6 | 3 |
| Image → rolling out | `N` `i` `m` `a` `↵`, paste, `Ctrl+↵` = 6 + paste | 3 + paste |

Deploy stays disabled, reason shown, until detection for this repo, branch, root and builder settles (~1 s).

**Deploy coordinates** `POST /resources` → `variables/import` → `POST /resources/{id}/deploy`. Outcomes: queued, awaiting approval or refused. If a later step fails, the resource is kept and **Resume** continues from that step (17).

**Calls.**
- Repo: `source/detect`, rerun on input changes; stale answers dropped.
- Database: `POST /databases`; Connect shows `connection.reference` for every engine.
- Compose: `compose/validate` is the authority; paste mode maps exact field paths to lines, otherwise path and message.

**Defaults.** Ports, health, volumes, files, hooks: defaults, changed later in Settings. **More options** opens the existing full form (`new-resource-screen.tsx`) (private Git deploy keys).

**Data notes.**
"In staging: api" tags match existing resources' sources; the approvals count is project-wide, as in the real app; "Listed …" is `repositories_synced_at`; "Building on" is `build_server_id`; `pushed_at` is being added.

**Departures.** Main flows run in staging; production is protected (16). A compose stack is one tile listing its services.

**Mapping to `web/`** (~1,700 lines):
- `canvas-screen.tsx`: `?new=` opens the panel; `N` uses `useShortcut`; palette commands.
- New `features/create/`: `add-panel`, `add-list`, `detect-card`, `deploy-steps` (with Resume), `database-step`, `compose-step`, `image-step`, `connect-github`.
- `tile.tsx` (ghost tile), `source-fields.tsx` (`builder`, commands).
