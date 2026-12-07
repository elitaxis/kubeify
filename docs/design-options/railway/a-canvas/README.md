# A: Canvas with a rail

**Idea.** A project is a canvas of service tiles. Clicking a tile opens that resource in a panel over the right 45% with the seven resource tabs; the canvas stays visible. `V` switches to a dense table of the same services. A 56px rail has Projects, Servers, Backups and Settings (`G` then `P/S/B/,`). The top bar holds `org / project`, the environment switcher (a status dot per environment) and ⌘K.

**Approvals and activity.** One project panel in the same slot, opened by "1 waiting for approval" (`A`). It reuses `RequestCard` and `ProjectRequests` from `features/deploy-controls/requests.tsx`.

**Tokens.** `tokens.css`, unchanged: ink `#121212`/`#EDEDEA` is the only accent, surfaces `#FCFCFB`·`#F5F5F3`·`#FFFFFF` / `#0F0F0E`·`#141413`·`#171716`. Edges use `--color-control-edge` `#8A8A85`/`#6A6A66`: 3.38:1 and 3.53:1 on the canvas. Edges for the open resource use `text-2`: 7.65:1 and 8.41:1. Geist and Geist Mono at 12/13/15/20, 8px grid, radius 3/4/6/8.

**Bends.** A rail instead of the 232px sidebar. On phones, a tab bar and a list.

**Mapping.**
- Layout is deterministic: columns follow dependency depth, and a database sits beside its dependents. There's no stored layout and no dragging. Edges need a dependency source the API can report. Without one, the canvas draws no edges.
- `shell/`: `sidebar-nav.tsx` becomes a rail, `app-shell.tsx` gets the top bar, `mobile-nav.tsx` becomes a tab bar (~450 lines).
- `ui/`: `side-panel.tsx` gets a non-modal variant; `resource-tabs` and `activity` are reused. The table uses `DataTable`.
- New `features/canvas/`: tiles, layout, edges, pan/zoom, keyboard selection, phone list (~900 lines).
