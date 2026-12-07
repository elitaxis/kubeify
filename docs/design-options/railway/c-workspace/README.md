# C — Top-bar workspace

**Idea.** No sidebar, all canvas. One 48px top bar (org, Projects / Servers / Backups / Settings as tabs, a ⌘K search field, approvals, account). Inside a project, a 44px project bar holds the crumb, an environment segmented control with status dots, and project actions. Projects are tiles with a miniature service graph. Nodes are 236×128: name, replica pips, image, status sentence, last deploy, a CPU sparkline (not on cron jobs). A service opens in a floating sheet (12px radius, float shadow); the environment sheet holds the approval and activity.

**Bends the spec.** §12 asks for a sidebar; this has a top bar instead. Phones get a bottom tab bar.

**Accent: ink.** Every hue is already a status color, so a colored accent would compete with status on the canvas.

**Tokens** (dark / light): bg `#0F0F0E`/`#FCFCFB`, canvas `#0B0B0A`/`#F4F4F2`, grid dot `#252523`/`#D4D4CF`, surface `#171716`/`#FFFFFF`, border `#262624`/`#E7E7E4`, strong `#363633`/`#D3D3CF`, edge `#3D3D3A`/`#C4C4BF`, text `#EDEDEA`/`#121212`, text-2 `#ACACA7`/`#52524E`, text-3 `#8A8A85`/`#6B6B66`, ink `#EDEDEA`/`#121212`. Status colors as in `tokens.css`.

**Type, space.** Geist 12/13/15/20, Geist Mono 12, tabular numbers. 8px grid. Radius: 4 for controls, 6 for buttons, 8 for nodes and frames, 12 for the sheet and palette.

**Real app.** Shell: `app-shell.tsx`, `shell.module.css`, `sidebar-nav.tsx` → `top-nav.tsx`, `mobile-nav.tsx` → bottom bar (~400 lines). Kit: `page-header.tsx` gains a project-bar mode, `environment-band.tsx` → segmented switcher, `side-panel.tsx` gets a non-modal floating variant (~250). New: `project-canvas` (layout, edges, node, pan/zoom, ~900) and route-driven sheets reusing the resource tabs (~300). Tokens: +4 (`canvas`, `grid-dot`, `edge`, `shadow-sheet`).
