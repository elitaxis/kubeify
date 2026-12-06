# B — Keyboard-first, dark hero

**Idea.** Every view says how to drive it from the keyboard. Kbd hints sit on the primary action (`⌘↵`), in menus, the palette and rail tooltips (`G` then `P`); a status bar lists the view's keys. `V` switches between the canvas and a table of the same services. A service opens as a split pane; the canvas shrinks and refits. Approvals appear on the affected node, in the table row and in the palette. Node deploy state is a stage bar and replica pips, never a spinner.

**Tokens** (dark / light): bg `#0A0A0A`/`#FAFAFA`, raised `#0F0F0F`/`#FFFFFF`, surface `#141414`/`#FFFFFF`, surface-2 `#1A1A1A`/`#F2F2F2`, text `#EDEDED`/`#111111`, text-2 `#A3A3A3`/`#545454`, text-3 `#858585`/`#6A6A6A` (4.7:1 or better), accent `#3FC1DD`/`#0B6F86`.

**Accent.** Cyan marks whatever is happening now or will happen when you press Enter: focus, the selection, the primary button and work in progress. It replaces `--color-busy`, so the palette is one accent plus ok, warn and bad. It sits far from purple and the status hues. Text on the button reaches 8.6:1 in dark and 5.8:1 in light.

**Type and space.** Geist 13/20, Geist Mono 12 for values. A 4px grid; radius 3/5/7/10.

**Spec bend.** The sidebar becomes a 52px rail, so there is no nested project list.

**Real app.** `tokens.css`: new values plus an accent (small). `shell/`: replace the sidebar with a rail and add the top bar and status bar (medium). `command/`: add a preview pane, a scope token and prefixes (medium). New: canvas, split panel, view toggle (large; about 2–3 weeks).
