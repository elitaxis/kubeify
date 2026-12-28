---
version: 2
slug: "src-app"
primary_target: "src/routes"
related_targets: ["src/components", "src/features"]
---

# Surface brief: Kubeify dashboard (whole app shell + component kit)

Scope: every authenticated dashboard screen, the shell, the component kit, the dev gallery. Mode: Operate.
Audience/job: people running production on their own servers; check state, deploy/roll back, read logs, approve.
Constraints: spec §12 IA (sidebar = Projects/Servers/Backups/Settings), one accent, single type scale, AA in both themes, ui-sdk behaviors, 44 px touch targets on phones.
Authority: `docs/design.md` and the tokens in `src/styles/tokens.css`. This brief only summarises them; when they disagree, they win.

## Direction contract

Direction: option 01, "Swiss monochrome" (`docs/design-options/01-mono/`), chosen by the owner after rejecting a generic first shell and a themed "survey map" redesign as AI-generated. The earlier map/plum direction is retired; do not bring any of it back.

THESIS: a carefully made professional tool. Modern, clean, organized: hierarchy from type scale and weight, a real grid, one left edge, appropriate density for operations work.

OWN-WORLD: near-white page and a slightly sunken sidebar (inverted at night); ink (near-black, near-white at night) is the only accent and marks the one primary action per view, focus, the current tab and finished stages. Color means status only: a 6 px dot beside a plain sentence ("Running, 3 of 3 healthy"). Geist + Geist Mono; mono only for things people copy or compare (images, commits, IDs, addresses, paths, timestamps, logs). Tabular numbers. 8 px grid with a 4 px half-step; radius 4 for controls, 6 for frames.

STORY: the person sees what is running and what changed first; every action has one home; destructive things need the name typed.

FIRST VIEWPORT: sidebar left (brand, the four sections as text, org and account), page right with breadcrumb and the command palette trigger, page title with status line and the view's single ink action, then the work area (table, feed, or an empty state with one action).

FORM: hairline rules and type weight do the structuring; only single objects are framed (an approval, a notice, a log, a terminal, a diff, a dialog). Shadows only for things that float.

Avoid (the owner's rejection list, `docs/design-options/BRIEF.md`): forced metaphors or themes, signature flourishes that need explaining, decorative SVG, gradients, glows, glass, purple/violet/plum accents, filler copy and how-to lists, Title Case, emoji, a card around everything, heavy shadows, oversized type inside the app, low density pretending to be calm. Never reference or resemble Coolify.

FINISH: review every screen against `docs/design.md`, the impeccable checks and the Vercel Web Interface Guidelines in both themes, at desktop and 375 px, before a checkpoint.
