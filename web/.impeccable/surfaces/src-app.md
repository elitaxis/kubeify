---
version: 1
slug: "src-app"
primary_target: "src/app"
related_targets: ["src/components"]
---

# Surface brief: Kubeify dashboard (whole app shell + component kit)

Scope: every authenticated dashboard screen, the shell, the component kit, the dev gallery. Mode: Operate.
Audience/job: people running production on their own servers; check state, deploy/roll back, read logs, approve.
Constraints: spec §12 IA (sidebar = Projects/Servers/Backups/Settings), one accent, single type scale, AA in both themes, UI SDK behaviors.
Assumptions: delegated run, no live interview; direction taken from the roll unattended.

## Direction contract

THESIS: Kubeify is the survey sheet of ground you own. The app reads like a precise topographic survey: cool map paper, green-black ink, hairline structure, and one overprint colour for change. It refuses the category default of a neutral grotesk on grey with a cobalt accent and an icon rail.

OWN-WORLD: Paper #f4f5f0 on a woodland-tint rail; ink #18201c; revision-plum accent (the overprint colour surveyors use for revisions) marks action, location, focus and change in progress. Night sheet: green-black relief ground, orchid overprint. Atkinson Hyperlegible Next + Mono. Status as shape-coded survey symbols (disc, triangle, diamond, ring, half-disc). Contour-ring mark.

STORY: The person sees what is running and what changed before anything else; every action has one home; destructive things need the name typed.

FIRST VIEWPORT: Tinted rail left (brand, four sections as text, current item cut from the same paper as the sheet it opens), paper sheet right with breadcrumb + palette trigger collar, page title and status line, then the work area (table, feed, or empty state with one primary action).

FORM: Topographic survey sheet (grounded list position 7). seed:5710358255e49b5b

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

Signature move: survey symbology — every state is a shape-coded map symbol beside a plain-language label, identical in tables, nav counts, palette, feed and headers; usage meters use hypsometric tint bands.

Raises (from declined challengers):
- From the design annual plate section: one family carries display and caption alike; structure is built from 1px hairlines, never filled cards.
- From the Saville catalog: every resource and deploy carries a stable short reference shown in mono the same way everywhere.
- From the botanical folio: deploy stages render on one fixed-scale baseline strip so stages compare directly.
- From the doujin catalog: dense whole-cell grids are allowed where a fleet needs scanning (workloads, servers).
- From the variable-font specimen: hierarchy comes from type scale and weight, not containers.
Challenger verdicts: transit diagram — competitive (audience), not adopted: four line colours break the one-accent rule; others declined.
