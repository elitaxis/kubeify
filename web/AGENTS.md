<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

## Kubeify web

- UI behavior comes from ui-sdk. Before using it, follow the ui-sdk skill if it's installed, and read `node_modules/@ui-sdk/react/docs/llms.txt`. To build a new component, also search `node_modules/@ui-sdk/react/docs/core.md` by heading, and read `rendering.md` next to it.
- Design tokens live in `src/styles/tokens.css`; run `pnpm check:contrast` after changing a color. The design system is described in `../docs/design.md`.
- This app is a pure frontend. It talks to the Rust API at `/api/v1` (same origin) through `src/lib/api`; no server actions, route handlers or middleware with business logic.
- Build screens from the kit in `src/components/ui/` (page header, section, forms, data table, status, dialogs, log viewer, …). The kit and the rules for using it are in `../docs/design.md`; every part is rendered with sample data at `/_gallery` (`pnpm dev`, or a build with `KUBEIFY_GALLERY=1`).
- Gallery routes use the `.gallery.tsx` extension and are only pages when `next.config.ts` enables them; keep gallery-only code in `src/gallery/`.
