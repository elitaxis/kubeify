# kubeify-web

The Kubeify dashboard: a standalone Next.js frontend for the Rust API. It has no business logic of its own; every request goes to `/api/v1` on the same origin.

Requires Node 22+ and pnpm 11.

| Command | What it does |
|---|---|
| `pnpm dev` | Dev server on :3000. Proxies `/api/*` to `KUBEIFY_API_URL` (default `http://127.0.0.1:8080`). |
| `pnpm build` | Standalone production build in `.next/standalone`. |
| `pnpm start` | Serves the standalone build the way the container does (`PORT`, `HOSTNAME`). |
| `pnpm lint` / `pnpm typecheck` | ESLint and TypeScript (strict, `noUncheckedIndexedAccess`). |
| `pnpm check:contrast` | Checks every token pair in `src/styles/tokens.css` against WCAG AA. |
| `pnpm gen:api` | Generates `src/lib/api/schema.ts` from `../openapi/openapi.json`; keeps the placeholder when the file is missing. |
| `pnpm test:e2e` | Builds, serves and runs the Playwright suite (Chromium), including axe checks and the screenshots in `../docs/screenshots/ui/`. It builds with `KUBEIFY_GALLERY=1` so the design gallery is covered. Install the browser once with `pnpm exec playwright install chromium`. |
| `pnpm test:e2e:core` | The core flows (setup, GitHub, deploy, rollback, backup/restore) in Chromium against a real runtime: kubeify-server, an agent on the local Docker Engine, the GitHub mock and MinIO. Needs Docker, `openssl` and `cargo`; see `../docs/testing/core-flows.md`. |

Design decisions are in [`../docs/design.md`](../docs/design.md).
