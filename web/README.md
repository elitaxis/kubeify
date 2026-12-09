# kubeify-web

The Kubeify dashboard: a Next.js frontend for the Rust API, built as a static export that `kubeify-server` serves (no Node.js in production). It has no business logic of its own; every request goes to `/api/v1` on the same origin.

- **Routes with ids** (`/resources/[resourceId]`) are built once for the placeholder id `_` (`src/lib/static-params.ts`, `generateStaticParams`); the server serves that page for every id. Pages read ids from the address with `useRouteParams` (`src/lib/route-params.ts`), never from `params`, and keep that logic in a client `screen.tsx` next to `page.tsx`.
- **No server features**: no route handlers, server actions, `headers()`/`cookies()`, `next/image` optimization, middleware/proxy, rewrites or redirects in production (`output: "export"`). The Content-Security-Policy nonce is added by the server to every `<script>` as it serves a page (`crates/server/src/http/ui.rs`).

Requires Node 22+ and pnpm 11.

| Command | What it does |
|---|---|
| `pnpm dev` | Dev server on :3000. Proxies `/api/*` to `KUBEIFY_API_URL` (default `http://127.0.0.1:8080`). |
| `pnpm build` | Static export in `out/` (`node scripts/precompress.mjs` adds `.br`/`.gz` copies, as the image build does). Serve it with `kubeify-server` (`KUBEIFY_SERVER_WEB_ROOT=web/out`). |
| `pnpm start` | Previews `out/` without the server (`PORT`, default 3000; `/api` proxied to `KUBEIFY_API_URL`). No CSP: use the server for anything security-related. |
| `pnpm lint` / `pnpm typecheck` | ESLint and TypeScript (strict, `noUncheckedIndexedAccess`). |
| `pnpm check:contrast` | Checks every token pair in `src/styles/tokens.css` against WCAG AA. |
| `pnpm gen:api` | Generates `src/lib/api/schema.ts` from `../openapi/openapi.json`; keeps the placeholder when the file is missing. |
| `pnpm test:e2e` | Builds, serves `out/` through kubeify-server (`KUBEIFY_SERVER_BIN`, else `cargo build`) and runs the Playwright suite (Chromium), including axe checks and the screenshots in `../docs/screenshots/ui/`. It builds with `KUBEIFY_GALLERY=1` so the design gallery is covered. Install the browser once with `pnpm exec playwright install chromium`. |
| `pnpm test:e2e:core` | The core flows (setup, GitHub, deploy, rollback, backup/restore) in Chromium against a real runtime: kubeify-server, an agent on the local Docker Engine, the GitHub mock and MinIO. Needs Docker, `openssl` and `cargo`; see `../docs/testing/core-flows.md`. |

Design decisions are in [`../docs/design.md`](../docs/design.md).
