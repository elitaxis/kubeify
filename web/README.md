# kubeify-web

The Kubeify dashboard: a [TanStack Start](https://tanstack.com/start/latest) frontend for the Rust API, prerendered to static files that `kubeify-server` serves (no Node.js in production). It has no business logic of its own; every request goes to `/api/v1` on the same origin.

- **Routes** are files in `src/routes` (TanStack Router): each names its page, validates its query string and starts its requests, and renders a screen from `src/features`. The route tree in `src/routeTree.gen.ts` is generated.
- **Routes with ids** (`/resources/$resourceId`) are built once for the placeholder id `_` (`vite.config.ts`); the server serves that page for every id, and the router reads the real one from the address.
- **Signed-in pages** (`src/routes/_app.tsx`) render only in the browser: their static page is the loading placeholder. The route checks the session and sends people to sign-in, setup or 2FA enrollment. The API authorizes every request itself.
- **Data** comes through TanStack Query, keyed by API path (`src/lib/data.ts`); forms use TanStack Form (`src/components/ui/app-form.tsx`), tables TanStack Table and long lists TanStack Virtual, inside the kit.
- **Filters** that apply immediately use `useFilters` from the same TanStack Form kit. Keep URL filters in TanStack Router. For local tables, pass `filters` by column key and define each column’s `filter` function. For API lists, include filters in the query key so the server filters the whole result.
- **No server features**: no server functions, server routes or middleware. The Content-Security-Policy nonce is added by the server to every `<script>` as it serves a page (`crates/server/src/http/ui.rs`).

Requires Node 22.12+ and pnpm 11.

| Command | What it does |
|---|---|
| `pnpm dev` | Dev server on :3000. Proxies `/api/*` to `KUBEIFY_API_URL` (default `http://127.0.0.1:8080`). |
| `pnpm build` | Static build in `out/` (`node scripts/precompress.mjs` adds `.br`/`.gz` copies, as the image build does). `dist/` holds the server bundle that prerenders the pages; it isn't shipped. Serve `out/` with `kubeify-server` (`KUBEIFY_SERVER_WEB_ROOT=web/out`). |
| `pnpm start` | Previews `out/` without the server (`PORT`, default 3000; `/api` proxied to `KUBEIFY_API_URL`). No CSP: use the server for anything security-related. |
| `pnpm lint` / `pnpm typecheck` | ESLint and TypeScript (strict, `noUncheckedIndexedAccess`). After adding a route file, run `pnpm dev` or `pnpm build` once so the route tree knows it. |
| `pnpm check:contrast` | Checks every token pair in `src/styles/tokens.css` against WCAG AA. |
| `pnpm gen:api` | Generates `src/lib/api/schema.ts` from `../openapi/openapi.json`; keeps the placeholder when the file is missing. |
| `pnpm test:e2e` | Builds, serves `out/` through kubeify-server (`KUBEIFY_SERVER_BIN`, else `cargo build`) and runs the Playwright suite (Chromium), including axe checks and the screenshots in `../docs/screenshots/ui/`. It builds with `KUBEIFY_GALLERY=1` so the design gallery is covered. Install the browser once with `pnpm exec playwright install chromium`. |
| `pnpm test:e2e:core` | The core flows (setup, GitHub, deploy, rollback, backup/restore) in Chromium against a real runtime: kubeify-server, an agent on the local Docker Engine, the GitHub mock and MinIO. Needs Docker, `openssl` and `cargo`; see `../docs/testing/core-flows.md`. |

Design decisions are in [`../docs/design.md`](../docs/design.md).
