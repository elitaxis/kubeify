# Local development stack

`compose.yaml` runs the control plane from your working tree. All ports bind
to `127.0.0.1`; the Postgres password is a fixed development value. Never use
this file on a server; production installs use `kubeify install`
([docs/install.md](../../docs/install.md)).

| Service    | URL                          | What |
|------------|------------------------------|------|
| `edge`     | http://localhost:8000        | Traefik: dashboard and `/api` on one origin (use this in the browser) |
| `server`   | http://127.0.0.1:8080        | `kubeify-server` API directly |
| `web`      | http://127.0.0.1:3000        | `kubeify-web` directly |
| `postgres` | `postgres://kubeify:kubeify-dev-only@127.0.0.1:5432/kubeify` | Postgres 16 |

```sh
# Everything, built from source (first build takes a few minutes):
docker compose -f deploy/dev/compose.yaml up -d --build
docker compose -f deploy/dev/compose.yaml logs -f server

# Only the database, e.g. for `cargo run -p kubeify-server -- serve`,
# `cargo sqlx prepare` or `cargo test` with KUBEIFY_TEST_DATABASE_URL:
docker compose -f deploy/dev/compose.yaml up -d postgres
export KUBEIFY_DATABASE_URL=postgres://kubeify:kubeify-dev-only@127.0.0.1:5432/kubeify

# Dashboard with hot reload against the containerized API:
docker compose -f deploy/dev/compose.yaml up -d postgres server
(cd web && pnpm dev)          # proxies /api to 127.0.0.1:8080

# Use prebuilt images instead of building:
KUBEIFY_SERVER_IMAGE=ghcr.io/elitaxis/kubeify-server:beta \
KUBEIFY_WEB_IMAGE=ghcr.io/elitaxis/kubeify-web:beta \
  docker compose -f deploy/dev/compose.yaml up -d --no-build

# Stop; add -v to also delete the database volume:
docker compose -f deploy/dev/compose.yaml down
```
