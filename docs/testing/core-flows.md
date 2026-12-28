# Core flows in a browser (Playwright against a real runtime)

The spec's core flows (§13: setup, connect GitHub, deploy, rollback,
backup/restore) driven through the dashboard in Chromium, against a real
kubeify-server **with a real agent** deploying to the local Docker Engine.
The main Playwright suite (`pnpm test:e2e`, `web/tests/e2e/`) covers every
screen against an agentless backend; this suite (`web/tests/core-flows/`)
covers the flows end to end.

```sh
cd web
pnpm exec playwright install chromium   # once
pnpm test:e2e:core                      # builds the dashboard and the runtime, then runs
```

Needs Docker, `openssl`, `cargo` and Node 22+. A run takes about two
minutes after the builds (image pulls from `mirror.gcr.io` on a cold
machine add to that). CI runs it as the `web-core-flows` job with the
dashboard from `web-build` ([ci.md](ci.md#what-is-not-compiled-again)),
followed by `deploy/test/docker-leaks.sh --min-age 0`.

## What runs

`playwright.core-flows.config.ts` has one serial project, `core-flows`.
Its global setup (`tests/core-flows/support/global-setup.ts`) starts, for
this run only:

| Part | What |
|---|---|
| Postgres | a throwaway container (`kubeify-cf-<run>-pg`, data on tmpfs) |
| MinIO | `sourcemation/minio` pinned by digest (`mirror.gcr.io` has no MinIO), one bucket created with a SigV4 request |
| TLS | a throwaway CA and a certificate for `127.0.0.1`; the GitHub mock serves HTTPS with it and kubeify-server trusts it through `SSL_CERT_FILE` (the system roots plus the test CA) |
| Runtime harness | `crates/server/examples/e2e_runtime.rs` (built with `cargo build -p kubeify-server --example e2e_runtime`): kubeify-server in-process (configured from `KUBEIFY_*`, like `serve`), the GitHub mock from `crates/server/tests/github_mock` as a GitHub Enterprise Server (`https://127.0.0.1:<port>`, API under `/api/v3`, plus the browser pages of the manifest flow), and — once a spec hands it the join token copied from **Add server** — the agent library enrolled with that token and connected over mTLS, exactly like `kubeify-agent enroll` + `run` but without a mesh or firewall manager |
| Dashboard | `pnpm build` + `scripts/e2e-serve.mjs` (one origin, everything to the server, which serves `web/out` beside the API) |

The harness exposes a small control API on `127.0.0.1` for what the
"outside world" does: `POST /agent` (enroll with a token), `POST
/github/push` (the mock signs and delivers a `push` webhook to the URL from
the manifest the browser posted), `GET /github/seen`, `POST /shutdown`.

Nothing outside Docker changes on the machine: no mesh interface, no
firewall rules, no files outside `$TMPDIR/kubeify-core-flows`. github.com is
never contacted; images come from `mirror.gcr.io` (and MinIO from Docker
Hub once).

## The specs (`tests/core-flows/core-flows.spec.ts`)

1. **Setup**: a fresh install sends you to setup; owner account and
   organization with the setup token; the second factor is skipped.
2. **A server joins**: Add server → the join command; its token enrolls
   the runtime's agent; the server page shows it online.
3. **GitHub**: Connect GitHub with the Enterprise Server URL of the mock →
   the mock's "Create GitHub App" page → back on the callback (code
   conversion) → Install on GitHub (new tab, back to the setup URL) → Sync
   from GitHub → the installation lists `acme/api`. A project and an app
   built from `acme/api` that deploys on push; the mock delivers a signed
   `push`; deploy #1 of the pushed commit appears, by `octocat`, and builds
   on the app's own server (the only one, [n54](../decisions.md#n54)) until
   the clone, which the mock does not serve; the delivery is on the app's
   page.
   Building from Git (clone with the scoped installation token, BuildKit,
   the managed registry) is `crates/server/tests/github_e2e.rs`, which runs
   it in Docker-in-Docker with an HTTPS Git server ([n43](../decisions.md#n43)).
4. **Deploy**: an app from `mirror.gcr.io/traefik/whoami` pinned by digest,
   a variable (`WHOAMI_NAME=release-one`), a domain without the HTTPS
   redirect, Deploy → the deploy page shows Succeeded → an HTTP request
   from the test through the edge router (`kubeify-edge`, by Host header,
   on a free high port) answers `Name: release-one`.
5. **Rollback**: the variable changes to `release-two`, Deploy changes
   (the dialog shows the change) → the edge answers `release-two`;
   Deployments → Roll back to #1 → deploy #3 succeeds → `release-one`
   again.
6. **Backup/restore**: Backups → allow private endpoints (MinIO runs on
   this machine) → an S3 destination for MinIO, Test connection →
   Connected. A one-click Postgres database; a row is written with `docker
   exec … psql`; Back up now → Stored in 1 of 1; the data changes; the
   backup's page → Restore… → Replace this resource's data (typed
   confirmation) → Done → the row is back as it was.

axe (WCAG 2.2 AA + best practices) runs in light and dark on the main
screens of the flow: setup, projects, Add server, the server, the GitHub
connection and app, the deploy pages, the resource, its deployments, the
destinations, the database's backups and a backup.

## Isolation and clean-up

- Ports: `E2E_PORT` (dashboard, default 3300: a proxy in front of the
  server, like Traefik), `E2E_API_PORT` (default 18280; the server serves
  the API and the static build in `web/out`); the agent
  listeners, the edge ports, Postgres and MinIO use free ports picked per
  run. State lives in `$TMPDIR/kubeify-core-flows`, results in
  `web/test-results/core-flows/`. Set `TMPDIR` and the three ports to run
  next to another run or the main suite.
- The edge router is one container per Docker Engine (`kubeify-edge`, like
  in the Rust end-to-end tests): the setup waits up to 10 minutes while
  another run's edge exists, and then fails with how to remove a leftover.
- On shutdown — the teardown, or the Playwright runner going away (the
  harness watches its stdin) — the harness stops the agent and the server
  and removes every container, network and volume of the run's
  organizations plus `kubeify-edge`/`kubeify-probe` (the tests' `Janitor`),
  and reports anything left as `DOCKER LEAK`, which fails the teardown. If
  the harness died, the teardown sweeps the same objects from the run's
  database. Postgres and MinIO carry `kubeify.test.run=<run>` and are
  removed last.
- `E2E_SKIP_BUILD=1` reuses the last `pnpm build`; `KUBEIFY_E2E_RUNTIME_BIN`
  uses a prebuilt harness; `E2E_KEEP_RUNTIME=1` keeps Postgres and MinIO
  for a look afterwards (the harness itself always stops with the runner).
- The harness log is `$TMPDIR/kubeify-core-flows/runtime.log`
  (`KUBEIFY_LOG_LEVEL` sets its filter).
