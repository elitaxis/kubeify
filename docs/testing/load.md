# Load test (Phase 10)

A repeatable load test of a real installation: 54 resources in 3
organizations / 6 projects on 5 servers plus the control-plane host,
deployed at once, then churned (config and image changes, redeploys,
rollbacks), read by dashboard-like clients, and backed up to S3 (MinIO).
The harness also runs the chaos scenarios ([chaos.md](chaos.md)).

## How to run it

```sh
# builds: release musl CLI/agent/server (LTO off is fine), a server image
# with BIN_SOURCE=prebuilt, and a web image (see docs/release.md)
deploy/test/load/remote-load.sh root@<disposable-host> <its-public-name> \
    kubeify-server:<tag> kubeify-web:<tag> <kubeify-musl> <kubeify-agent-musl> load
```

- Modes: `load`, `chaos`, `all`; `KEEP=1` leaves the environment (and the
  shared test lock) in place, `RESUME=1` reuses it, mode `cleanup` removes
  it. `NODES` (default 5), `LATENCY_SECONDS` (60), `LOCK_OWNER`.
- It holds `/root/.kubeify-test-lock` for the whole run and removes exactly
  what it created (containers, volumes, networks, images, loop mounts and
  their images, packages the installer added, `/etc/kubeify`).
- Results: `target/remote-load-test/results.json` (everything below),
  `samples.jsonl` (5 s resource samples), the agents' and servers' logs.

## Setup

| Part | What |
|---|---|
| Host | `vps3`: Debian 13, 4 vCPU, 7.7 GiB RAM, Docker 29; everything below runs on it |
| Control plane | `install.sh` (`--mesh=wireguard --no-firewall --database-url-file`), the default stack: server, web, Traefik; job classes at their defaults |
| Postgres | external container `kload-pg` (16-alpine, `max_connections=300`), `PGDATA` on a 3 GiB loop-mounted ext4 image |
| Servers | 5 × `kload-node-N`: privileged Docker-in-Docker containers (`deploy/test/load/node.Dockerfile`) with the release `kubeify-agent`, enrolled through the real join flow (join token → `kubeify-agent enroll` against `<host>:443` → certificate + WireGuard mesh address); the control-plane host's own agent makes 6 servers |
| Mesh | WireGuard (`kubeify0` on every node, 5 peers each) |
| Images | pinned by digest (`mirror.gcr.io/...@sha256`) and pre-seeded into the nodes, so the registry quota is not what is measured |
| Backups | MinIO (`sourcemation/minio`, pinned) on the Docker bridge, `allow_private_endpoints` on |
| Certificates | automatic issuance off (`auto_issue=false`, directory `https://127.0.0.1:14000/dir`): never a real CA |

### Workload

Per organization (×3): 2 projects, 14 image apps (whoami and
nginx-alpine with HTTP health checks; every fifth with 2 replicas; 4 with a
domain), 2 inline compose stacks (whoami + a busybox worker; compose
releases are resolved by the build service, so `build.allow_app_server`,
which is the default since [n54](../decisions.md#n54)),
2 databases (Postgres 17, Redis 8), 2 cron jobs on nginx apps. Placement is
round-robin over the 5 nodes. Total: **54 resources** (42 apps, 6 compose,
6 databases) + 6 cron jobs.

### Phases

1. `deploy-all`: one deploy request per resource, all submitted at once.
2. Latency, idle: (a) through Traefik with one client address (6 threads,
   15 rps target — the per-address API limit is 20 rps), (b) directly to
   the server as its trusted proxy with 20 simulated client addresses
   (`X-Forwarded-For`), 80 rps target. Each request picks a random read
   endpoint of the pool below.
3. Dashboard views (API level): each view's requests sent in parallel, as
   the browser does; the view's time is the slowest. 20 rounds each.
4. Churn under API load (40 rps direct): 20 config changes (variable +
   deploy), 8 image changes (nginx 1.28 → 1.29), 10 redeploys, 14
   rollbacks to the first release.
5. Backups: one S3 destination per org, a backup of every database.

Endpoint pool: `GET /servers`, `/servers/{id}`, `/servers/{id}/metrics`,
`/orgs`, `/orgs/{id}/projects|audit|backups`, `/projects/{id}`,
`/projects/{id}/activity`, `/environments/{id}/resources`,
`/resources/{id}`, `/resources/{id}/deployments|containers|logs|domains`,
`/deployments/{id}`, `/me`.

## Results

Run of 2026-12-04 on `vps3` (release musl builds, LTO off; commit
`006884c` plus the Phase 10 changes). Raw data:
`target/remote-load-test/results.json` and `samples.jsonl` of that run.

### Deploys

| Phase | Deploys | Result | Wall time | Throughput | Time to healthy p50 / p95 / p99 | Server-side duration p50 / p95 |
|---|---|---|---|---|---|---|
| All 54 at once | 54 | 54 succeeded | 59 s | 55 / min | 27.8 / 45.2 / 49.6 s | 2 / 9 s |
| Config change (variable + deploy) | 20 | 20 succeeded | 40 s | 30 / min | 18.6 / 27.3 / 31.6 s | 5 / 8 s |
| Image change (nginx 1.28 → 1.29) | 8 | 8 succeeded | 17 s | 28 / min | 9.5 / 12.2 / 12.3 s | 5 / 7 s |
| Redeploy | 10 | 10 succeeded | 23 s | 26 / min | 11.1 / 17.3 / 18.6 s | 5 / 8 s |
| Rollback to the first release | 14 | 13 succeeded, 1 refused (409: that resource's previous deploy was still running — correct) | 23 s | 35 / min | 11.2 / 17.3 / 18.0 s | 4 / 7 s |
| Backups (6 databases → MinIO) | 6 | 6 succeeded | 15 s | — | 6.5 / 11.5 s per backup | — |

"Time to healthy" is from the API request to the deployment's terminal
state as the client sees it (it includes waiting for a job slot);
"server-side duration" is the deployment's own `duration_seconds` (from the
moment a worker started it). The difference is queueing by design: the
`workload` class runs 4 deploys per instance and at most 2 per organization
(job concurrency classes, [architecture](../architecture.md#job-concurrency-classes-phase-10)),
so 54 deploys of 3 organizations drain at ~1 per second. The queue's
oldest due job waited at most 38 s (41 due jobs at the peak, all
`deploy.run`; exactly 4 ran at any time and no other kind ever showed up as
waiting in the 5 s samples). The load phase had no notification channels;
the chaos phase did (see [chaos.md](chaos.md)).

### API latency (seconds)

All requests answered `200` (no `429`, no `5xx`) in every round.

| Endpoint | Idle, Traefik (10 rps) p50 / p95 | Idle, direct, 20 users (40 rps) p50 / p95 / p99 | During churn (27 rps) p50 / p95 / p99 |
|---|---|---|---|
| `GET /servers` | 0.028 | 0.022 / 0.029 / 0.030 | 0.049 / 0.056 / 0.056 |
| `GET /servers/{id}` | 0.019 / 0.052 | 0.017 / 0.051 / 0.056 | 0.027 / 0.057 / 0.081 |
| `GET /servers/{id}/metrics` | 0.015 / 0.043 | 0.013 / 0.035 / 0.042 | 0.025 / 0.088 / 0.140 |
| `GET /orgs/{id}/projects` | 0.018 / 0.025 | 0.015 / 0.034 / 0.036 | 0.022 / 0.068 / 0.095 |
| `GET /projects/{id}` | 0.021 / 0.068 | 0.019 / 0.048 / 0.057 | 0.029 / 0.120 / 0.147 |
| `GET /projects/{id}/activity` | 0.034 / 0.068 | 0.031 / 0.065 / 0.069 | 0.039 / 0.126 / 0.193 |
| `GET /environments/{id}/resources` | 0.105 / 0.131 | 0.123 / 0.304 / 0.375 | 0.194 / 0.441 / 0.475 |
| `GET /resources/{id}` | 0.024 / 0.079 | 0.030 / 0.085 / 0.101 | 0.041 / 0.126 / 0.224 |
| `GET /resources/{id}/deployments` | 0.027 / 0.067 | 0.030 / 0.086 / 0.110 | 0.045 / 0.140 / 0.232 |
| `GET /deployments/{id}` | 0.019 / 0.057 | 0.022 / 0.064 / 0.080 | 0.037 / 0.108 / 0.163 |
| `GET /resources/{id}/logs` | 0.025 / 0.070 | 0.026 / 0.073 / 0.092 | 0.035 / 0.112 / 0.169 |
| `GET /resources/{id}/domains` | 0.026 / 0.067 | 0.028 / 0.082 / 0.118 | 0.038 / 0.135 / 0.196 |
| `GET /resources/{id}/containers` | 1.69 / 2.27 | 1.86 / 2.34 / 2.48 | 2.03 / 2.81 / 3.53 |
| `GET /orgs/{id}/audit` | 0.031 / 0.036 | 0.024 / 0.041 / 0.041 | 0.035 / 0.075 / 0.079 |
| `GET /orgs/{id}/backups` | 0.019 / 0.027 | 0.020 / 0.058 / 0.070 | 0.030 / 0.082 / 0.122 |
| All requests | 0.027 / 1.89 / 2.25 (p99) | 0.030 / 2.02 / 2.30 | 0.046 / 2.20 / 2.72 |

The tail of "all requests" is `GET /resources/{id}/containers`, which asks
the resource's server for live state and CPU/memory: a Docker stats sample
needs a second CPU reading (~1 s) — see the fixes.

### Dashboard views (API level; seconds, 20 rounds)

| View | Requests | p50 | p95 |
|---|---|---|---|
| Servers list | 1 | 0.018 | 0.033 |
| Server detail (incl. its containers, live) | 4 | 3.77 | 3.89 |
| Projects | 2 | 0.023 | 0.032 |
| Environment (project + environments + resources) | 3 | 0.078 | 0.096 |
| Resource (incl. its containers, live) | 4 | 1.61 | 1.74 |
| Logs (500 lines) | 1 | 0.023 | 0.032 |
| Activity + audit | 2 | 0.027 | 0.039 |
| Backups | 2 | 0.022 | 0.035 |

(After the churn; idle numbers are within a few ms.)

### Resources

Sampled every 5 s over the 24-minute run (CPU in % of one core):

| Process | CPU p50 / max | RSS max |
|---|---|---|
| `kubeify-server` (leader instance) | 2.7 % / 41 % | 63 MiB |
| `kubeify-server-b` (second instance, chaos phase) | 1.6 % / 10 % | 56 MiB |
| `kubeify-agent` on a node (5 nodes) | 0.3 % / 2.0 % | 20 MiB |
| `kubeify-agent` on the control-plane host | 0.2 % / 0.6 % | 17 MiB |
| Postgres (`kload-pg`, all backends) | 5.9 % / 57 % | 1.48 GiB summed per process (shared buffers counted once per backend; the container used far less) |
| Traefik (installer's) | 0.5 % / 3.2 % | 208 MiB |
| Docker per node (DinD) | 12 % / 61 % | 134 MiB |

Postgres connections: 33 at the median, 60 at the peak (one instance's
pool, its leader/LISTEN connections and the job heartbeat pool; the second
instance during the chaos phase). `max_connections=300` was never close.

## Findings and fixes

| # | Finding | Fix | Before → after |
|---|---|---|---|
| 1 | **Job starvation** (seen in e2e before this phase): slow deploys and certificate distribution held all 4 shared worker slots; renewals, mail and notifications waited | Job concurrency classes with their own slots and a cluster-wide per-key cap (`claim_fair`), round robin across organizations; `jobs.classes` / `jobs.class_kinds` settings | During the 54-deploy storm only `deploy.run` jobs queued (4 running, ≤ 2 per organization); in the chaos phase notifications were delivered while deploys ran. Tests: `kubeify-db/tests/queue_fairness.rs` (starvation regression with a no-classes control, cluster-wide cap over 3 workers, round robin, wake-up on finish), config and kind-table tests |
| 2 | `GET /resources/{id}/containers` (resource page) took **~20 s every call**: the refresh asked the agent for the status of every resource on the server, and the agent took one `docker stats` sample after another (~1–2 s each) | The refresh asks only for that resource (`deploy::status::collect_only`); the agent samples up to 16 containers at once | p50 20.1 s → 1.9 s, p95 23.8 s → 2.3 s; resource view 21.7 s → 1.6 s; server view 25.8 s → 3.8 s. Test: `kubeify-agent/tests/container_usage.rs` (10 containers: 19.2 s before, < 8 s required) |
| 3 | `GET /servers` sorted every metrics sample of the last day to find each server's latest (`DISTINCT ON`), ~1,440 rows per server per day | Per-server lateral lookup on the `(server_id, at)` primary key | 100 servers × 7 days of samples: 93 ms → 1.8 ms (measured on a scratch database; at 6 servers both are ~20 ms end to end). Test: `kubeify-db/tests/server_metrics.rs` |
| 4 | A full Postgres volume made every write a bare `500 internal` (chaos (c)) | SQLSTATE class 53 ("insufficient resources") maps to `503 unavailable` with the reason (disk full, out of memory, no free connections) | Test: `kubeify-db/tests/resource_errors.rs` (53300 from a real connection) + unit test |
| 5 | A backup on a full server failed with "the dump exited with status 128" (Docker could not start the dump) | The agent appends "the server's disk is full (N MiB free)" when its root filesystem is nearly full | Unit test in `agent::backup::docker_io` |
| 6 | Every leader-election connection logged a Postgres notice: `kubeify-leader:<role>:<instance-id>` exceeds the 63 bytes Postgres keeps of `application_name` | Cut to 63 bytes before connecting | Unit test in `kubeify_db::leader` |

Fixes 4–6 came out of the final run and are covered by the tests named
above; the vps3 run itself used the build before them.

Checked and found fine: no unbounded list was slow at this size (the
largest, `GET /environments/{id}/resources` with ~9 resources, p95 0.13–0.44
s); `GET /resources/{id}/logs` and the deployment/audit/activity lists are
paginated; no lock contention showed (no claim or heartbeat errors in the
servers' logs, no expired leases outside the chaos scenarios); Postgres
connections stayed under a quarter of the limit.

## Limits observed

- **Deploy storms queue by design.** 4 `workload` slots per instance and 2
  per organization: one organization deploying 50 apps at once gets 2 at a
  time (~1 per 5 s with these images). Raise the class
  (`kubeify install --jobs-class workload=8/4`, see
  [`install.md`](../install.md#tuning-background-jobs)) or add instances;
  the cap is cluster-wide.
- **Live container views cost a Docker stats sample** (~1–2 s, more on a
  busy server: the server view samples every container of the server, 3.8
  s here). *Changed since this run:* the agent keeps each container's last
  CPU reading and no longer waits for a second one
  ([architecture](../architecture.md#status-and-housekeeping)). Agent call
  alone, 10 containers, Docker 24 and 29: 1.3 s → 0.02–0.06 s, 0.3 s the
  first time a container is seen. This load test was not repeated.
- **Per-client API rate limit** (20 rps, burst 50 per address) caps one
  dashboard user or script; through Traefik one client got 10 rps here.
- **The test host is the bottleneck, not Kubeify**: 6 Docker daemons and
  ~70 containers on 4 vCPUs; the control plane used a few percent of a core
  except at the start of the deploy storm (41 % peak).
- Inline compose stacks went through the build service (their release is
  resolved there): before [n54](../decisions.md#n54), without a
  `role=builder` server, they needed `build.allow_app_server` — the first
  dry run failed all 6 stacks with a clear `no_build_server` error. Since
  n54 they resolve on their own server by default.
