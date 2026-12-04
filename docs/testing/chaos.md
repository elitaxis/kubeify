# Chaos tests (Phase 10)

Scripted, repeatable failure injection against a real installation on a
disposable server. Same environment as the load test
([load.md](load.md)): the control plane installed by `install.sh` with an
**external Postgres** (container `kload-pg`, data on a 3 GiB loop-mounted
ext4 image), `--mesh=wireguard`, and five simulated servers (privileged
Docker-in-Docker containers running the real `kubeify-agent`, enrolled with
join tokens over the public join endpoint and connected over the WireGuard
mesh). The fifth server keeps its whole root — Docker's data, the agent's
state and its backup spool — on a 4 GiB loop-mounted image, so filling a
disk never touches the host's real filesystem.

```sh
# all phases (setup, load, chaos, cleanup):
deploy/test/load/remote-load.sh root@<host> <host> <server-image> <web-image> \
    <kubeify-musl> <kubeify-agent-musl> chaos
```

`deploy/test/load/kload.py chaos-*` holds each scenario; it runs on the
test host, drives the API through Traefik like the dashboard, and reads
Postgres (`notification_events`, `jobs`, `leader_terms`) to check what
happened. A **prober** polls `GET /api/v1/servers` through Traefik every
0.5 s during each incident and records failures and the longest outage. A
generic-webhook notification channel (subscribed to `*`) points at a
receiver container on the installer's edge network, so delivered
notifications are counted too.

Results of the run are under [Results](#results); the scenario list is
also the checklist for repeating it.

## Scenarios

### (a) Kill a control-plane instance mid-deploy (HA)

A second `kubeify-server` (`kubeify-server-b`: same image, configuration,
secrets and networks, its own data volume and instance ID; on the internal
network with the `server` alias, so Traefik and the web app reach both
instances by DNS) joins the installation. Twelve redeploys are submitted;
once the **leader** instance (it holds every singleton role) runs some of
the deploy jobs, it is `SIGKILL`ed (`docker kill`, restart policy off).

Checked: every leader role moves to the survivor; the killed instance's
jobs are recovered through their expired leases and finish on the survivor
(attempt 2); every deploy ends `succeeded`; no resource gets an extra
deployment and every resource runs exactly its replicas (no duplicate
rollout); the dashboard API keeps answering through Traefik.

### (b) Kill an agent

1. **Agent process `SIGKILL`** on a server while three deploys to it run
   (the server's workloads keep running). Checked: the server is marked
   offline, in-flight deploys end with a clear error, the agent restarts and
   reconnects, a new deploy of each resource succeeds, no duplicate
   deployments; `server.offline` is **not** notified for an outage shorter
   than the grace; `deploy.failed` fires once per failed deploy.
2. **Whole server killed** (`docker kill` of the DinD container: agent,
   Docker and workloads gone, like a power loss) during a Postgres backup
   (a 3-million-row ballast table makes the dump long enough). Checked: the
   backup fails with a clear error, `server.offline` fires once, the server
   comes back with its workloads after `docker start`, the database is
   healthy and the next backup succeeds.

### (c) Fill a disk

1. **A server's root filesystem** (the small-disk node): `fallocate` + `dd`
   until `ENOSPC`. Checked: `disk.low` is raised (and notified once),
   `GET /servers/{id}/disk` reports it; a deploy and a backup on that server
   either succeed or fail with a clear error (no hang, no partial state);
   after freeing the space both succeed and the database on it is healthy.
2. **The Postgres volume**: the same, on the loop filesystem holding
   `PGDATA`, while the API keeps receiving writes (variables, deploy
   requests). Checked: the API answers (errors are problem+json, not hangs),
   after freeing the space the API is ready, a deploy succeeds, and
   `pg_amcheck --heapallindexed` finds no corruption.

### (d) Restart Postgres while jobs run

`docker restart kload-pg` while ten deploys and their notification jobs
run. Checked: the API is ready again right after Postgres, every deploy
succeeds, no job is left `running` with an expired lease, no duplicates.

## Results

Run of 2026-12-04 on `vps3` (same run as [load.md](load.md#results);
raw data under `chaos:*` in its `results.json`). Every scenario passed its
checks; the findings are listed at the end.

### (d) Postgres restart while jobs run

| Check | Result |
|---|---|
| Jobs running at the restart | 2 `deploy.run`, 4 `notify.deliver` (10 redeploys submitted) |
| API ready again after Postgres came back | 0.8 s |
| Dashboard probe (130 polls through Traefik) | 0 failures (p99 1.06 s, max 2.7 s around the restart) |
| Deploys | 10/10 succeeded |
| Jobs `running` with an expired lease afterwards | 0 |
| Duplicate deployments | none |

### (a) Kill a control-plane instance mid-deploy

| Check | Result |
|---|---|
| Victim | `kubeify-server`, the leader of all 12 singleton roles, running 1 of the deploy jobs |
| Leader failover | every role held by `kubeify-server-b` 1.6 s after the kill |
| Recovered job | lease expired ("worker … stopped heartbeating"), re-run by the survivor as attempt 2, succeeded |
| Deploys | 12/12 succeeded |
| Duplicate deployments / replica count mismatches | none / none |
| Dashboard probe through Traefik | 133 polls, 0 failures, longest outage 0 s (Docker DNS stopped returning the dead instance) |
| Killed instance restarted | ready again; both instances serve |

A dry run (killing the non-leader instance instead) gave the same:
its deploy job was recovered on the other instance (attempt 2), 12/12
succeeded, no duplicates, no failed probes.

### (b) Kill an agent

| Check | Agent `SIGKILL` (server keeps running) | Whole server killed during a backup |
|---|---|---|
| Marked offline | at once (stream closed) | at once (connection reset) |
| In-flight work | 2 deploys `failed` with `agent_lost_command` ("the agent reconnected without this command; it may or may not have run"), 1 queued deploy succeeded after the reconnect | backup `failed`: "the agent's connection ended and it did not resume this command", 157 s after the kill (the server waits for a resumable command first) |
| Recovery | agent restarted and online 1 s after it was allowed to; a new deploy of each of the 3 resources succeeded | server back 19 s after `docker start`; its database "Running, 1 of 1 healthy"; the next backup succeeded |
| Duplicate deployments | none | — |
| Notifications (events / webhook deliveries) | `deploy.failed` ×2 (one per failed deploy), `deploy.started` ×6, `deploy.succeeded` ×4; **no** `server.offline` (offline ~20 s, shorter than the grace); 12/12 deliveries sent | `server.offline` ×1, `backup.failed` ×1, `backup.succeeded` ×1; 3/3 sent |

### (c) Fill a disk

| Check | A server's root filesystem (4 GiB, 0 bytes free) | The Postgres volume (3 GiB, 0 bytes free) |
|---|---|---|
| Alert | `disk.low` raised 274 s after the fill (the leader checks the latest metrics sample), notified once; `GET /servers/{id}/disk` reports `low: true`, 0 bytes free | — (Postgres is not a Kubeify server; its volume is the operator's to watch) |
| Work during the incident | deploy `failed`: `container_create_failed` "… no space left on device"; backup `failed`: "the dump exited with status 128" (see finding 2) | reads kept working (141 dashboard polls, 0 failures); 3 writes succeeded while WAL/pages had room, then every write `500` with the Postgres `ENOSPC` error in the log (see finding 1) |
| After freeing the space | deploy and backup succeeded; the database on the server healthy | API ready at once; a deploy succeeded |
| Corruption | — | `pg_amcheck --heapallindexed`: no errors |

### Findings and fixes

1. **A full Postgres volume turned writes into bare `500 internal`.**
   SQLSTATE class 53 ("insufficient resources": disk full, out of memory,
   too many connections) now maps to `503 unavailable` with the reason
   ("the database is out of disk space; writes fail until space is freed
   on its volume"). Tests: `kubeify-db/tests/resource_errors.rs` (a real
   53300), unit tests of the messages.
2. **A backup on a full server said only "the dump exited with status
   128"** (Docker could not start the dump at all). The agent now appends
   "the server's disk is full (N MiB free on /)" when its root filesystem
   has less than 64 MiB left. Unit test in `agent::backup::docker_io`.
3. Harness-side, not product: Kubeify refuses webhook URLs on the
   control-plane host's own addresses (public IP, bridge gateways) and its
   private networks, and Docker isolates bridges from each other, so the
   receiver runs on the installer's edge network. That is the intended
   SSRF guard (`notify::net`), confirmed here.

Fixes 1 and 2 are covered by the tests above; the vps3 run used the build
before them.

### Not covered

- A host that vanishes without closing its connections (power loss with
  no RST): here the kernel reset the agent's connection at once, so the
  heartbeat-timeout path (the `agents` leader's sweep after three missed
  heartbeats, `agents::health`) was not exercised. A test would drop the
  agent's packets (e.g. `iptables -j DROP` inside the node) instead of
  killing it.
- Postgres failover in an HA Postgres (the external database here is one
  container); the restart scenario covers reconnects.
