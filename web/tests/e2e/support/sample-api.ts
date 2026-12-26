import type { Page, Route, WebSocketRoute } from "@playwright/test"

// The running app against sample API answers: the larchwood project from docs/design-options/BRIEF.md with
// production's five resources, their references (web → api → postgres, worker → postgres, nightly-report →
// postgres), a pending approval and, optionally, deploy #1483 of api streaming its build log. Nothing here
// reaches the real API. Used for the populated screenshots and for checks that need deploy state the agentless
// e2e backend can't produce.

export interface SampleOptions {
  // api: deploy #1483 at Build, streaming its log (the request was approved). Otherwise it waits for approval.
  apiDeploying?: boolean
  // The signed-in person holds resource:delete in staging only; staging has a recently deleted resource.
  envScopedDelete?: boolean
  // The add-a-resource flow: GitHub, detection, compose checks, databases and what create and deploy answer.
  create?: CreateOptions
  // What GET /orgs/{id}/attention answers (nothing needs attention by default).
  attention?: Record<string, unknown>[]
}

export interface SampleMade {
  manifests: number
  syncs: number
  detections: Record<string, unknown>[]
  creates: Record<string, unknown>[]
  imports: Record<string, unknown>[]
  deploys: string[]
  requests: Record<string, unknown>[]
}

export interface CreateOptions {
  // "none": no GitHub App yet; "app": an app without installations; "connected" (default): one installation.
  github?: "connected" | "none" | "app"
  // After this many polls of the installations, a "none"/"app" org reports one (the tab finished on GitHub).
  installAfterPolls?: number
  // The first variables import answers 504 (the resource is still created).
  failVariablesOnce?: boolean
  // What deploying the new resource answers: queued (default), a request (protected), or a freeze refusal.
  deploy?: "queued" | "request" | "frozen"
  // In production the person is a Deployer: no resource:create, no deploy:approve.
  deployerInProduction?: boolean
  // Milliseconds detection takes (default 400); branches named "slow" take this times six.
  detectMs?: number
  // preview-482 has no resources.
  emptyPreview?: boolean
  // The installation lists no repositories (syncing doesn't change that).
  noRepos?: boolean
  // Creating a resource takes this long (ms).
  createMs?: number
  // Create answers 422 with these field errors.
  createFieldErrors?: { field: string; message: string }[]
  // The first variables import is refused (422: a malformed .env).
  refuseVariablesOnce?: boolean
  // The first variables import is rate limited (429).
  rateLimitVariablesOnce?: boolean
  // The first create answers 409: the slug is taken.
  createConflictOnce?: boolean
  // The first variables import hits a name conflict (409).
  conflictVariablesOnce?: boolean
  // The first request for the installations, or for a repository list, fails (500).
  installationsErrorOnce?: boolean
  reposErrorOnce?: boolean
  // Nobody here holds provider:manage.
  noProviderManage?: boolean
}

const MIN = 60_000
const ORG = "0193b3f2-0000-7000-8000-00000000a001"
const PROJECT = "0193b3f2-0000-7000-8000-00000000b001"
const USER = "0193b3f2-0000-7000-8000-00000000c001"
const SERVERS = { ams1: "0193b3f2-0000-7000-8000-00000000d001", ams2: "0193b3f2-0000-7000-8000-00000000d002", fra1: "0193b3f2-0000-7000-8000-00000000d003" }
const ENV = { production: "0193b3f2-0000-7000-8000-00000000e001", staging: "0193b3f2-0000-7000-8000-00000000e002", preview: "0193b3f2-0000-7000-8000-00000000e003" }
const RES = {
  web: "0193b3f2-0000-7000-8000-00000000f001",
  api: "0193b3f2-0000-7000-8000-00000000f002",
  worker: "0193b3f2-0000-7000-8000-00000000f003",
  postgres: "0193b3f2-0000-7000-8000-00000000f004",
  nightly: "0193b3f2-0000-7000-8000-00000000f005",
}
const DEP = { d1483: "0193b3f2-0000-7000-8000-000000001483", d1482: "0193b3f2-0000-7000-8000-000000001482", d1481: "0193b3f2-0000-7000-8000-000000001481", d1300: "0193b3f2-0000-7000-8000-000000001300" }

// A resource's twin in another environment gets its own ID: the environment's digit replaces one hex digit.
export function envResourceId(resourceId: string, environmentId: string): string {
  if (environmentId === ENV.production) return resourceId
  return `${resourceId.slice(0, -5)}${environmentId.slice(-1)}${resourceId.slice(-4)}`
}
const REQUEST = "0193b3f2-0000-7000-8000-00000000aa01"

export const sampleIds = { org: ORG, project: PROJECT, env: ENV, res: RES, dep: DEP, servers: SERVERS, installation: "0193b3f2-0000-7000-8000-0000000c1001", app: "0193b3f2-0000-7000-8000-0000000c2001" }

const ENGINES = [
  { engine: "postgres", label: "PostgreSQL", port: 5432, backup_method: "pg_dump", versions: [{ version: "17", image: "postgres:17@sha256:aa", default: true }, { version: "16", image: "postgres:16@sha256:bb", default: false }] },
  { engine: "mysql", label: "MySQL", port: 3306, backup_method: "mysqldump", versions: [{ version: "8.4", image: "mysql:8.4@sha256:cc", default: true }] },
  { engine: "mariadb", label: "MariaDB", port: 3306, backup_method: "mariadb-dump", versions: [{ version: "11.8", image: "mariadb:11.8@sha256:dd", default: true }] },
  { engine: "mongodb", label: "MongoDB", port: 27017, backup_method: "mongodump", versions: [{ version: "8.0", image: "mongo:8.0@sha256:ee", default: true }] },
  { engine: "redis", label: "Redis", port: 6379, backup_method: "redis_rdb", versions: [{ version: "8", image: "redis:8@sha256:ff", default: true }, { version: "7.4", image: "redis:7.4@sha256:gg", default: false }] },
  { engine: "valkey", label: "Valkey", port: 6379, backup_method: "redis_rdb", versions: [{ version: "8", image: "valkey:8@sha256:hh", default: true }] },
]

const REPOS: [string, number | null, string][] = [
  ["larchwood/docs", 12, "main"],
  ["larchwood/api", 48, "main"],
  ["larchwood/search", 120, "main"],
  ["larchwood/platform", 5 * 60, "main"],
  ["larchwood/web", 26 * 60, "main"],
  ["larchwood/worker", 3 * 1440, "main"],
  ["larchwood/infra", 9 * 1440, "main"],
  ["larchwood/design", 40 * 1440, "main"],
  ["larchwood/old-site", null, "master"],
]

// Line-free checks shaped like the server's: a bad port protocol and a depends_on naming no service.
function validateCompose(text: string) {
  const services: string[] = []
  const lines = text.split("\n")
  const start = lines.findIndex((line) => /^services\s*:/.test(line))
  for (const line of start >= 0 ? lines.slice(start + 1) : []) {
    const match = /^ {2}([\w.-]+)\s*:/.exec(line)
    if (match) services.push(match[1]!)
    else if (/^\S/.test(line)) break
  }
  const errors: { field: string; code: string; message: string }[] = []
  let service = ""
  let block = ""
  let index = 0
  for (const line of lines) {
    const svc = /^ {2}([\w.-]+)\s*:/.exec(line)
    if (svc) service = svc[1]!
    const key = /^ {4}([\w_]+)\s*:/.exec(line)
    if (key) {
      block = key[1]!
      index = 0
    }
    const item = /^ {6}-\s*"?([^"]+)"?\s*$/.exec(line)
    if (item) {
      if (block === "ports" && /\/(?!tcp$|udp$)\w+$/.test(item[1]!)) errors.push({ field: `compose/services/${service}/ports/${index}`, code: "invalid_port", message: `“${item[1]}” isn’t a port. Write 3000, 8080:3000 or 3000/tcp.` })
      if (block === "depends_on" && !services.includes(item[1]!)) errors.push({ field: `compose/services/${service}/depends_on/${index}`, code: "unknown_service", message: `“${item[1]}” isn’t a service in this file. Services: ${services.join(", ")}.` })
      index += 1
    }
  }
  const unknown = [...new Set([...text.matchAll(/\$\{([A-Z_][A-Z0-9_]*)(:?-[^}]*)?\}/g)].map((match) => match[1]!))]
  const valid = errors.length === 0 && services.length > 0
  const ordered = [...services].sort((a, b) => (text.includes(`- ${a}`) ? -1 : 0) - (text.includes(`- ${b}`) ? -1 : 0))
  return {
    valid,
    errors: services.length ? errors : [{ field: "compose/services", code: "required", message: "The file has no services." }],
    unknown_variables: unknown,
    volumes: /^volumes\s*:/m.test(text) ? ["data"] : [],
    services: valid
      ? ordered.map((name) => {
          const body = text.split(new RegExp(`^ {2}${name}\\s*:`, "m"))[1]?.split(/^ {2}\S/m)[0] ?? ""
          return {
            name,
            image: /image:\s*(\S+)/.exec(body)?.[1] ?? null,
            build: null,
            replicas: 1,
            ports: [...body.matchAll(/^ {6}-\s*"(\d+)"/gm)].map((match) => match[1]!),
            volumes: [],
            health_check: false,
            depends_on: [...body.matchAll(/depends_on:\s*\n((?: {6}-.*\n?)+)/g)].flatMap((match) => [...match[1]!.matchAll(/-\s*(\S+)/g)].map((dep) => dep[1]!)),
            environment: [],
          }
        })
      : [],
  }
}

const ALL_PERMISSIONS = [
  "project:read", "project:update", "project:delete", "environment:create", "environment:update", "environment:delete",
  "resource:read", "resource:create", "resource:update", "resource:operate", "resource:delete",
  "deploy:create", "deploy:rollback", "deploy:cancel", "deploy:approve", "log:read", "terminal:open",
  "env:read", "env:write", "env:read_secret", "settings:manage", "member:read", "volume:read", "domain:read", "backup:read",
]

function iso(offsetMs: number, now: number) {
  return new Date(now + offsetMs).toISOString()
}

function stages(now: number, finishedAgoMs: number, plan: [string, number][]) {
  let at = now - finishedAgoMs - plan.reduce((sum, [, s]) => sum + s * 1000, 0)
  return plan.map(([stage, seconds]) => {
    const started = at
    at += seconds * 1000
    return { stage, state: seconds === 0 ? "skipped" : "succeeded", started_at: new Date(started).toISOString(), finished_at: new Date(at).toISOString(), message: "" }
  })
}

const LOG = [
  "#0 building with \"kubeify\" instance using docker-container driver",
  "#1 [internal] load build definition from Dockerfile",
  "#1 transferring dockerfile: 1.21kB done",
  "#2 [internal] load metadata for docker.io/library/rust:1.86-slim",
  "#2 DONE 0.6s",
  "#3 [internal] load .dockerignore",
  "#3 transferring context: 74B done",
  "#4 [builder 1/9] FROM docker.io/library/rust:1.86-slim@sha256:3f1a",
  "#4 CACHED",
  "#5 [internal] load build context",
  "#5 transferring context: 412.3kB 0.1s done",
  "#6 [builder 2/9] WORKDIR /app",
  "#6 CACHED",
  "#7 [builder 3/9] RUN apt-get update && apt-get install -y pkg-config libssl-dev",
  "#7 CACHED",
  "#8 [builder 4/9] COPY Cargo.toml Cargo.lock ./",
  "#8 CACHED",
  "#9 [builder 5/9] COPY crates/*/Cargo.toml crates/",
  "#9 CACHED",
  "#10 [builder 6/9] RUN --mount=type=cache,target=/usr/local/cargo/registry cargo fetch",
  "#10 CACHED",
  "#11 [builder 7/9] COPY . .",
  "#11 DONE 0.3s",
  "#12 [builder 8/9] RUN --mount=type=cache,target=/app/target cargo build --release",
  "#12 0.412    Compiling api-core v4.12.2 (/app/crates/core)",
  "#12 18.902   Compiling api-tenancy v4.12.2 (/app/crates/tenancy)",
  "#12 31.077 warning: unused import: `std::time::Instant`",
  "#12 31.077  --> crates/tenancy/src/cache.rs:4:5",
  "#12 31.078   |",
  "#12 31.078 4 | use std::time::Instant;",
  "#12 31.078   |     ^^^^^^^^^^^^^^^^^^",
  "#12 31.079 warning: `api-tenancy` (lib) generated 1 warning",
  "#12 44.215   Compiling api-http v4.12.2 (/app/crates/http)",
  "#12 58.630   Compiling api v4.12.2 (/app/crates/api)",
  "#12 69.898   Linking api (release, lto=thin)",
]

export function sampleData(now: number, options: SampleOptions = {}) {
  const deploying = Boolean(options.apiDeploying)
  const env = (id: string, name: string, slug: string, prot: boolean, preview = false) => ({
    id, name, slug, protected: prot, preview, org_id: ORG, project_id: PROJECT, created_at: iso(-90 * 86400_000, now), updated_at: iso(-86400_000, now),
  })
  const environments = [env(ENV.production, "production", "production", true), env(ENV.staging, "staging", "staging", false), env(ENV.preview, "preview-482", "preview-482", false, true)]
  const summary = (counts: Record<string, number>, deployedAgoMin?: number) => ({
    resources: 0, running: 0, degraded: 0, failed: 0, deploying: 0, stopped: 0, not_deployed: 0, unknown: 0, attention: null, ...counts,
    last_deployed_at: deployedAgoMin === undefined ? null : iso(-deployedAgoMin * MIN, now),
  })
  const project = { id: PROJECT, org_id: ORG, name: "larchwood", slug: "larchwood", description: "", created_at: iso(-90 * 86400_000, now), updated_at: iso(-86400_000, now), summary: summary({ resources: 5, running: 3, degraded: 1, stopped: 1 }, 42) }
  const others = [
    { id: "0193b3f2-0000-7000-8000-00000000b002", org_id: ORG, name: "harbor-api", slug: "harbor-api", description: "", created_at: iso(-60 * 86400_000, now), updated_at: iso(-86400_000, now), summary: summary({ resources: 2, running: 2 }, 300) },
    { id: "0193b3f2-0000-7000-8000-00000000b003", org_id: ORG, name: "atlas-docs", slug: "atlas-docs", description: "", created_at: iso(-50 * 86400_000, now), updated_at: iso(-86400_000, now), summary: summary({ resources: 1, running: 1 }, 4000) },
    { id: "0193b3f2-0000-7000-8000-00000000b004", org_id: ORG, name: "billing", slug: "billing", description: "", created_at: iso(-40 * 86400_000, now), updated_at: iso(-86400_000, now), summary: summary({}) },
  ]

  const status = (state: string, summary: string, desired: number, healthy: number) => ({ state, summary, desired, healthy, running: desired, containers: [] })
  const resource = (id: string, name: string, kind: string, image: string, server: string, deployedAgoMin: number, st: ReturnType<typeof status>, extra: Record<string, unknown> = {}) => ({
    id, name, slug: name, kind, org_id: ORG, project_id: PROJECT, environment_id: ENV.production, server_id: server, description: "", desired_state: "running",
    created_at: iso(-80 * 86400_000, now), updated_at: iso(-deployedAgoMin * MIN, now), status_at: iso(-MIN / 2, now), status: st,
    current_deployment_id: `cur-${id}`, files: [], ports: [], placement: { mode: "pinned" },
    spec: { source: { type: "image", image }, replicas: st.desired, ports: [{ name: "http", container_port: 8080 }] },
    release: { current: { deployment_id: `cur-${id}`, number: 1, image, deployed_at: iso(-deployedAgoMin * MIN, now) }, latest: null },
    ...extra,
  })
  const api = resource(RES.api, "api", "app", "ghcr.io/larchwood/api:4.12.1", SERVERS.ams1, 42, status("running", "Running, 3 of 3 healthy", 3, 3), {
    current_deployment_id: DEP.d1482,
    release: {
      current: { deployment_id: DEP.d1482, number: 1482, image: "ghcr.io/larchwood/api:4.12.1", commit: "9c1e4b2d71a04f3b8c2e", deployed_at: iso(-42 * MIN, now) },
      latest: deploying ? { deployment_id: DEP.d1483, number: 1483, state: "building", trigger: "deploy", created_at: iso(-76_000, now) } : null,
    },
  })
  const resources = [
    resource(RES.web, "web", "app", "ghcr.io/larchwood/web:2.8.0", SERVERS.ams2, 180, status("running", "Running, 2 of 2 healthy", 2, 2)),
    api,
    resource(RES.worker, "worker", "app", "ghcr.io/larchwood/worker:4.12.1", SERVERS.ams2, 42, status("degraded", "Degraded, 1 of 2 healthy", 2, 1)),
    resource(RES.postgres, "postgres", "database", "postgres:17.2", SERVERS.ams1, 14 * 1440, status("running", "Running, main copy + 1 standby", 2, 2)),
    resource(RES.nightly, "nightly-report", "cron", "ghcr.io/larchwood/report:1.4.0", SERVERS.ams2, 9 * 60, { state: "stopped", summary: "Idle, next run 02:00 UTC", desired: 0, healthy: 0, running: 0, containers: [] }),
  ]
  const variables: Record<string, string[]> = {
    [RES.web]: ["${{ api.URL }}"],
    [RES.api]: ["${{ postgres.DATABASE_URL }}", "${{ environment.REGION }}"],
    [RES.worker]: ["${{ postgres.DATABASE_URL }}"],
    [RES.nightly]: ["${{ postgres.DATABASE_URL }}"],
    [RES.postgres]: [],
  }

  const plan: [string, number][] = [["queued", 2], ["build", 108], ["push", 21], ["roll_out", 72], ["healthy", 30]]
  const deployment = (id: string, number: number, agoMin: number, patch: Record<string, unknown> = {}) => ({
    id, number, resource_id: RES.api, environment_id: ENV.production, server_id: SERVERS.ams1, release_id: RES.api, state: "succeeded", trigger: "deploy",
    current: false, kept_previous: false, built_images: [], config_hash: "c0ffee", commit: "9c1e4b2d71a04f3b8c2e", image: "ghcr.io/larchwood/api:4.12.1",
    image_digest: null, replicas: 3, requested_by: USER, requested_label: "tomasz", rollback_available: true, source_type: "image", builder: null,
    created_at: iso(-agoMin * MIN - 233_000, now), started_at: iso(-agoMin * MIN - 233_000, now), finished_at: iso(-agoMin * MIN, now), duration_seconds: 233,
    stages: stages(now, agoMin * MIN, plan), origin: null,
    ...patch,
  })
  const live = deployment(DEP.d1483, 1483, 0, {
    state: "building", commit: "e71d0c38aa41b0c2", image: "ghcr.io/larchwood/api:4.12.2", requested_label: "mira", finished_at: null, duration_seconds: null,
    created_at: iso(-76_000, now), started_at: iso(-76_000, now), rollback_available: false,
    stages: [
      { stage: "queued", state: "succeeded", started_at: iso(-76_000, now), finished_at: iso(-72_000, now), message: "" },
      { stage: "build", state: "running", started_at: iso(-72_000, now), finished_at: null, message: "Building on ams-1" },
      { stage: "push", state: "pending", started_at: null, finished_at: null, message: "" },
      { stage: "roll_out", state: "pending", started_at: null, finished_at: null, message: "" },
      { stage: "healthy", state: "pending", started_at: null, finished_at: null, message: "" },
    ],
  })
  const deployments = [
    ...(deploying ? [live] : []),
    deployment(DEP.d1482, 1482, 42, { current: true, rollback_available: false }),
    deployment(DEP.d1481, 1481, 26 * 60, { commit: "4b8e0aa19f2c", image: "ghcr.io/larchwood/api:4.12.0" }),
    // Older production releases, so the panel's list (8 rows) is cut short.
    ...[1480, 1479, 1478, 1477, 1476, 1475, 1474].map((number, index) =>
      deployment(`0193b3f2-0000-7000-8000-00000000${number}`, number, (30 + index * 20) * 60, { commit: `${number}aa${index}0c1d2e3`, image: `ghcr.io/larchwood/api:4.11.${9 - index}` }),
    ),
  ]
  // A production release older than any list the panel fetches, reachable only by its ID.
  const ancient = deployment(DEP.d1300, 1300, 90 * 24 * 60, { commit: "13001300aa", image: "ghcr.io/larchwood/api:3.9.0" })
  // staging's api has its own history: #212 runs, #211 is the roll-back target.
  const stagingApi = envResourceId(RES.api, ENV.staging)
  const stagingDeployments = [
    deployment(`0193b3f2-0000-7000-8000-0000000a0212`, 212, 41, { resource_id: stagingApi, environment_id: ENV.staging, current: true, rollback_available: false, commit: "c212c212aa", image: "ghcr.io/larchwood/api:4.12.1", requested_label: "tomasz" }),
    deployment(`0193b3f2-0000-7000-8000-0000000a0211`, 211, 26 * 60, { resource_id: stagingApi, environment_id: ENV.staging, commit: "c211c211aa", image: "ghcr.io/larchwood/api:4.12.0" }),
    deployment(`0193b3f2-0000-7000-8000-0000000a0210`, 210, 50 * 60, { resource_id: stagingApi, environment_id: ENV.staging, commit: "c210c210aa", image: "ghcr.io/larchwood/api:4.11.9" }),
  ]

  const request = {
    id: REQUEST, number: 31, org_id: ORG, project_id: PROJECT, environment_id: ENV.production, environment_name: "production", resource_id: RES.api, resource_name: "api", resource_slug: "api",
    trigger: "deploy", state: "pending", approvals: 0, required_approvals: 1, requested_by: "0193b3f2-0000-7000-8000-00000000c002", requested_label: "mira",
    created_at: iso(-7 * MIN, now), expires_at: iso(23 * 60 * MIN, now), config_hash: "c0ffee2", commit: null, image: "ghcr.io/larchwood/api:4.12.1", image_digest: null, replicas: 3,
    reason: "", override_freeze: false, decisions: [], origin: null, base_deployment_id: DEP.d1482,
    diff: { variables: [{ name: "WORKER_CONCURRENCY", change: "changed", before: "4", after: "8" }, { name: "DATABASE_POOL_SIZE", change: "changed", before: "10", after: "20" }] },
    actions: { can_decide: true, can_cancel: false },
  }

  const actor = (label: string) => ({ type: "user", label })
  const activity = [
    { id: "a1", kind: "approvals", action: "deployment_request.create", actor: actor("mira"), environment_id: ENV.production, occurred_at: iso(-7 * MIN, now), target: { type: "resource", id: RES.api, label: "api" }, metadata: {} },
    { id: "a2", kind: "deploys", action: "deployment.succeeded", actor: actor("tomasz"), environment_id: ENV.staging, occurred_at: iso(-41 * MIN, now), target: { type: "resource", id: "x", label: "api" }, metadata: { number: 212 } },
    { id: "a3", kind: "config", action: "variable.update", actor: actor("ade"), environment_id: ENV.staging, occurred_at: iso(-50 * MIN, now), target: { type: "resource", id: "x", label: "api" }, metadata: { variable: "WORKER_CONCURRENCY" } },
    { id: "a4", kind: "deploys", action: "deployment.failed", actor: actor("lin"), environment_id: ENV.production, occurred_at: iso(-20 * 60 * MIN, now), target: { type: "resource", id: RES.web, label: "web" }, metadata: { number: 88, error_code: "build_failed" } },
    { id: "a5", kind: "backups", action: "restore.succeeded", actor: { type: "system", label: "kubeify" }, environment_id: ENV.staging, occurred_at: iso(-32 * 60 * MIN, now), target: { type: "resource", id: "y", label: "postgres" }, metadata: {} },
  ]

  const GB = 1024 ** 3
  const server = (id: string, name: string, address: string, cores: number, memGb: number, cpu: number, mem: number, disk: number) => ({
    id, name, hostname: name, agent_version: "1.0.0", arch: "x86_64", os_id: "debian", os_version: "13", enrolled_at: iso(-100 * 86400_000, now), enrolled_from: address,
    connected_since: iso(-3 * 86400_000, now), last_seen_at: iso(-5000, now), is_control_plane: false, labels: { zone: name.slice(0, 3) }, status: "online", cert_not_after: iso(300 * 86400_000, now),
    facts: {
      agent_version: "1.0.0", cpu_cores: cores, cpu_model: "AMD EPYC", hostname: name, memory_total_bytes: memGb * GB, memory_available_bytes: memGb * GB * (1 - mem / 100),
      disk_total_bytes: 200 * GB, disk_available_bytes: 200 * GB * (1 - disk / 100), uptime_seconds: 3 * 86400, time_sync: "synchronized", time_sync_service: "systemd-timesyncd",
      os: { arch: "x86_64", cgroup_version: 2, id: "debian", kernel: "6.12", pretty_name: "Debian GNU/Linux 13", version: "13" },
      docker: { api_version: "1.48", containerd_version: "2.1", containers_running: 10, containers_total: 12, error: "", images: 30, root_dir: "/var/lib/docker", state: "running", storage_driver: "overlay2", version: "29.9.3" },
    },
    facts_at: iso(-60_000, now),
    metrics: { cpu_percent: cpu, memory_total_bytes: memGb * GB, memory_available_bytes: memGb * GB * (1 - mem / 100), disk_total_bytes: 200 * GB, disk_available_bytes: 200 * GB * (1 - disk / 100), at: iso(-8000, now) },
    // Build capacity (n86), as the API reports it: automatic, half the cores.
    build: { concurrency: null, effective_concurrency: Math.min(8, Math.max(1, Math.floor(cores / 2))), running: 0, cpus: null, memory_mb: null, platform: "linux/amd64", emulated_platforms: [] },
  })
  const servers = [server(SERVERS.ams1, "ams-1", "203.0.113.11", 4, 16, 31, 58, 41), server(SERVERS.ams2, "ams-2", "203.0.113.12", 4, 16, 47, 71, 63), server(SERVERS.fra1, "fra-1", "198.51.100.7", 2, 8, 12, 34, 88)]

  const containers = ["2xk8q", "9wmtn", "r4j1d"].map((suffix, index) => ({
    id: `c${index}`, name: `api-7f9c4-${suffix}`, replica: index + 1, state: "running", health: "healthy", restart_count: index === 2 ? 1 : 0,
    cpu_percent: [12.4, 14.1, 11.5][index]!, memory_bytes: [312, 298, 305][index]! * 1024 ** 2, memory_limit_bytes: 512 * 1024 ** 2, image: "ghcr.io/larchwood/api:4.12.1",
    deployment_id: DEP.d1482, exit_code: 0, started_at: iso(-42 * MIN, now),
  }))

  // Every environment's resources: staging has all five, preview-482 the first two, each with its own IDs.
  const byEnv: Record<string, typeof resources> = { [ENV.production]: resources }
  for (const environmentId of [ENV.staging, ENV.preview]) {
    const copies = resources.map((resource) => ({
      ...resource,
      id: envResourceId(resource.id, environmentId),
      environment_id: environmentId,
      current_deployment_id: resource.id === RES.api && environmentId === ENV.staging ? stagingDeployments[0]!.id : resource.current_deployment_id,
      status: { ...resource.status, state: "running", summary: "Running" },
      release: { ...resource.release, latest: null },
    }))
    byEnv[environmentId] = environmentId === ENV.preview ? copies.slice(0, 2) : copies
    // Each copy references the same names in its own environment, so its canvas draws the same edges.
    for (const copy of byEnv[environmentId]!) {
      const original = resources.find((item) => envResourceId(item.id, environmentId) === copy.id)
      if (original) variables[copy.id] = variables[original.id] ?? []
    }
  }
  const deletedInStaging = { ...resources[0]!, id: "0193b3f2-0000-7000-8000-0000000d0e1e", name: "old-cache", slug: "old-cache", environment_id: ENV.staging, deleted_at: iso(-86400_000, now), purge_after: iso(6 * 86400_000, now) }

  return { environments, project, others, resources, byEnv, variables, deployments, stagingDeployments, ancient, live, request, activity, servers, containers, deploying, deletedInStaging }
}

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) })
}

export async function installSampleApi(page: Page, options: SampleOptions = {}): Promise<{ unmatched: string[]; sockets: string[]; openSockets: () => string[]; made: SampleMade }> {
  const now = Date.now()
  const data = sampleData(now, options)
  const unmatched: string[] = []
  const byId = new Map<string, Record<string, unknown>>(Object.values(data.byEnv).flat().map((resource) => [resource.id, resource]))
  const create = options.create ?? {}
  if (create.emptyPreview) data.byEnv[ENV.preview] = []
  // A Deployer may deploy to production but not approve there: the request says so, as the API would.
  if (create.deployerInProduction) data.request.actions = { can_decide: false, can_cancel: false, cannot_decide_reason: "approval_permission_required" } as typeof data.request.actions
  let installationPolls = 0
  // A "none"/"app" org gets its installation only once the manifest flow was started here and the installations
  // were polled `installAfterPolls` times after that.
  const githubState = () => (create.github && create.github !== "connected" && !(create.installAfterPolls !== undefined && made.manifests > 0 && installationPolls >= create.installAfterPolls) ? create.github : "connected")
  const githubApp = () => ({ id: sampleIds.app, org_id: ORG, state: "active", name: "Kubeify (larchwood)", slug: "kubeify-larchwood", web_url: "https://github.com", api_url: "https://api.github.com", created_at: iso(-86400_000, now), install_url: "https://github.com/apps/kubeify-larchwood/installations/new", html_url: null, owner_login: "larchwood", app_id: 1, webhook_url: null })
  const installation = () => ({ id: sampleIds.installation, app_id: sampleIds.app, installation_id: 77, account_login: "larchwood", account_type: "Organization", repository_selection: "all", suspended: false, repository_count: REPOS.length, repositories_synced_at: iso(-5 * MIN, now), account_url: null })
  const made = {
    manifests: 0,
    syncs: 0,
    installationsFailed: false,
    createConflicted: false,
    reposFailed: false,
    deployments: new Map<string, Record<string, unknown>[]>(),
    databases: new Map<string, Record<string, unknown>>(),
    requests: [] as Record<string, unknown>[],
    detections: [] as Record<string, unknown>[],
    creates: [] as Record<string, unknown>[],
    imports: [] as Record<string, unknown>[],
    deploys: [] as string[],
    variablesFailed: false,
    count: 0,
  }
  const newId = () => `0193b3f2-0000-7000-8000-0000000b${String(++made.count).padStart(4, "0")}`
  const envName = (id: string) => data.environments.find((env) => env.id === id)?.name ?? "staging"

  function newResource(environmentId: string, body: { kind: string; name: string; spec?: Record<string, unknown> }) {
    const id = newId()
    const slug = body.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")
    const resource = {
      id, name: body.name, slug, kind: body.kind, org_id: ORG, project_id: PROJECT, environment_id: environmentId, server_id: null, description: "", desired_state: "running",
      created_at: iso(0, now), updated_at: iso(0, now), status_at: null, status: null, current_deployment_id: null, files: [], ports: [], placement: {},
      spec: body.spec ?? {}, release: { current: null, latest: null },
    }
    ;(data.byEnv[environmentId] ??= []).push(resource as never)
    byId.set(id, resource)
    return resource
  }

  // What detection chose for the repository: search has a Dockerfile, the rest build with Railpack.
  function builderOf(resource: Record<string, unknown>): "dockerfile" | "railpack" | null {
    const source = (resource.spec as { source?: { type?: string; url?: string; builder?: string; repository?: { repository?: string; url?: string } } }).source
    if (!source || (source.type !== "git" && source.type !== "dockerfile")) return null
    if (source.builder === "dockerfile" || source.builder === undefined) return "dockerfile"
    if (source.builder === "railpack") return "railpack"
    return /search/.test(source.repository?.repository ?? source.url ?? "") ? "dockerfile" : "railpack"
  }

  function startDeploy(resource: Record<string, unknown>) {
    const id = newId()
    const deployment = {
      id, number: 1, resource_id: resource.id, environment_id: resource.environment_id, server_id: null, release_id: resource.id, state: "queued", trigger: "deploy",
      current: false, kept_previous: false, built_images: [], config_hash: "c0ffee", commit: "4f2a91c0d1e2", image: null, image_digest: null, replicas: 1,
      requested_by: USER, requested_label: "tomasz", rollback_available: false, source_type: String((resource.spec as { source?: { type?: string } }).source?.type ?? "image"), builder: builderOf(resource), created_at: iso(0, Date.now()), started_at: null, finished_at: null,
      duration_seconds: null, origin: null,
      stages: ["queued", "build", "push", "roll_out", "healthy"].map((stage) => ({ stage, state: stage === "queued" ? "running" : "pending", started_at: stage === "queued" ? iso(0, Date.now()) : null, finished_at: null, message: "" })),
    }
    made.deployments.set(String(resource.id), [deployment])
    resource.release = { current: null, latest: { deployment_id: id, number: 1, state: "queued", trigger: "deploy", created_at: deployment.created_at } }
    return deployment
  }

  async function createRoutes(route: Route, method: string, path: string): Promise<boolean> {
    let m: RegExpExecArray | null
    const body = (() => {
      try {
        return route.request().postDataJSON() as Record<string, unknown>
      } catch {
        return {}
      }
    })()
    if (method === "POST" && (m = /^\/environments\/([^/]+)\/source\/detect$/.exec(path))) {
      made.detections.push(body)
      const source = body.source as { type: string; url?: string; ref?: string; context?: string; builder?: string; repository?: { repository?: string; ref?: string }; build_command?: string; start_command?: string }
      if (source.type === "image" || source.type === "compose") {
        await json(route, { type: "about:blank", title: "Not detectable", status: 422, code: "source_not_detectable", detail: "Only Git sources can be detected." }, 422)
        return true
      }
      const repo = source.repository?.repository ?? source.url ?? ""
      const ref = source.repository?.ref ?? source.ref ?? "main"
      await new Promise((resolve) => setTimeout(resolve, (create.detectMs ?? 400) * (ref === "slow" ? 6 : 1)))
      const context = source.context ?? "."
      const base = { requested_builder: source.builder ?? "dockerfile", commit: "4f2a91c0d1e2f3a4b5c6", server_id: SERVERS.ams1, warnings: [] as { code: string; message: string; hint: string }[] }
      const railpack = (framework: string) => ({
        ...base, builder: "railpack", dockerfile_path: null, port: 8080, problems: [],
        railpack: { providers: ["node"], framework, language_version: "22.23.5", package_manager: "pnpm", build_command: source.build_command ?? "pnpm build", start_command: source.start_command ?? "pnpm start", version: "0.43.1" },
      })
      if (ref === "slow") {
        await json(route, { ...base, builder: null, commit: null, dockerfile_path: null, port: null, railpack: null, problems: [{ code: "git_ref_not_found", message: "There’s no branch called slow.", hint: "Check the branch name." }] })
      } else if (/platform/.test(repo) && context === ".") {
        await json(route, { ...base, builder: null, dockerfile_path: null, port: null, railpack: null, problems: [{ code: "nothing_to_build", message: "Nothing to build at the repository root.", hint: "There’s no Dockerfile, and Railpack found no package.json, go.mod, Cargo.toml, pyproject.toml or other app files there. If the app lives in a subfolder, set its root directory." }] })
      } else if (/search/.test(repo) && source.builder !== "railpack") {
        const warnings = source.build_command || source.start_command ? [{ code: "commands_ignored", message: "The build and start commands are ignored: this repository builds with its Dockerfile.", hint: "They apply to Railpack builds only. Choose Railpack to use them." }] : []
        await json(route, { ...base, warnings, builder: "dockerfile", dockerfile_path: "Dockerfile", port: 8080, railpack: null, problems: [] })
      } else if (/private/.test(repo)) {
        await json(route, { ...base, builder: null, commit: null, dockerfile_path: null, port: null, railpack: null, problems: [{ code: "git_auth_failed", message: "The repository refused access.", hint: "Private HTTPS repositories need a token: use More options." }] })
      } else {
        await json(route, railpack(/platform/.test(repo) ? "vite" : "next"))
      }
      return true
    }
    if (method === "POST" && /^\/github\/installations\/[^/]+\/repositories\/sync$/.test(path)) {
      made.syncs += 1
      await json(route, { repositories: create.noRepos ? 0 : REPOS.length }, 202)
      return true
    }
    if (method === "POST" && path === `/orgs/${ORG}/github/apps/manifest`) {
      made.manifests += 1
      await json(route, { app: { ...githubApp(), state: "pending" }, post_url: "https://github.example/settings/apps/new?state=sample", manifest: { name: "Kubeify (larchwood)" }, state: "sample", expires_at: iso(3600_000, now) }, 201)
      return true
    }
    if (method === "POST" && (m = /^\/environments\/([^/]+)\/compose\/validate$/.exec(path))) {
      await json(route, validateCompose(String(body.compose ?? "")))
      return true
    }
    if (method === "POST" && (m = /^\/environments\/([^/]+)\/resources$/.exec(path))) {
      made.creates.push(body)
      if (create.createMs) await new Promise((resolve) => setTimeout(resolve, create.createMs))
      if (create.createConflictOnce && !made.createConflicted) {
        made.createConflicted = true
        await json(route, { type: "https://kubeify.dev/problems/already_exists", title: "Conflict", status: 409, code: "already_exists", detail: "A resource with this slug already exists." }, 409)
        return true
      }
      if (create.createFieldErrors) {
        await json(route, { type: "https://kubeify.dev/problems/invalid_input", title: "Invalid input", status: 422, code: "invalid_input", detail: "Some fields are invalid.", errors: create.createFieldErrors.map((item) => ({ ...item, code: "invalid" })) }, 422)
        return true
      }
      const resource = newResource(m[1]!, body as never)
      await json(route, resource, 201)
      return true
    }
    if (method === "POST" && (m = /^\/environments\/([^/]+)\/databases$/.exec(path))) {
      made.creates.push(body)
      const engine = ENGINES.find((item) => item.engine === body.engine)!
      const resource = newResource(m[1]!, { kind: "database", name: String(body.name), spec: { source: { type: "image", image: `${engine.engine}:${body.version ?? engine.versions[0]!.version}` } } })
      if (body.deploy) startDeploy(resource)
      const slug = String(resource.slug)
      const view = {
        id: resource.id, environment_id: m[1], name: resource.name, slug, engine: engine.engine, version: body.version ?? engine.versions[0]!.version, image: engine.versions[0]!.image, public: false, server_id: null, status: null, created_at: iso(0, now),
        backup: { method: engine.backup_method }, deploy_refused: null,
        connection: { host: slug, port: engine.port, user: engine.engine.startsWith("redis") || engine.engine === "valkey" ? "" : "app", database: engine.engine.startsWith("redis") || engine.engine === "valkey" ? "" : "app", password: "****", url: `${engine.engine}://app:****@${slug}:${engine.port}/app`, reference: `\${{ ${slug}.DATABASE_URL }}`, public_host: null, public_port: null, public_url: null },
      }
      made.databases.set(String(resource.id), view)
      await json(route, view, 201)
      return true
    }
    if (method === "POST" && (m = /^\/resources\/([^/]+)\/variables\/import$/.exec(path))) {
      made.imports.push({ resource: m[1], ...body })
      if (create.conflictVariablesOnce && !made.variablesFailed) {
        made.variablesFailed = true
        await json(route, { type: "https://kubeify.dev/problems/conflict", title: "Conflict", status: 409, code: "conflict", detail: "A variable with this name already exists." }, 409)
        return true
      }
      if (create.rateLimitVariablesOnce && !made.variablesFailed) {
        made.variablesFailed = true
        await json(route, { type: "https://kubeify.dev/problems/rate_limited", title: "Too Many Requests", status: 429, code: "rate_limited", detail: "Slow down." }, 429)
        return true
      }
      if (create.refuseVariablesOnce && !made.variablesFailed) {
        made.variablesFailed = true
        await json(route, { type: "https://kubeify.dev/problems/invalid_input", title: "Invalid input", status: 422, code: "invalid_input", detail: "Line 2 isn’t NAME=value." }, 422)
        return true
      }
      if (create.failVariablesOnce && !made.variablesFailed) {
        made.variablesFailed = true
        await json(route, { type: "about:blank", title: "Gateway Timeout", status: 504, detail: "The API didn’t answer within 30 s." }, 504)
        return true
      }
      await json(route, { items: [], warnings: [] })
      return true
    }
    if (method === "POST" && (m = /^\/resources\/([^/]+)\/deploy$/.exec(path)) && byId.has(m[1]!) && !Object.values(RES).includes(m[1]!)) {
      made.deploys.push(m[1]!)
      const resource = byId.get(m[1]!)!
      const outcome = create.deploy ?? "queued"
      if (outcome === "frozen") {
        await json(route, { type: "https://kubeify.dev/problems/frozen", title: "Frozen", status: 412, code: "frozen", reason: "frozen", detail: "Deploys are frozen for the release.", freeze_window: { name: "Release freeze", reason: "4.13 goes out Monday" }, frozen_until: iso(2 * 86400_000, now) }, 412)
        return true
      }
      if (outcome === "request") {
        const request = {
          ...data.request, id: newId(), number: 32, environment_id: resource.environment_id, environment_name: envName(String(resource.environment_id)), resource_id: resource.id, resource_name: resource.name, resource_slug: resource.slug,
          requested_by: USER, requested_label: "tomasz", created_at: iso(0, now), base_deployment_id: null, diff: {}, image: null, commit: "4f2a91c0d1e2",
          actions: { can_decide: false, can_cancel: true, cannot_decide_reason: "self_approval" },
        }
        made.requests.push(request)
        await json(route, request, 201)
        return true
      }
      await json(route, startDeploy(resource), 202)
      return true
    }
    return false
  }
  const allDeployments = [...data.deployments, ...data.stagingDeployments, data.ancient]
  let remediation = { default_enabled: false, included: [] as number[], excluded: [] as number[] }

  await page.route(/\/api\/v1\//, async (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname.replace(/^\/api\/v1/, "")
    const method = route.request().method()
    let m: RegExpExecArray | null
    // Adding a variable is kept for this page, so a new reference draws its edge.
    if (method === "POST" && (m = /^\/resources\/([^/]+)\/variables$/.exec(path))) {
      const body = route.request().postDataJSON() as { name: string; value?: string }
      const value = body.value ?? ""
      ;(data.variables[m[1]!] ??= []).push(...(value.match(/\$\{\{\s*[\w.-]+\s*\}\}/g) ?? []))
      return json(route, { items: [{ id: `v-${body.name}`, name: body.name, value, references: [], secret: false, build: false, runtime: true, owner: { kind: "resource", id: m[1] }, created_at: iso(0, now), updated_at: iso(0, now) }], warnings: [] })
    }
    if (path === `/github/installations/${sampleIds.installation}/vulnerability-remediation`) {
      if (method === "PUT") remediation = route.request().postDataJSON() as typeof remediation
      return json(route, remediation)
    }
    if (method !== "GET" && (await createRoutes(route, method, path))) return
    if (method !== "GET") return json(route, { title: "Sample data only" }, 409)
    if (path === "/auth/session") return json(route, { authenticated: true, two_factor_setup_required: false, csrf_token: "sample", session_id: "s", user: { id: USER, email: "tomasz@larchwood.example", display_name: "Tomasz Wilk", email_verified: true, instance_admin: true } })
    if (path === "/health") return json(route, { status: "ok" })
    if (path === "/orgs") return json(route, { items: [{ id: ORG, name: "Larchwood", slug: "larchwood", is_default: true, created_at: iso(-100 * 86400_000, now), updated_at: iso(-100 * 86400_000, now) }] })
    if (path === `/orgs/${ORG}/projects`) return json(route, { items: [data.project, ...data.others] })
    if (path === `/orgs/${ORG}/attention`) return json(route, { items: options.attention ?? [] })
    if (path === "/me/permissions") {
      let scoped = options.envScopedDelete ? ALL_PERMISSIONS.filter((permission) => permission !== "resource:delete" || url.searchParams.get("environment_id") === ENV.staging) : ALL_PERMISSIONS
      if (create.deployerInProduction && url.searchParams.get("environment_id") === ENV.production) scoped = scoped.filter((permission) => !["resource:create", "deploy:approve", "provider:manage"].includes(permission))
      else if (!create.deployerInProduction && !create.noProviderManage) scoped = [...scoped, "provider:manage"]
      return json(route, { user_id: USER, instance_admin: true, instance_permissions: ["instance:servers", "instance:settings"], permissions: scoped, held_anywhere: ALL_PERMISSIONS })
    }
    if (path === `/orgs/${ORG}/members` || path === `/orgs/${ORG}/roles` || path === `/projects/${PROJECT}/environments`) return json(route, { items: [] })
    if (path === "/servers") return json(route, url.searchParams.get("removed") ? [] : data.servers)
    if (path === "/clusters" || path === "/join-tokens") return json(route, [])
    if (path === `/orgs/${ORG}/deployment-requests`) {
      const resourceId = url.searchParams.get("resource_id")
      const pending = [...(data.deploying ? [] : [data.request]), ...made.requests]
      return json(route, { items: resourceId ? pending.filter((item) => item.resource_id === resourceId) : pending })
    }
    if (path === "/databases/catalogue") return json(route, { engines: ENGINES })
    if (path === `/orgs/${ORG}/github/apps`) return json(route, { items: githubState() === "none" ? [] : [githubApp()] })
    if (path === `/orgs/${ORG}/github/installations`) {
      if (create.installationsErrorOnce && !made.installationsFailed) {
        made.installationsFailed = true
        return json(route, { type: "about:blank", title: "Internal Server Error", status: 500, detail: "GitHub didn’t answer." }, 500)
      }
      if (made.manifests > 0) installationPolls += 1
      return json(route, { items: githubState() === "connected" ? [installation()] : [] })
    }
    if (path === `/github/installations/${sampleIds.installation}/repositories`) {
      if (create.reposErrorOnce && !made.reposFailed) {
        made.reposFailed = true
        return json(route, { type: "about:blank", title: "Internal Server Error", status: 500, detail: "GitHub didn’t answer." }, 500)
      }
      if (create.noRepos) return json(route, { items: [] })
      return json(route, {
        items: REPOS.map(([full, ago, branch], index) => ({ repository_id: 9000 + index, full_name: full, private: index % 3 === 1, default_branch: branch, html_url: `https://github.com/${full}`, archived: false, pushed_at: ago === null ? null : iso(-ago * MIN, now) })),
      })
    }
    if ((m = /^\/databases\/([^/]+)$/.exec(path)) && made.databases.has(m[1]!)) return json(route, made.databases.get(m[1]!))
    if ((m = /^\/resources\/([^/]+)\/git$/.exec(path)) && byId.has(m[1]!)) {
      const source = (byId.get(m[1]!)!.spec as { source?: { type?: string; url?: string; ref?: string } }).source
      if (source?.type !== "git" || !source.url) return json(route, { repository: null, credentials: null, host_key_state: "not_applicable", host_keys: [], hint: null })
      const ssh = !/^https?:/.test(source.url)
      return json(route, { repository: { url: source.url, ref: source.ref ?? "main", transport: ssh ? "ssh" : "https", host: "git.example.com", port: ssh ? 22 : 443 }, credentials: null, host_key_state: ssh ? "not_recorded" : "not_applicable", host_keys: [], hint: ssh ? "Generate a deploy key, then add it to the repository." : null })
    }
    if (path === `/projects/${PROJECT}`) return json(route, { project: data.project, environments: data.environments })
    if (path === `/projects/${PROJECT}/activity`) return json(route, { items: data.activity, next_cursor: null })
    if ((m = /^\/environments\/([^/]+)\/resources$/.exec(path))) {
      if (url.searchParams.get("deleted")) return json(route, { items: options.envScopedDelete && m[1] === ENV.staging ? [data.deletedInStaging] : [] })
      return json(route, { items: data.byEnv[m[1]!] ?? [] })
    }
    if ((m = /^\/environments\/([^/]+)\/freeze-windows$/.exec(path))) return json(route, { items: [], frozen: null })
    if ((m = /^\/resources\/([^/]+)\/variables\/resolved$/.exec(path))) return json(route, { items: [], errors: [] })
    if ((m = /^\/resources\/([^/]+)\/variables$/.exec(path))) return json(route, { items: (data.variables[m[1]!] ?? []).map((reference, index) => ({ id: `v${index}`, name: `VAR_${index}`, references: [reference], secret: false, build: false, runtime: true, value: reference, owner: { kind: "resource", id: m![1] }, created_at: iso(0, now), updated_at: iso(0, now) })) })
    if ((m = /^\/resources\/([^/]+)$/.exec(path)) && byId.has(m[1]!)) return json(route, byId.get(m[1]!))
    if ((m = /^\/resources\/([^/]+)\/deployments$/.exec(path))) {
      const history = m[1] === RES.api ? data.deployments : m[1] === envResourceId(RES.api, ENV.staging) ? data.stagingDeployments : (made.deployments.get(m[1]!) ?? [])
      return json(route, { items: history.slice(0, Number(url.searchParams.get("limit") ?? 25)), next_before: null })
    }
    if ((m = /^\/resources\/([^/]+)\/deploy\/preview$/.exec(path))) return json(route, { changed: false, config_hash: "c0ffee", current_config_hash: "c0ffee", current_deployment_id: (byId.get(m[1]!)?.release as { current?: { deployment_id?: string } | null } | undefined)?.current?.deployment_id ?? null, diff: {} })
    if ((m = /^\/resources\/([^/]+)\/containers$/.exec(path))) return json(route, { reported_at: iso(-8000, now), status: { ...(byId.get(m[1]!)?.status as object | undefined), containers: m[1] === RES.api ? data.containers : [] } })
    if ((m = /^\/resources\/([^/]+)\/log-settings$/.exec(path))) return json(route, { bytes: 18_400_000, lines: 96_412, dropped: 0, effective_max_bytes: 512 * 1024 ** 2, effective_retention_days: 14, settings: {} })
    if ((m = /^\/resources\/([^/]+)\/logs$/.exec(path))) {
      const lines = ["GET /healthz 200 0.4ms", "GET /v1/tenants/acme/invoices 200 12.8ms", "tenant cache hit ratio 0.94", "GET /v1/tenants/umbra/usage 200 9.1ms", "POST /v1/events 202 3.3ms", "slow query: tenants_by_domain 212ms"]
      return json(route, { scan_limited: false, scanned: 60, next_before: null, items: Array.from({ length: 36 }, (_, index) => ({ seq: index + 1, at: iso(-(36 - index) * 5000, now), container: "api-7f9c4-2xk8q", replica: (index % 3) + 1, role: "replica", level: index % 11 === 5 ? "warn" : "info", stream: "stdout", line: lines[index % lines.length], deployment_id: DEP.d1482 })) })
    }
    if ((m = /^\/resources\/([^/]+)\/domains$/.exec(path))) return json(route, { domains: [], ports: [8080], compose: false, routing: null, generated_available: false, generated_unavailable: "no_generated_base", auto_domains: false })
    if (/^\/environments\/[^/]+\/routing$/.test(path)) return json(route, { auto_domains: false, base_available: false })
    if ((m = /^\/resources\/([^/]+)\/(kubernetes|cron-jobs)/.exec(path))) return json(route, m[2] === "kubernetes" ? { kubernetes: false } : { items: [] }, m[2] === "kubernetes" ? 404 : 200)
    if ((m = /^\/deployments\/([^/]+)$/.exec(path))) {
      const deployment = [...allDeployments, ...[...made.deployments.values()].flat()].find((item) => item.id === m![1])
      return deployment ? json(route, { deployment, config: null }) : json(route, { title: "Not found" }, 404)
    }
    if ((m = /^\/deployments\/([^/]+)\/logs$/.exec(path))) {
      const after = Number(url.searchParams.get("after") ?? 0)
      const fresh = [...made.deployments.values()].flat().some((item) => item.id === m![1])
      const lines = fresh ? [] : m[1] === DEP.d1483 ? LOG.slice(0, 30) : LOG
      const items = after > 0 ? [] : lines.map((line, index) => ({ seq: index + 1, at: iso(-72_000 + index * 1500, now), line, stream: "stdout" }))
      return json(route, { items, next_after: items.length ? items.length : after })
    }
    if ((m = /^\/deployments\/([^/]+)\/diff$/.exec(path))) return json(route, { from: DEP.d1482, to: m[1], diff: { image: { before: "ghcr.io/larchwood/api:4.12.1", after: "ghcr.io/larchwood/api:4.12.2" }, variables: [] } })
    if ((m = /^\/deployments\/([^/]+)\/commit-statuses$/.exec(path))) return json(route, { items: [] })
    unmatched.push(path)
    return json(route, { title: "Not in the sample" }, 404)
  })

  // Deploy #1483's events: a snapshot, then the rest of the build log a line at a time. A deploy the create flow
  // started stays queued.
  const sockets: string[] = []
  const open = new Set<WebSocketRoute>()
  await page.routeWebSocket(/\/deployments\/[^/]+\/events/, (ws: WebSocketRoute) => {
    sockets.push(ws.url())
    open.add(ws)
    const fresh = [...made.deployments.values()].flat().find((item) => ws.url().includes(`/deployments/${item.id}/`))
    if (fresh) {
      ws.send(JSON.stringify({ type: "snapshot", deployment: fresh }))
      ws.onClose(() => open.delete(ws))
      return
    }
    ws.send(JSON.stringify({ type: "snapshot", deployment: data.live }))
    let next = 30
    const timer = setInterval(() => {
      if (next >= LOG.length) {
        clearInterval(timer)
        return
      }
      ws.send(JSON.stringify({ type: "logs", lines: [{ seq: next + 1, at: new Date().toISOString(), line: LOG[next], stream: "stdout" }] }))
      next += 1
    }, 400)
    // One onClose: a second registration would replace the first.
    ws.onClose(() => {
      clearInterval(timer)
      open.delete(ws)
    })
  })
  await page.routeWebSocket(/\/resources\/[^/]+\/logs/, () => {})
  return { unmatched, sockets, openSockets: () => [...open].map((ws) => ws.url()), made }
}
