// Sample data for the design gallery only. Nothing here comes from or reaches the API.
import type { ActivityDay } from "@/components/ui/activity"
import type { LogLine } from "@/components/ui/log-viewer"
import type { Tone } from "@/components/ui/status"
import type { AttentionEntry } from "@/components/shell/attention"
import type { Workspace } from "@/components/shell/workspace"
import { addressOf, linkTo } from "@/lib/links"

export const SAMPLE_NOTE = "Sample data for design review. Nothing on this page is live."

export const mockRoutes = {
  overview: linkTo({ to: "/_gallery/screens/overview" }),
  projects: linkTo({ to: "/_gallery/screens/projects" }),
  project: linkTo({ to: "/_gallery/screens/project" }),
  create: linkTo({ to: "/_gallery/screens/create" }),
  app: linkTo({ to: "/_gallery/screens/app" }),
  deployLog: linkTo({ to: "/_gallery/screens/deploy-log" }),
  servers: linkTo({ to: "/_gallery/screens/servers" }),
  server: linkTo({ to: "/_gallery/screens/server" }),
  signIn: linkTo({ to: "/_gallery/screens/sign-in" }),
  setup: linkTo({ to: "/_gallery/screens/setup" }),
}

export const sampleWorkspace: Workspace = {
  org: "Larchwood",
  orgs: ["Larchwood", "Personal"],
  projects: [
    {
      name: "larchwood",
      link: mockRoutes.project,
      tone: "warning",
      toneLabel: "degraded",
      paths: [mockRoutes.project, mockRoutes.app, mockRoutes.deployLog].map(addressOf),
    },
    { id: "harbor-api", name: "harbor-api", link: mockRoutes.projects, paths: [] },
    { id: "atlas-docs", name: "atlas-docs", link: mockRoutes.projects, paths: [] },
    { id: "billing", name: "billing", link: mockRoutes.projects, tone: "progress", toneLabel: "deploying", paths: [] },
  ],
  serverCount: 3,
  account: { name: "Tomasz Wilk", email: "tomasz@larchwood.example", initials: "TW" },
  attention: sampleAttention(),
}

// What the sample org's sidebar marks and its Overview lists (the shapes GET /orgs/{id}/attention turns into).
function sampleAttention(): AttentionEntry[] {
  const now = Date.now()
  const at = (ago: number) => new Date(now - ago).toISOString()
  return [
    { id: "server_offline:lon-1", kind: "server_offline", section: "/servers", link: linkTo({ to: "/_gallery/screens/server-host" }), tone: "danger", title: "lon-1 is offline", detail: "The server isn’t connected.", at: at(12 * 60_000) },
    { id: "resource_failed:worker", kind: "resource_failed", section: "/projects", link: mockRoutes.app, tone: "danger", title: "worker is failing", detail: "larchwood · production", at: null },
    { id: "backup_failed:redis", kind: "backup_failed", section: "/backups", link: linkTo({ to: "/_gallery/screens/resource-backups-sample" }), tone: "danger", title: "The last backup of redis failed", at: at(5 * 3_600_000) },
    { id: "approvals_waiting", kind: "approvals_waiting", section: "/projects", link: mockRoutes.project, tone: "warning", title: "1 deploy waiting for your approval", at: null },
    { id: "security_updates:fra-1", kind: "security_updates", section: "/servers", link: linkTo({ to: "/_gallery/screens/server-host" }), tone: "warning", title: "2 security updates on fra-1", detail: "9 updates in all", at: at(3_600_000) },
    { id: "backup_partial:postgres", kind: "backup_partial", section: "/backups", link: linkTo({ to: "/_gallery/screens/resource-backups-sample" }), tone: "warning", title: "The last backup of postgres is missing a copy", detail: "Saved to some destinations only.", at: at(2 * 3_600_000) },
    { id: "certificate_expiring:docs", kind: "certificate_expiring", section: "/settings", link: linkTo({ to: "/settings/certificates" }), tone: "warning", title: "The HTTPS certificate for docs.larchwood.example expires soon", at: at(-5 * 86_400_000) },
    { id: "mail_not_configured:instance", kind: "mail_not_configured", section: "/settings", link: linkTo({ to: "/settings/instance/mail" }), tone: "warning", title: "Email isn’t set up", detail: "Invites, sign-up verification and password resets can’t be sent.", at: null },
    { id: "kubeify_update:instance", kind: "kubeify_update", section: "/settings", link: linkTo({ to: "/settings/instance/updates" }), tone: "warning", title: "Kubeify 1.3.0 is available", at: null },
  ]
}

export interface SampleProject {
  name: string
  repo: string
  environments: string
  resources: number
  tone: Tone
  status: string
  lastDeploy: string
  lastDeployMinutes: number
}

export const projects: SampleProject[] = [
  { name: "larchwood", repo: "github.com/larchwood/platform", environments: "production, staging, preview-482", resources: 12, tone: "warning", status: "Production degraded, 1 of 5 resources", lastDeploy: "42 min ago", lastDeployMinutes: 42 },
  { name: "harbor-api", repo: "github.com/larchwood/harbor", environments: "production, staging", resources: 6, tone: "success", status: "All healthy", lastDeploy: "3 h ago", lastDeployMinutes: 180 },
  { name: "atlas-docs", repo: "github.com/larchwood/atlas", environments: "production", resources: 2, tone: "success", status: "All healthy", lastDeploy: "6 d ago", lastDeployMinutes: 8640 },
  { name: "billing", repo: "github.com/larchwood/billing", environments: "production, staging", resources: 4, tone: "progress", status: "Deploying ledger to staging", lastDeploy: "Now", lastDeployMinutes: 0 },
]

export interface SampleResource {
  id: string
  name: string
  kind: "App" | "Database" | "Cron job"
  image: string
  imageMono?: boolean
  tone: Tone
  status: string
  detail?: string
  deployedMinutesAgo: number
  deployedLabel: string
}

export const resources: SampleResource[] = [
  { id: "api", name: "api", kind: "App", image: "ghcr.io/larchwood/api:4.12.1", tone: "success", status: "Running", detail: "3 of 3 healthy", deployedMinutesAgo: 42, deployedLabel: "42 min ago" },
  { id: "web", name: "web", kind: "App", image: "ghcr.io/larchwood/web:2.8.0", tone: "success", status: "Running", detail: "2 of 2 healthy", deployedMinutesAgo: 180, deployedLabel: "3 h ago" },
  { id: "worker", name: "worker", kind: "App", image: "ghcr.io/larchwood/worker:4.12.1", tone: "warning", status: "Degraded", detail: "1 of 2 healthy", deployedMinutesAgo: 42, deployedLabel: "42 min ago" },
  { id: "postgres", name: "postgres", kind: "Database", image: "PostgreSQL 17.2", tone: "success", status: "Running", detail: "main copy + 1 standby", deployedMinutesAgo: 20160, deployedLabel: "14 days ago" },
  { id: "nightly-report", name: "nightly-report", kind: "Cron job", image: "0 2 * * *", imageMono: true, tone: "idle", status: "Idle", detail: "next run 02:00 UTC", deployedMinutesAgo: Number.POSITIVE_INFINITY, deployedLabel: "—" },
]

export interface SampleServer {
  id: string
  name: string
  address: string
  size: string
  tone: Tone
  status: string
  detail?: string
  cpu: number
  memory: number
  disk: number
  docker: string
  workloads: number
  updates: number
}

export const servers: SampleServer[] = [
  { id: "ams-1", name: "ams-1", address: "203.0.113.11", size: "4 vCPU · 8 GB", tone: "success", status: "Healthy", cpu: 31, memory: 58, disk: 41, docker: "29.9.3", workloads: 14, updates: 0 },
  { id: "ams-2", name: "ams-2", address: "203.0.113.12", size: "4 vCPU · 8 GB", tone: "success", status: "Healthy", cpu: 47, memory: 71, disk: 63, docker: "29.9.3", workloads: 11, updates: 0 },
  { id: "fra-1", name: "fra-1", address: "198.51.100.7", size: "2 vCPU · 4 GB", tone: "warning", status: "Warning", detail: "disk 88% full", cpu: 12, memory: 34, disk: 88, docker: "29.9.3", workloads: 4, updates: 2 },
]

export const deployments = Array.from({ length: 240 }, (_, index) => {
  const number = 1482 - index
  const tones: Tone[] = ["success", "success", "success", "danger", "success", "success", "idle"]
  const tone = index === 0 ? "progress" : tones[index % tones.length]!
  const labels: Record<string, string> = { success: "Replaced", danger: "Failed", idle: "Cancelled", progress: "Rolling out" }
  return {
    id: `dpl_${(number * 7919).toString(36)}`,
    number,
    tone,
    status: index === 1 ? "Live" : labels[tone] ?? "Done",
    commit: ((number * 2654435761) >>> 0).toString(16).padStart(8, "0").slice(0, 7),
    message: [
      "Raise worker concurrency to 8",
      "Cache tenant lookups for 30 s",
      "Fix pagination off-by-one in /v2/orders",
      "Bump base image to debian:13.2-slim",
      "Add idempotency key to webhook retries",
      "Drop unused feature flag checkout_v1",
    ][index % 6]!,
    author: ["mira", "tomasz", "ade", "lin"][index % 4]!,
    minutesAgo: 6 + index * 97,
    durationSeconds: 58 + ((index * 37) % 140),
  }
})

// Deploy #1483's build output, as BuildKit prints it.
const buildLog: [string, string, LogLine["level"]?][] = [
  ["14:24:01.204", '#0 building with "kubeify" instance using docker-container driver', "debug"],
  ["14:24:01.219", "#1 [internal] load build definition from Dockerfile"],
  ["14:24:01.221", "#1 transferring dockerfile: 1.42kB done", "debug"],
  ["14:24:01.223", "#1 DONE 0.0s", "debug"],
  ["14:24:01.230", "#2 [internal] load metadata for docker.io/library/rust:1.86-slim"],
  ["14:24:01.231", "#3 [internal] load metadata for gcr.io/distroless/cc-debian12:nonroot"],
  ["14:24:01.842", "#2 DONE 0.6s", "debug"],
  ["14:24:01.917", "#3 DONE 0.7s", "debug"],
  ["14:24:01.920", "#4 [internal] load .dockerignore"],
  ["14:24:01.921", "#4 transferring context: 312B done", "debug"],
  ["14:24:01.922", "#4 DONE 0.0s", "debug"],
  ["14:24:01.930", "#5 [builder 1/9] FROM docker.io/library/rust:1.86-slim@sha256:7b1fd0c3a92e…"],
  ["14:24:01.931", "#5 CACHED", "debug"],
  ["14:24:01.940", "#6 [internal] load build context"],
  ["14:24:02.155", "#6 transferring context: 2.31MB 0.2s done", "debug"],
  ["14:24:02.156", "#6 DONE 0.2s", "debug"],
  ["14:24:02.160", "#7 [builder 2/9] RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev"],
  ["14:24:02.161", "#7 CACHED", "debug"],
  ["14:24:02.162", "#8 [builder 3/9] WORKDIR /app"],
  ["14:24:02.162", "#8 CACHED", "debug"],
  ["14:24:02.163", "#9 [builder 4/9] COPY Cargo.toml Cargo.lock ./"],
  ["14:24:02.163", "#9 CACHED", "debug"],
  ["14:24:02.164", "#10 [builder 5/9] COPY crates/*/Cargo.toml crates/"],
  ["14:24:02.164", "#10 CACHED", "debug"],
  ["14:24:02.165", "#11 [builder 6/9] RUN --mount=type=cache,target=/usr/local/cargo/registry cargo fetch --locked"],
  ["14:24:02.165", "#11 CACHED", "debug"],
  ["14:24:02.170", "#12 [builder 7/9] COPY . ."],
  ["14:24:02.481", "#12 DONE 0.3s", "debug"],
  ["14:24:02.490", "#13 [builder 8/9] RUN --mount=type=cache,target=/app/target cargo build --release --locked -p api"],
  ["14:24:02.902", "#13 0.412    Compiling api-core v4.12.2 (/app/crates/core)"],
  ["14:24:21.392", "#13 18.902   Compiling api-tenancy v4.12.2 (/app/crates/tenancy)"],
  ["14:24:33.567", "#13 31.077 warning: unused import: `std::time::Instant`", "warn"],
  ["14:24:33.567", "#13 31.077  --> crates/tenancy/src/cache.rs:4:5", "warn"],
  ["14:24:33.568", "#13 31.078   |", "warn"],
  ["14:24:33.568", "#13 31.078 4 | use std::time::Instant;", "warn"],
  ["14:24:33.568", "#13 31.078   |     ^^^^^^^^^^^^^^^^^^", "warn"],
  ["14:24:33.569", "#13 31.079 warning: `api-tenancy` (lib) generated 1 warning", "warn"],
  ["14:24:46.705", "#13 44.215   Compiling api-http v4.12.2 (/app/crates/http)"],
  ["14:25:01.120", "#13 58.630   Compiling api v4.12.2 (/app/crates/api)"],
  ["14:25:12.388", "#13 69.898   Linking api (release, lto=thin)", "debug"],
  ["14:25:13.044", "#13 70.554 "],
]

function at(time: string) {
  const [h, m, rest] = time.split(":")
  const [s, ms] = (rest ?? "0.0").split(".")
  return Date.UTC(2026, 11, 1, Number(h), Number(m), Number(s), Number(ms))
}

export const deployLog: LogLine[] = buildLog.map(([time, text, level = "info"], index) => ({ id: `b${index}`, time: at(time), level, text }))

const runtimeTemplates: { level: LogLine["level"]; text: string }[] = [
  { level: "info", text: "GET /v2/orders?page=3 200 41ms tenant=acme" },
  { level: "info", text: "POST /v2/webhooks/stripe 202 12ms" },
  { level: "debug", text: "tenant cache hit acme (ttl 30 s)" },
  { level: "info", text: "GET /healthz 200 1ms" },
  { level: "warn", text: "slow query 812ms: SELECT * FROM invoices WHERE tenant_id = $1" },
  { level: "info", text: "GET /v2/customers/cus_19ab 200 18ms tenant=harbor" },
  { level: "error", text: "readiness probe failed: GET http://10.42.0.12:8080/healthz → 503 (attempt 1 of 5)" },
  { level: "info", text: "readiness probe passed after 2 attempts" },
]

export function sampleLog(count: number, start = Date.UTC(2026, 11, 1, 14, 2, 0)): LogLine[] {
  return Array.from({ length: count }, (_, index) => {
    const template = runtimeTemplates[index % runtimeTemplates.length]!
    return { id: `l${index}`, time: start + index * 173, level: template.level, text: template.text }
  })
}

export const activity: ActivityDay[] = [
  {
    label: "Today",
    entries: [
      { id: "a1", tone: "pending", actor: "mira", action: <>requested a deploy of <b>api 4.12.1</b> to production</>, time: "2026-12-01T14:21:00Z", timeLabel: "14:21" },
      { id: "a2", tone: "warning", actor: "worker", action: "marked degraded", detail: "1 of 2 copies failing health check", time: "2026-12-01T13:58:00Z", timeLabel: "13:58" },
      { id: "a3", tone: "success", actor: "tomasz", action: <>deployed <b>api 4.12.1</b> to staging</>, time: "2026-12-01T13:40:00Z", timeLabel: "13:40" },
      { id: "a4", actor: "ade", action: <>changed 2 variables on <b>api</b> in staging</>, time: "2026-12-01T13:31:00Z", timeLabel: "13:31" },
    ],
  },
  {
    label: "Yesterday",
    entries: [
      { id: "a5", tone: "danger", actor: "lin’s", action: <>deploy of <b>web 2.8.1</b> to production failed</>, time: "2026-11-30T18:12:00Z", timeLabel: "18:12" },
      { id: "a6", tone: "success", actor: "postgres", action: "backup restored into staging and verified", time: "2026-11-30T02:14:00Z", timeLabel: "02:14" },
    ],
  },
]

export const envBefore = `PORT=8080
LOG_LEVEL=info
DATABASE_POOL_SIZE=10
WORKER_CONCURRENCY=4
FEATURE_CHECKOUT_V1=true
SENTRY_ENVIRONMENT=production`

export const envAfter = `PORT=8080
LOG_LEVEL=info
DATABASE_POOL_SIZE=20
WORKER_CONCURRENCY=8
SENTRY_ENVIRONMENT=production
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel.internal:4318`

export const references = [
  { value: "postgres.DATABASE_URL", label: "postgres.DATABASE_URL" },
  { value: "postgres.PGHOST", label: "postgres.PGHOST" },
  { value: "web.PUBLIC_URL", label: "web.PUBLIC_URL" },
  { value: "shared.SENTRY_DSN", label: "shared.SENTRY_DSN" },
]

export const pendingChanges = [
  { key: "WORKER_CONCURRENCY", from: "4", to: "8" },
  { key: "DATABASE_POOL_SIZE", from: "10", to: "20" },
]
