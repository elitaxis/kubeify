// Sample data for the design gallery only. Nothing here comes from or reaches the API.
import type { ActivityDay } from "@/components/ui/activity"
import type { LogLine } from "@/components/ui/log-viewer"
import type { Tone } from "@/components/ui/symbol"

export const SAMPLE_NOTE = "Sample data for design review. Nothing on this page is live."

export interface SampleResource {
  id: string
  ref: string
  name: string
  kind: "App" | "Database" | "Cron job"
  image: string
  tone: Tone
  status: string
  detail?: string
  replicas: string
  server: string
  deployedMinutesAgo: number
  deployedLabel: string
  cpu: number
}

export const environments = [
  { name: "production", tone: "warning" as Tone, summary: "5 resources, 1 degraded", protectedEnv: true },
  { name: "staging", tone: "success" as Tone, summary: "5 resources, all healthy", protectedEnv: false },
  { name: "preview-482", tone: "progress" as Tone, summary: "Deploying from pull request #482", protectedEnv: false },
]

export const resources: SampleResource[] = [
  { id: "api", ref: "app_7f3k2q", name: "api", kind: "App", image: "ghcr.io/larchwood/api:4.12.1", tone: "success", status: "Running", detail: "3 of 3 healthy", replicas: "3 / 3", server: "ams-1, ams-2", deployedMinutesAgo: 42, deployedLabel: "42 min ago", cpu: 38 },
  { id: "web", ref: "app_9cm1zt", name: "web", kind: "App", image: "ghcr.io/larchwood/web:2.8.0", tone: "success", status: "Running", detail: "2 of 2 healthy", replicas: "2 / 2", server: "ams-1", deployedMinutesAgo: 190, deployedLabel: "3 h ago", cpu: 21 },
  { id: "worker", ref: "app_4hd8wn", name: "worker", kind: "App", image: "ghcr.io/larchwood/worker:4.12.1", tone: "warning", status: "Degraded", detail: "1 of 2 healthy", replicas: "1 / 2", server: "ams-2", deployedMinutesAgo: 42, deployedLabel: "42 min ago", cpu: 87 },
  { id: "postgres", ref: "db_2kx9pa", name: "postgres", kind: "Database", image: "postgres:17.2", tone: "success", status: "Running", detail: "primary + 1 replica", replicas: "2 / 2", server: "ams-2", deployedMinutesAgo: 20160, deployedLabel: "14 days ago", cpu: 54 },
  { id: "nightly-report", ref: "cron_8vq3lr", name: "nightly-report", kind: "Cron job", image: "ghcr.io/larchwood/api:4.12.1", tone: "idle", status: "Idle", detail: "next run 02:00 UTC", replicas: "—", server: "ams-1", deployedMinutesAgo: 1440, deployedLabel: "yesterday", cpu: 0 },
]

export interface SampleServer {
  id: string
  name: string
  role: string
  address: string
  tone: Tone
  status: string
  cpu: number
  memory: number
  disk: number
  workloads: number
  updates: number
  os: string
}

export const servers: SampleServer[] = [
  { id: "ams-1", name: "ams-1", role: "Workloads", address: "10.42.0.11", tone: "success", status: "Healthy", cpu: 41, memory: 62, disk: 48, workloads: 9, updates: 0, os: "Debian 13" },
  { id: "ams-2", name: "ams-2", role: "Workloads, database", address: "10.42.0.12", tone: "warning", status: "High memory", cpu: 58, memory: 91, disk: 71, workloads: 7, updates: 3, os: "Debian 13" },
  { id: "fra-build-1", name: "fra-build-1", role: "Builds", address: "10.42.0.21", tone: "idle", status: "Idle", cpu: 3, memory: 18, disk: 34, workloads: 0, updates: 1, os: "Ubuntu 24.04" },
]

export const deployments = Array.from({ length: 240 }, (_, index) => {
  const number = 1482 - index
  const tones: Tone[] = ["success", "success", "success", "danger", "success", "success", "idle"]
  const tone = index === 0 ? "progress" : tones[index % tones.length]!
  const labels: Record<string, string> = { success: "Live then replaced", danger: "Failed", idle: "Cancelled", progress: "Rolling out" }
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

const logTemplates: { level: LogLine["level"]; text: string }[] = [
  { level: "info", text: "#14 [build 4/9] RUN pnpm install --frozen-lockfile" },
  { level: "info", text: "Packages: +812 resolved, reused 806, downloaded 6" },
  { level: "info", text: "#14 DONE 18.4s" },
  { level: "info", text: "#15 [build 5/9] RUN pnpm build" },
  { level: "debug", text: "cache hit: sha256:1f0c9e…a77d layer 3/11" },
  { level: "warn", text: "Browserslist: caniuse-lite is 7 months old" },
  { level: "info", text: "Compiled 214 modules in 9.8s" },
  { level: "info", text: "Pushing registry.internal:5000/larchwood/api:4.12.1" },
  { level: "info", text: "Rolling update: replica 2 of 3 passed readiness on :8080/healthz" },
  { level: "error", text: "readiness probe failed: GET http://10.42.0.12:8080/healthz → 503 (attempt 1 of 5)" },
  { level: "info", text: "readiness probe passed after 2 attempts" },
]

export function sampleLog(count: number, start = Date.UTC(2026, 11, 1, 14, 2, 0)): LogLine[] {
  return Array.from({ length: count }, (_, index) => {
    const template = logTemplates[index % logTemplates.length]!
    return { id: `l${index}`, time: start + index * 173, level: template.level, text: template.text }
  })
}

export const activity: ActivityDay[] = [
  {
    label: "Today",
    entries: [
      { id: "a1", tone: "pending", actor: "mira", action: "asked to deploy api 4.12.1 to production", time: "2026-12-01T14:21:00Z", timeLabel: "14:21" },
      { id: "a2", tone: "warning", actor: "Kubeify", action: "marked worker degraded: 1 of 2 replicas failing readiness", time: "2026-12-01T13:58:00Z", timeLabel: "13:58" },
      { id: "a3", tone: "success", actor: "tomasz", action: "deployed api 4.12.1 to staging", time: "2026-12-01T13:40:00Z", timeLabel: "13:40" },
      { id: "a4", tone: "idle", actor: "ade", action: "changed 2 variables on api in staging", time: "2026-12-01T13:31:00Z", timeLabel: "13:31" },
    ],
  },
  {
    label: "Yesterday",
    entries: [
      { id: "a5", tone: "danger", actor: "lin", action: "deploy of web 2.8.1 to production failed at Build", time: "2026-11-30T18:12:00Z", timeLabel: "18:12" },
      { id: "a6", tone: "success", actor: "Kubeify", action: "restored postgres backup into staging and verified it", time: "2026-11-30T02:14:00Z", timeLabel: "02:14" },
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
