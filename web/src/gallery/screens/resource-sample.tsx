import { useMemo, useState } from "react"
import { LogViewer } from "@/components/ui/log-viewer"
import { SkeletonLines } from "@/components/ui/skeleton"
import { RecordingPlayer } from "@/features/operations/terminal-session"
import { DeploymentTable, DeploymentView } from "@/features/resources/deployments-tab"
import { OverviewView } from "@/features/resources/overview-tab"
import { ResourceFrame, ResourceProvider, type ResourceContextValue } from "@/features/resources/resource-screen"
import type { ContainerView, Deployment, Environment, Project, Resource, Server, StageView } from "@/lib/api/types"
import type { Permissions } from "@/lib/workspace"
import { useNow } from "@/lib/clock"
import { linkTo } from "@/lib/links"
import { deployLog, sampleLog } from "../fixtures"
import { SampleTag } from "../sample-tag"

// Sample times are relative to when the page is viewed, so "42 min ago" stays true.
let T0 = Date.UTC(2026, 11, 2, 13, 0, 0)
const iso = (offsetSeconds: number) => new Date(T0 + offsetSeconds * 1000).toISOString()
const ORG = "0193b3f2-0000-7000-8000-000000000001"
const PROJECT = "0193b3f2-0000-7000-8000-000000000002"
const ENV = "0193b3f2-0000-7000-8000-000000000003"
const RES = "0193b3f2-0000-7000-8000-000000000004"
const SERVER = "0193b3f2-0000-7000-8000-000000000005"

const allPermissions = new Set([
  "resource:read",
  "resource:update",
  "resource:operate",
  "resource:delete",
  "deploy:create",
  "deploy:rollback",
  "deploy:cancel",
  "log:read",
  "terminal:open",
  "env:read",
  "env:write",
  "env:read_secret",
  "volume:read",
])
const permissions: Permissions = { can: (permission) => allPermissions.has(permission), loading: false, data: undefined }

const project = { id: PROJECT, org_id: ORG, name: "larchwood", slug: "larchwood", description: "", created_at: iso(-90 * 86400), updated_at: iso(-86400) } as unknown as Project
const environment = { id: ENV, project_id: PROJECT, name: "production", slug: "production", protected: true, created_at: iso(-90 * 86400), updated_at: iso(-86400) } as unknown as Environment
const server = { id: SERVER, name: "ams-1", status: "online", labels: {} } as unknown as Server

function buildSample(now: number) {
  T0 = now
function stages(finishedAt: number, build: boolean): StageView[] {
  const plan: [string, number][] = [
    ["queued", 2],
    ["build", build ? 108 : 0],
    ["push", build ? 21 : 0],
    ["roll_out", 72],
    ["healthy", 30],
  ]
  let at = finishedAt - plan.reduce((sum, [, seconds]) => sum + seconds, 0)
  return plan.map(([stage, seconds]) => {
    const started = at
    at += seconds
    const rollout =
      stage === "roll_out" ? { strategy: "rolling", phase: "healthy", detail: "3 copies serving", old_total: 3, old_serving: 0, new_total: 3, new_healthy: 3 } : undefined
    return { stage, state: seconds === 0 ? "skipped" : "succeeded", started_at: iso(started), finished_at: iso(at), message: "", ...(rollout ? { rollout } : {}) }
  })
}

function deployment(number: number, minutesAgo: number, patch: Partial<Deployment> = {}): Deployment {
  const finished = -minutesAgo * 60
  return {
    id: `0193b3f2-0000-7000-8000-${String(number).padStart(12, "0")}`,
    number,
    resource_id: RES,
    environment_id: ENV,
    server_id: SERVER,
    release_id: RES,
    state: "succeeded",
    trigger: "deploy",
    current: false,
    kept_previous: false,
    built_images: [],
    config_hash: "c0ffee",
    commit: "9c1e4b2d71a04f3b8c2e",
    source_type: "dockerfile",
    image: "registry.mesh:8447/larchwood/api:4.12.1",
    image_digest: "registry.mesh:8447/larchwood/api@sha256:5be1c3a9d2f04e7b9a1c",
    requested_label: "tomasz@larchwood.example",
    created_at: iso(finished - 233),
    started_at: iso(finished - 233),
    finished_at: iso(finished),
    duration_seconds: 233,
    replicas: 3,
    stages: stages(finished, true),
    ...patch,
  } as Deployment
}

  const history: Deployment[] = [
  deployment(1483, 0, {
    state: "building",
    current: false,
    commit: "e71d0c3aa9",
    requested_label: "mira@larchwood.example",
    finished_at: null,
    duration_seconds: null,
    created_at: iso(-72),
    started_at: iso(-72),
    stages: [
      { stage: "queued", state: "succeeded", started_at: iso(-76), finished_at: iso(-72), message: "" },
      { stage: "build", state: "running", started_at: iso(-72), finished_at: null, message: "build: [6/9] RUN pnpm build" },
      { stage: "push", state: "pending", message: "" },
      { stage: "roll_out", state: "pending", message: "" },
      { stage: "healthy", state: "pending", message: "" },
    ],
  }),
  deployment(1482, 42, { current: true }),
  deployment(1481, 60 * 26, { requested_label: "ade@larchwood.example", commit: "4f8e2a1b9c" }),
  deployment(1480, 60 * 49, { state: "failed", error_code: "health_check_failed", error_message: "Health check failed on 2 of 3 new copies", kept_previous: true, commit: "77ab0c3d12" }),
  deployment(1479, 60 * 50, { trigger: "rollback", source_type: "dockerfile", source_deployment_id: "x", stages: stages(-60 * 50 * 60, false), duration_seconds: 104 }),
]

  const resource = {
  id: RES,
  org_id: ORG,
  project_id: PROJECT,
  environment_id: ENV,
  name: "api",
  slug: "api",
  kind: "app",
  description: "",
  desired_state: "running",
  current_deployment_id: history[1]!.id,
  server_id: SERVER,
  placement: {},
  ports: [{ container_port: 8080, host_port: 20412, protocol: "tcp" }],
  files: [],
  status: { state: "running", summary: "Running, 3 of 3 healthy", desired: 3, healthy: 3, running: 3, containers: [] },
  status_at: iso(-20),
  created_at: iso(-90 * 86400),
  updated_at: iso(-3600),
  spec: {
    source: { type: "dockerfile", repository: { type: "git", url: "git@git.larchwood.example:platform/api.git", ref: "main" }, dockerfile: "Dockerfile", context: "." },
    ports: [{ container_port: 8080, protocol: "tcp", publish: { host_port: null } }],
    replicas: 3,
    limits: { cpu_millicores: 500, memory_mb: 512 },
    health_check: { probe: { type: "http", port: 8080, path: "/healthz" }, interval_seconds: 10 },
  },
} as unknown as Resource

  const containers: ContainerView[] = ["2xk8q", "9wmtn", "r4j1d"].map((suffix, index) => ({
  id: `c${index}`,
  name: `api-${suffix}`,
  replica: index,
  state: "running",
  health: "healthy",
  restart_count: index === 2 ? 1 : 0,
  cpu_percent: [14.2, 11.8, 12.1][index]!,
  memory_bytes: [312, 298, 305][index]! * 1024 ** 2,
  memory_limit_bytes: 512 * 1024 ** 2,
  image: "registry.mesh:8447/larchwood/api@sha256:5be1c3a9",
  deployment_id: history[1]!.id,
  exit_code: 0,
  started_at: iso(-42 * 60),
}))

  return { history, resource, containers }
}

const cast = [
  JSON.stringify({ version: 2, width: 100, height: 24 }),
  ...[
    [0.1, "\u001b[2mapi-2xk8q\u001b[0m:/app$ "],
    [0.9, "ls\r\n"],
    [1.0, "dist  node_modules  package.json  migrations\r\n"],
    [1.2, "\u001b[2mapi-2xk8q\u001b[0m:/app$ "],
    [2.1, "node -e 'console.log(process.env.NODE_ENV)'\r\n"],
    [2.4, "production\r\n"],
    [2.5, "\u001b[2mapi-2xk8q\u001b[0m:/app$ "],
    [3.4, "df -h /data\r\n"],
    [3.6, "Filesystem      Size  Used Avail Use% Mounted on\r\n/dev/sdb1        40G   11G   27G  29% /data\r\n"],
    [3.7, "\u001b[2mapi-2xk8q\u001b[0m:/app$ "],
  ].map(([at, data]) => JSON.stringify([at, "o", data])),
].join("\n")

export function useResourceSample() {
  const now = useNow(60_000)
  return useMemo(() => {
    if (!now) return null
    const sample = buildSample(now)
    const value: ResourceContextValue = {
      resource: sample.resource,
      project,
      environment,
      perms: permissions,
      servers: [server],
      deployments: sample.history,
      preview: { changed: false, config_hash: "c0ffee", diff: {} },
      reload: async () => {},
    }
    return { ...sample, value }
  }, [now])
}

export function ResourceSample() {
  const sample = useResourceSample()
  const [tab, setTab] = useState("overview")
  const logs = useMemo(() => sampleLog(400), [])
  if (!sample) return <SkeletonLines lines={6} label="Loading sample…" />
  const { value, history, containers } = sample
  return (
    <ResourceFrame value={value} tab={tab} onTabChange={setTab} topbarEnd={<SampleTag />}>
      {(current) =>
        current !== tab ? null : current === "overview" ? (
          <OverviewView containers={containers} reportedAt={iso(-20)} />
        ) : current === "deployments" ? (
          <DeploymentTable rows={history} />
        ) : current === "logs" ? (
          <LogViewer label="Logs of api" lines={logs} height="clamp(20rem, 62vh, 48rem)" live status="Following live · times in UTC" fileName="api-logs" />
        ) : current === "terminal" ? (
          <RecordingPlayer cast={cast} target={["api", "production", "ams-1", "api-2xk8q"]} height="22rem" />
        ) : (
          <p>This tab is shown on a real resource.</p>
        )
      }
    </ResourceFrame>
  )
}

export function DeploymentSample() {
  const sample = useResourceSample()
  if (!sample) return <SkeletonLines lines={6} label="Loading sample…" />
  const { value, history } = sample
  const active = history[0]!
  return (
    <ResourceProvider value={value}>
      <DeploymentView
        deployment={active}
        trail={[
          { label: "Projects", link: linkTo({ to: "/_gallery" }) },
          { label: "larchwood", link: linkTo({ to: "/_gallery" }) },
          { label: "production", link: linkTo({ to: "/_gallery" }), locked: true },
          { label: "api", link: linkTo({ to: "/_gallery/screens/resource-sample" }) },
          { label: "Deployments", link: linkTo({ to: "/_gallery/screens/resource-sample" }) },
        ]}
        lines={deployLog}
        logsAllowed
        streaming
        progress="build: [6/9] RUN pnpm build"
        topbarEnd={<SampleTag />}
        sampleDiff={{
          to: active.id,
          from: history[1]!.id,
          diff: {
            commit: { before: "9c1e4b2d71", after: "e71d0c3aa9" },
            spec: { replicas: { before: 2, after: 3 }, health_check: { before: { probe: { type: "http", port: 8080, path: "/" } }, after: { probe: { type: "http", port: 8080, path: "/healthz" }, interval_seconds: 10 } } },
            variables: [
              { name: "WORKER_CONCURRENCY", change: "changed", secret: false, before: "4", after: "8" },
              { name: "STRIPE_KEY", change: "changed", secret: true, before: null, after: null },
            ],
          },
        }}
      />
    </ResourceProvider>
  )
}
