import type { Route } from "next"
import type { DeployStage } from "@/components/ui/deploy-stages"
import type { LogLine } from "@/components/ui/log-viewer"
import type { Tone } from "@/components/ui/status"
import type {
  ContainerView,
  Server,
  Deployment,
  DeploymentLogLine,
  DeploymentState,
  Resource,
  ResourceKind,
  ResourceLogLine,
  ResourceSource,
  ResourceSpec,
  RolloutProgress,
  StageView,
} from "@/lib/api/types"

// Secrets under 4 bytes are accepted but too short to be masked in logs; the API says so in its warnings.
export const isShortSecretWarning = (warning: string) =>
  warning.includes("too short to be masked") || /^Kubeify can’t hide \S+ in logs\. Use a secret with at least \d+ bytes\.$/.test(warning)

export const kindLabel: Record<ResourceKind, string> = {
  app: "App",
  database: "Database",
  service: "Background service",
  cron: "Scheduled job",
  volume: "Storage",
}

export function resourceHref(id: string, tab?: string): Route {
  return (tab ? `/resources/${id}/${tab}` : `/resources/${id}`) as Route
}

export function deploymentHref(resourceId: string, deploymentId: string): Route {
  return `/resources/${resourceId}/deployments/${deploymentId}` as Route
}

const stateTones: Record<string, Tone> = { running: "success", degraded: "warning", failed: "danger", stopped: "idle" }

// Status dot and sentence for a resource, from the agent's last report.
export function resourceStatus(resource: Pick<Resource, "status" | "current_deployment_id" | "desired_state" | "kind">): { tone: Tone; label: string } {
  if (resource.kind === "volume") return { tone: "idle", label: "Storage" }
  const status = resource.status
  if (status) return { tone: stateTones[status.state] ?? "idle", label: status.summary }
  if (!resource.current_deployment_id) return { tone: "idle", label: "Not deployed yet" }
  if (resource.desired_state === "stopped") return { tone: "idle", label: "Stopped" }
  return { tone: "pending", label: "Waiting for a status report" }
}

export const IN_FLIGHT: readonly DeploymentState[] = ["queued", "building", "pushing", "deploying"]

export function inFlight(state: DeploymentState): boolean {
  return IN_FLIGHT.includes(state)
}

const deploymentStateLabel: Record<DeploymentState, string> = {
  queued: "Waiting",
  building: "Building",
  pushing: "Uploading",
  deploying: "Starting",
  succeeded: "Succeeded",
  failed: "Failed",
  cancelled: "Cancelled",
}

export function deploymentStatus(deployment: Pick<Deployment, "state">): { tone: Tone; label: string } {
  const tone: Tone =
    deployment.state === "succeeded" ? "success" : deployment.state === "failed" ? "danger" : deployment.state === "cancelled" ? "idle" : "progress"
  return { tone, label: deploymentStateLabel[deployment.state] }
}

// Why a deploy failed, in a sentence, from the code the API sends. Codes it doesn't know fall back to the API's text.
const failureText: Record<string, string> = {
  agent_unavailable: "The server isn’t connected to Kubeify.",
  agent_disconnected: "The server lost its connection to Kubeify during the deploy.",
  agent_outdated: "The Kubeify agent on the server is out of date. Update it and deploy again.",
  health_check_failed: "The new version didn’t pass its health check.",
  unhealthy: "The new version didn’t become healthy.",
  pre_deploy_failed: "The command that runs before a deploy failed.",
  post_deploy_failed: "The command that runs after a deploy failed.",
  build_failed: "The build failed. The deploy log has the details.",
  build_queue_timeout: "No build server became free in time.",
  no_builder_for_platform: "No server can build for the platform you chose.",
  host_port_in_use: "A port the app opens on the server is already in use.",
  registry_unavailable: "The image registry couldn’t be reached.",
  source_failed: "Kubeify couldn’t fetch the source.",
  integrity_failed: "The image didn’t match its exact version (digest).",
  build_context_outside: "The folder to build from is outside the repository.",
  rollback_incomplete: "The rollback didn’t finish.",
  policy_changed: "The safety rules changed while it was waiting.",
  window_closed: "A deploy freeze or deploy window blocks deploys right now.",
  mesh_apply_failed: "Kubeify couldn’t update the private network on the server.",
  timeout: "It took too long and was stopped.",
  timed_out: "It took too long and was stopped.",
  busy: "The server was busy.",
}

export function failureSentence(code: string | null | undefined): string | undefined {
  return code ? failureText[code] : undefined
}

export const triggerPast: Record<string, string> = {
  deploy: "Deployed",
  redeploy: "Redeployed",
  rollback: "Rolled back",
  restart: "Restarted",
  stop: "Stopped",
  start: "Started",
  scale: "Scaled",
  // `kubeify build` without --deploy (n88): nothing rolled out.
  build: "Built",
}

// The roll-out stage's rollout report (strategy, phase, replica counts), when the deploy has one.
export function rolloutOf(deployment: Pick<Deployment, "stages">): RolloutProgress | null {
  return deployment.stages.find((stage) => stage.stage === "roll_out")?.rollout ?? null
}

// "Image update" for a deploy an image update started (its trigger is still a deploy).
export function deployLabel(deployment: Pick<Deployment, "trigger" | "origin">): string {
  if (deployment.origin?.kind === "image_update") return "Image update"
  return triggerLabel[deployment.trigger] ?? deployment.trigger
}

export function deployPast(deployment: Pick<Deployment, "trigger" | "origin">): string {
  if (deployment.origin?.kind === "image_update") return "Updated"
  return triggerPast[deployment.trigger] ?? deployment.trigger
}

export const triggerLabel: Record<string, string> = {
  deploy: "Deploy",
  redeploy: "Redeploy",
  rollback: "Rollback",
  restart: "Restart",
  stop: "Stop",
  start: "Start",
  scale: "Scale",
  build: "Build only",
}

const stageNames: Record<string, string> = { queued: "Waiting", build: "Build", push: "Upload", roll_out: "Start", healthy: "Healthy" }

function seconds(from: string | null | undefined, to: string | null | undefined, now: number): number | null {
  if (!from) return null
  const start = Date.parse(from)
  const end = to ? Date.parse(to) : now
  if (Number.isNaN(start) || Number.isNaN(end)) return null
  return Math.max(0, Math.round((end - start) / 1000))
}

export function clock(total: number): string {
  const minutes = Math.floor(total / 60)
  const rest = total % 60
  return `${minutes}:${String(rest).padStart(2, "0")}`
}

export function formatDuration(total: number | null | undefined): string {
  if (total === null || total === undefined) return "—"
  // Durations are whole seconds; a scale or restart that finished inside one reads as such, not "0s".
  if (total < 1) return "<1s"
  if (total < 60) return `${total}s`
  const hours = Math.floor(total / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  const rest = total % 60
  return hours > 0 ? `${hours}h ${minutes}m` : `${minutes}m ${rest}s`
}

// The deploy's stages with real timings; skipped stages (rollbacks reuse the image) say so.
export function deployStages(stages: readonly StageView[], now = Date.now()): DeployStage[] {
  return stages.map((stage) => {
    const tone: DeployStage["tone"] =
      stage.state === "succeeded" ? "success" : stage.state === "running" ? "progress" : stage.state === "failed" ? "danger" : "idle"
    const elapsed = seconds(stage.started_at, stage.state === "running" ? null : stage.finished_at, now)
    const skipped = stage.state === "skipped"
    const duration = skipped ? "Skipped" : elapsed === null ? undefined : clock(elapsed)
    return { name: stageNames[stage.stage] ?? stage.stage, tone, duration, skipped }
  })
}

export function deploymentDuration(deployment: Deployment, now = Date.now()): number | null {
  if (deployment.duration_seconds !== null && deployment.duration_seconds !== undefined) return deployment.duration_seconds
  return seconds(deployment.started_at ?? deployment.created_at, deployment.finished_at, now)
}

export function shortDigest(reference: string | null | undefined): string | null {
  if (!reference) return null
  const at = reference.indexOf("@sha256:")
  if (at === -1) return reference
  return `${reference.slice(0, at)}@${reference.slice(at + 8, at + 20)}`
}

export function shortCommit(commit: string | null | undefined): string | null {
  return commit ? commit.slice(0, 7) : null
}

export function repositoryOf(source: ResourceSource | null | undefined): { url: string; ref: string } | null {
  if (!source) return null
  if (source.type === "git") return { url: source.url, ref: source.ref ?? "main" }
  if (source.type === "dockerfile" || source.type === "compose") {
    const repo = source.repository
    if (repo && repo.type === "git") return { url: repo.url, ref: repo.ref ?? "main" }
  }
  return null
}

// One line describing where the resource comes from: an image, a repository, or a compose file.
export function sourceSummary(spec: ResourceSpec): string {
  const source = spec.source
  if (!source) return "No source"
  if (source.type === "image") return source.image
  if ((source.type === "dockerfile" || source.type === "compose") && source.repository?.type === "github") {
    const github = `github.com/${source.repository.repository}#${source.repository.ref ?? "main"}`
    return source.type === "compose" ? `Compose · ${github}` : github
  }
  const repo = repositoryOf(source)
  if (source.type === "compose") return repo ? `Compose · ${repo.url}` : "Compose file"
  return repo ? `${repo.url}#${repo.ref}` : "Dockerfile"
}

// What a deploy was built with: the builder the build server reported (Railpack or the Dockerfile), else its source
// type (a repository build reads "Git" until its build has run).
export function deployBuildLabel(deployment: Pick<Deployment, "source_type" | "builder">): string {
  if (deployment.builder === "railpack") return "Automatic (Railpack)"
  if (deployment.builder === "dockerfile") return "Dockerfile"
  return sourceTypeLabel(deployment.source_type)
}

export function sourceTypeLabel(type: string | null | undefined): string {
  switch (type) {
    case "image":
      return "Image"
    // Built from a repository, before the build has said with what.
    case "dockerfile":
    case "git":
      return "Git repository"
    case "compose":
      return "Compose file"
    default:
      return "—"
  }
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "—"
  if (bytes < 1024) return `${bytes} B`
  const units = ["KB", "MB", "GB", "TB"]
  let value = bytes / 1024
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`
}

export function containerTone(container: Pick<ContainerView, "state" | "health">): Tone {
  if (container.state === "running") return container.health === "unhealthy" ? "danger" : container.health === "starting" ? "progress" : "success"
  if (container.state === "restarting") return "warning"
  if (container.state === "exited" || container.state === "dead") return "idle"
  return "pending"
}

export function containerLabel(container: Pick<ContainerView, "state" | "health">): string {
  const state = container.state.charAt(0).toUpperCase() + container.state.slice(1)
  if (container.state === "running" && container.health !== "none") return `${state}, ${container.health}`
  return state
}

const logLevel = (level: string): LogLine["level"] => (level === "error" || level === "warn" || level === "debug" ? level : "info")

export function resourceLogLine(line: ResourceLogLine, showReplica: boolean): LogLine {
  return {
    id: `r${line.seq}`,
    time: Date.parse(line.at),
    level: logLevel(line.level),
    text: showReplica ? `[${line.role === "replica" ? `#${line.replica}` : line.role}] ${line.line}` : line.line,
  }
}

export function deploymentLogLine(line: DeploymentLogLine): LogLine {
  const lower = line.line.toLowerCase()
  const level: LogLine["level"] = /\b(error|failed|fatal)\b/.test(lower) ? "error" : /\bwarn(ing)?\b/.test(lower) ? "warn" : "info"
  return { id: `d${line.seq}`, time: Date.parse(line.at), level, text: line.line }
}

// "Restart", "Stop" and "Start" are recorded as deployments too; only real releases can be rolled back to,
// and only while their images are kept (the server reports it: outside keep_images they are removed).
export function canRollBackTo(deployment: Deployment): boolean {
  return (
    deployment.state === "succeeded" &&
    !deployment.current &&
    deployment.rollback_available &&
    ["deploy", "redeploy", "rollback"].includes(deployment.trigger)
  )
}

// A typed command as its words, like a shell reads it: quotes group ("a b", --name="a b") and a backslash keeps a quote,
// a space or a backslash as it is. Any other backslash is only a character (\\d+). An open quote runs to the end.
export function splitCommand(text: string): string[] {
  const out: string[] = []
  let word: string | null = null
  let quote: string | null = null
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at]!
    const next = text[at + 1]
    if (char === "\\" && quote !== "'" && next !== undefined && (next === '"' || next === "\\" || (!quote && /[\s']/.test(next)))) {
      word = (word ?? "") + next
      at += 1
    } else if (quote) {
      if (char === quote) quote = null
      else word += char
    } else if (char === '"' || char === "'") {
      quote = char
      word ??= ""
    } else if (/\s/.test(char)) {
      if (word !== null) out.push(word)
      word = null
    } else word = (word ?? "") + char
  }
  if (word !== null) out.push(word)
  return out
}

export function joinCommand(parts: readonly string[] | null | undefined): string {
  return (parts ?? []).map((part) => (/[\s"'\\]/.test(part) || part === "" ? `"${part.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"` : part)).join(" ")
}

// Live container data is asked from the server's agent; without a connection the request only times out.
export function agentConnected(server: Pick<Server, "connected_since" | "removed_at"> | undefined): boolean {
  return Boolean(server && server.connected_since && !server.removed_at)
}

export const AGENT_OFFLINE = "The server isn’t connected to Kubeify, so live details can’t be read right now."
