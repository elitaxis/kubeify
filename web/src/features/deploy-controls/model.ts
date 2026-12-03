import type { Route } from "next"
import type { Tone } from "@/components/ui/status"
import { apiFetch, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Deployment, DeploymentRequest, RuntimePolicy, Weekday } from "@/lib/api/types"

export const approvalsHref = "/projects/approvals" as Route

export function requestHref(id: string): Route {
  return `/projects/approvals/${id}` as Route
}

export function environmentSettingsHref(projectId: string, environmentId: string, tab?: "controls" | "previews"): Route {
  return `/projects/${projectId}/environments/${environmentId}${tab === "previews" ? "?tab=previews" : ""}` as Route
}

export function projectPolicyHref(projectId: string): Route {
  return `/projects/${projectId}/policy` as Route
}

export type TriggerOutcome = { kind: "deployment"; deployment: Deployment } | { kind: "request"; request: DeploymentRequest }

// Deploy and rollback answer 202 + a deployment, or 201 + a deployment request in a protected environment.
export async function triggerRelease(path: string, body: Record<string, unknown>): Promise<TriggerOutcome> {
  const result = await apiFetch<Deployment | DeploymentRequest>(path, { method: "POST", body })
  if ("required_approvals" in result && "expires_at" in result) return { kind: "request", request: result }
  return { kind: "deployment", deployment: result as Deployment }
}

export type Refusal =
  | { reason: "frozen"; detail: string; window: { name: string; reason: string }; until: string | null }
  | { reason: "source_not_allowed"; detail: string; source: { kind: string; value: string } | null }
  | { reason: "policy_violation"; detail: string; rule: string | null }
  | { reason: "quota_exceeded"; detail: string; quota: { scope: string; dimension: string; limit: number; used: number; missing_limit: boolean } | null }

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : null
}

// A refusal by one of the environment's deploy controls, with what the server said about it.
export function controlRefusal(error: unknown): Refusal | null {
  if (!(error instanceof ApiError)) return null
  const detail = errorMessage(error)
  const problem = error.problem
  switch (error.reason) {
    case "frozen": {
      const window = record(problem.freeze_window)
      return {
        reason: "frozen",
        detail,
        window: { name: String(window?.name ?? "A freeze window"), reason: String(window?.reason ?? "") },
        until: typeof problem.frozen_until === "string" ? problem.frozen_until : null,
      }
    }
    case "source_not_allowed": {
      const source = record(problem.source)
      return { reason: "source_not_allowed", detail, source: source ? { kind: String(source.kind), value: String(source.value) } : null }
    }
    case "policy_violation":
      return { reason: "policy_violation", detail, rule: typeof problem.rule === "string" ? problem.rule : null }
    case "quota_exceeded": {
      const quota = record(problem.quota)
      return {
        reason: "quota_exceeded",
        detail,
        quota: quota
          ? { scope: String(quota.scope), dimension: String(quota.dimension), limit: Number(quota.limit), used: Number(quota.used), missing_limit: Boolean(quota.missing_limit) }
          : null,
      }
    }
    default:
      return null
  }
}

export const policyRules: readonly { key: keyof RuntimePolicy; label: string; help: string }[] = [
  { key: "block_privileged", label: "Block privileged containers", help: "Workloads can’t set privileged: true." },
  { key: "block_host_network", label: "Block the host network", help: "Workloads can’t share the server’s network namespace." },
  { key: "block_host_path_mounts", label: "Block host path mounts", help: "Workloads can’t mount directories of the server." },
  { key: "block_docker_socket_mounts", label: "Block Docker socket mounts", help: "Checked on its own: allowing host paths never allows the socket." },
  { key: "block_root_user", label: "Require a non-root user", help: "Workloads must set an explicit non-root user. One-click databases are exempt." },
  { key: "require_pinned_digest", label: "Require pinned image digests", help: "Images in the configuration must use @sha256:…. One-click databases are exempt." },
]

export function ruleLabel(rule: string | null | undefined): string {
  return policyRules.find((item) => item.key === rule)?.label ?? rule ?? "A runtime policy rule"
}

export const quotaDimensions = [
  { key: "max_resources", usage: "resources", label: "Resources", unit: "" },
  { key: "max_replicas", usage: "replicas", label: "Replicas", unit: "" },
  { key: "max_cpu_millicores", usage: "cpu_millicores", label: "CPU", unit: "millicores" },
  { key: "max_memory_mb", usage: "memory_mb", label: "Memory", unit: "MiB" },
  { key: "max_storage_mb", usage: "storage_mb", label: "Storage", unit: "MiB" },
] as const

export function dimensionLabel(dimension: string): string {
  return quotaDimensions.find((item) => item.usage === dimension)?.label ?? dimension
}

const requestStates: Record<string, { tone: Tone; label: string }> = {
  pending: { tone: "pending", label: "Waiting for approval" },
  approved: { tone: "progress", label: "Approved, waiting to start" },
  dispatched: { tone: "success", label: "Approved and started" },
  rejected: { tone: "danger", label: "Rejected" },
  expired: { tone: "idle", label: "Expired" },
  superseded: { tone: "idle", label: "Replaced by a newer request" },
  cancelled: { tone: "idle", label: "Cancelled" },
  failed: { tone: "danger", label: "Couldn’t start" },
}

export function requestStatus(request: Pick<DeploymentRequest, "state" | "blocked_code">): { tone: Tone; label: string } {
  if (request.state === "approved" && request.blocked_code === "frozen") return { tone: "warning", label: "Approved — waiting for the freeze to end" }
  if (request.state === "approved" && request.blocked_code === "deployment_in_progress") return { tone: "progress", label: "Approved — waiting for the running deploy" }
  return requestStates[request.state] ?? { tone: "idle", label: request.state }
}

const cannotDecide: Record<string, string> = {
  self_approval: "You requested this deploy, so someone else has to approve it.",
  approval_permission_required: "Your role can’t approve deploys here (deploy:approve).",
  approver_role_required: "Only members with the approver role of this environment can decide.",
  request_not_pending: "This request is no longer waiting for a decision.",
  already_decided: "You already decided on this request.",
  request_expired: "This request expired.",
}

export function cannotDecideText(reason: string | null | undefined): string | undefined {
  return reason ? (cannotDecide[reason] ?? reason) : undefined
}

// Decision errors carry reasons the generic messages don't know.
export function decisionError(error: unknown): string {
  if (error instanceof ApiError && error.reason && cannotDecide[error.reason]) return cannotDecide[error.reason]!
  if (error instanceof ApiError && error.reason === "reason_required") return "Say why you reject it."
  return errorMessage(error)
}

export const weekdays: readonly { value: Weekday; label: string; short: string }[] = [
  { value: "mon", label: "Monday", short: "Mon" },
  { value: "tue", label: "Tuesday", short: "Tue" },
  { value: "wed", label: "Wednesday", short: "Wed" },
  { value: "thu", label: "Thursday", short: "Thu" },
  { value: "fri", label: "Friday", short: "Fri" },
  { value: "sat", label: "Saturday", short: "Sat" },
  { value: "sun", label: "Sunday", short: "Sun" },
]

const whenFormat = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false })
const timeOnly = new Intl.DateTimeFormat("en-GB", { weekday: "short", hour: "2-digit", minute: "2-digit", hour12: false })

// "Fri 6 Dec, 18:00" in the viewer's time zone.
export function formatWhen(value: string | null | undefined): string {
  if (!value) return "—"
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : whenFormat.format(date)
}

// "Fri 18:00 → Mon 08:00" for a window within the coming week.
export function formatRange(start: string | null | undefined, end: string | null | undefined): string {
  if (!start || !end) return "—"
  const a = new Date(start)
  const b = new Date(end)
  if (Number.isNaN(a.getTime()) || Number.isNaN(b.getTime())) return "—"
  const soon = b.getTime() - Date.now() < 6 * 86_400_000
  return soon ? `${timeOnly.format(a)} → ${timeOnly.format(b)}` : `${whenFormat.format(a)} → ${whenFormat.format(b)}`
}

// "in 3 h", "in 12 min", or "expired".
export function timeLeft(until: string, now: number): string {
  const ms = Date.parse(until) - now
  if (Number.isNaN(ms)) return ""
  if (ms <= 0) return "expired"
  const minutes = Math.round(ms / 60_000)
  if (minutes < 60) return `${Math.max(1, minutes)} min left`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return `${hours} h left`
  return `${Math.round(hours / 24)} days left`
}

export function durationLabel(seconds: number): string {
  if (seconds % 86_400 === 0) return `${seconds / 86_400} ${seconds === 86_400 ? "day" : "days"}`
  if (seconds % 3600 === 0) return `${seconds / 3600} ${seconds === 3600 ? "hour" : "hours"}`
  return `${Math.round(seconds / 60)} minutes`
}

export function githubCommitUrl(repository: string, commit: string, webUrl?: string | null): string {
  return `${githubWeb(webUrl)}/${repository}/commit/${commit}`
}

// github.com, or the GitHub Enterprise Server the event came from.
export function githubWeb(webUrl?: string | null): string {
  return (webUrl || "https://github.com").replace(/\/+$/, "")
}
