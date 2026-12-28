import type { Tone } from "@/components/ui/status"
import { apiFetch, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Deployment, DeploymentRequest, RuntimePolicy, Weekday } from "@/lib/api/types"
import { linkTo, type AppLink } from "@/lib/links"
import { formatQuota, quotaDimensions } from "./quota-units"

export const approvalsLink = linkTo({ to: "/projects/approvals" })

export function requestLink(id: string): AppLink {
  return linkTo({ to: "/projects/approvals/$requestId", params: { requestId: id } })
}

export function environmentSettingsLink(projectId: string, environmentId: string, tab?: "controls" | "previews"): AppLink {
  return linkTo({ to: "/projects/$projectId/environments/$environmentId", params: { projectId, environmentId }, search: { tab: tab === "previews" ? tab : undefined } })
}

export function projectPolicyLink(projectId: string): AppLink {
  return linkTo({ to: "/projects/$projectId/policy", params: { projectId } })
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
        window: { name: String(window?.name ?? "A deploy freeze"), reason: String(window?.reason ?? "") },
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
  { key: "block_privileged", label: "Block full control of the server (privileged)", help: "An app with full control could take over the whole server." },
  { key: "block_host_network", label: "Block using the server’s network directly (host network)", help: "Such an app could reach everything on the server’s network." },
  { key: "block_host_path_mounts", label: "Block reading and writing server folders (host path)", help: "Such an app could read or change files that belong to the server or other apps." },
  { key: "block_docker_socket_mounts", label: "Block controlling Docker on the server (Docker socket)", help: "Control of Docker is control of the server. Allowing server folders doesn’t allow this." },
  { key: "block_root_user", label: "Require a non-root user", help: "Apps must run as an ordinary user, which limits the damage if one is compromised. One-click databases are exempt." },
  { key: "require_pinned_digest", label: "Require exact image versions (digest)", help: "Images must name an exact version, so a changed image never starts by surprise. One-click databases are exempt." },
]

export function ruleLabel(rule: string | null | undefined): string {
  return policyRules.find((item) => item.key === rule)?.label ?? rule ?? "A safety rule"
}

export { formatQuota, fromField, inGigabytes, quotaDimensions, toField, type QuotaKind } from "./quota-units"

export function dimensionLabel(dimension: string): string {
  return quotaDimensions.find((item) => item.usage === dimension)?.label ?? dimension
}

// One quota dimension as people say it in a sentence: "CPU", "memory", "copies".
export function dimensionWord(dimension: string): string {
  const label = dimensionLabel(dimension)
  return label === "CPU" ? label : label.toLowerCase()
}

// An amount of a dimension, from the API's value: "0.5 cores", "1.5 GB".
export function formatDimension(dimension: string, api: number): string {
  const found = quotaDimensions.find((item) => item.usage === dimension)
  return found ? formatQuota(found.kind, api, found.noun) : String(api)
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
  if (request.state === "approved" && request.blocked_code === "frozen") return { tone: "warning", label: "Approved, waiting for the freeze to end" }
  if (request.state === "approved" && request.blocked_code === "deployment_in_progress") return { tone: "progress", label: "Approved, waiting for the running deploy" }
  return requestStates[request.state] ?? { tone: "idle", label: request.state }
}

const cannotDecide: Record<string, string> = {
  self_approval: "You requested this deploy, so someone else has to approve it.",
  approval_permission_required: "Your role can’t approve deploys here.",
  approver_role_required: "Only people with this environment’s approver role can decide.",
  request_not_pending: "This request isn’t waiting for a decision any more.",
  already_decided: "You already decided on this request.",
  request_expired: "This request expired.",
}

export function cannotDecideText(reason: string | null | undefined): string | undefined {
  return reason ? (cannotDecide[reason] ?? reason) : undefined
}

// Decision errors carry reasons the generic messages don't know.
export function decisionError(error: unknown): string {
  if (error instanceof ApiError && error.reason && cannotDecide[error.reason]) return cannotDecide[error.reason]!
  if (error instanceof ApiError && error.reason === "reason_required") return "Say why you’re rejecting it."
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
