import type { ReactNode } from "react"
import { Link } from "@/components/ui/link"
import type { ActivityDay, ActivityEntry } from "@/components/ui/activity"
import type { Tone } from "@/components/ui/status"
import { certificateLink } from "@/features/certs/certificates"
import { environmentSettingsLink, projectPolicyLink, requestLink } from "@/features/deploy-controls/model"
import { projectNotificationsLink } from "@/features/notifications/model"
import { deploymentLink, resourceLink } from "@/features/resources/pages"
import type { ActivityItem, Environment } from "@/lib/api/types"
import { linkTo, type AppLink } from "@/lib/links"
import { actionPhrase, wordsFrom } from "./actions"

export type ActivityKind = ActivityItem["kind"]

export const kindOptions: readonly { value: ActivityKind; label: string }[] = [
  { value: "deploys", label: "Deploys" },
  { value: "approvals", label: "Approvals" },
  { value: "config", label: "Settings" },
  { value: "domains", label: "Domains and HTTPS certificates" },
  { value: "backups", label: "Backups" },
]

export type ActorFilter = "me" | "user" | "api_token" | "system"

export const actorOptions: readonly { value: ActorFilter; label: string }[] = [
  { value: "me", label: "You" },
  { value: "user", label: "People" },
  { value: "api_token", label: "API tokens" },
  { value: "system", label: "Kubeify" },
]

export function activityLink(projectId: string, search: { kind?: string; environment?: string; actor?: string } = {}): AppLink {
  return linkTo({ to: "/projects/$projectId/activity", params: { projectId }, search })
}

// Only events worth a second look carry a dot (ActivityItem shows warning, danger and progress).
const tones: Record<string, Tone> = {
  "deployment.failed": "danger",
  "deployment.cancel": "warning",
  "deployment_request.reject": "warning",
  "deployment_request.expire": "warning",
  "deployment_request.fail": "danger",
  "database.expose": "warning",
  "database.tls_renew_failed": "danger",
  "resource.delete": "warning",
  "resource.kubernetes_drift": "warning",
  "certificate.issue_failed": "danger",
  "certificate.expiring": "warning",
  "backup.failed": "danger",
  "backup.partial": "warning",
  "backup.missed": "warning",
  "backup.restore_test_failed": "danger",
  "restore.failed": "danger",
}

const errorText: Record<string, string> = {
  health_check_failed: "Health check failed",
  unhealthy: "Health check failed",
  build_failed: "Build failed",
  pull_failed: "Image couldn’t be pulled",
  agent_unavailable: "Server not connected",
  timeout: "Timed out",
  // The action already says it (`backup.cancelled`, `backup.failed`).
  cancelled: "",
  interrupted: "Interrupted",
  resource_deleted: "Resource was deleted",
  destination_refused: "Destination address not allowed",
  destination_auth: "Destination rejected the credentials",
  destination_unreachable: "Destination unreachable",
  destination_failed: "Destination error",
  integrity_failed: "Backup failed its integrity check",
  source_failed: "Couldn’t read the source",
  failed: "",
}

type Meta = Record<string, unknown>

function meta(event: ActivityItem): Meta {
  return typeof event.metadata === "object" && event.metadata !== null ? (event.metadata as Meta) : {}
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined
}

const sentenceCase = wordsFrom

// Where the item's object lives, when it still has a page.
export function targetLink(event: ActivityItem, projectId: string): AppLink | undefined {
  const m = meta(event)
  const id = event.target.id ?? undefined
  const resourceId = text(m.resource_id) ?? (event.target.type === "resource" ? id : undefined)
  const family = event.action.split(".")[0]
  if (event.target.type === "deployment_request" && id) return requestLink(id)
  if (event.target.type === "certificate" && id) return certificateLink(id)
  if (family === "backup" || family === "restore") {
    const backup = text(m.backup_id)
    if (backup && event.action !== "backup.delete") return linkTo({ to: "/backups/$backupId", params: { backupId: backup } })
    return resourceId ? (linkTo({ to: "/backups/resources/$resourceId", params: { resourceId } })) : undefined
  }
  if (family === "backup_policy" && resourceId) return linkTo({ to: "/backups/resources/$resourceId", params: { resourceId } })
  if (family === "domain" && resourceId) return resourceLink(resourceId, "domains")
  if (family === "deployment") {
    const deployment = text(m.deployment_id)
    if (resourceId && deployment) return deploymentLink(resourceId, deployment)
    return resourceId ? resourceLink(resourceId, "deployments") : undefined
  }
  if (family === "variable" && resourceId) return resourceLink(resourceId, "environment")
  if (event.target.type === "resource" && resourceId) return resourceLink(resourceId)
  if (event.target.type === "environment" && id) {
    if (family === "freeze_window" || event.action.startsWith("environment.protection") || event.action.startsWith("environment.allowed_sources") || family === "quota")
      return environmentSettingsLink(projectId, id)
    if (event.action === "environment.preview_settings") return environmentSettingsLink(projectId, id, "previews")
    return linkTo({ to: "/projects/$projectId", params: { projectId }, search: { environment: id } })
  }
  if (family === "notification_rules") return projectNotificationsLink(projectId)
  if (event.target.type === "project" && (family === "quota" || family === "runtime_policy")) return projectPolicyLink(projectId)
  return undefined
}

function actorName(event: ActivityItem): string {
  if (event.actor.type === "system") return "Kubeify"
  const name = event.actor.label.split("@")[0] || event.actor.label
  return event.actor.type === "api_token" ? `${name} (API token)` : name
}

function detailFor(event: ActivityItem): string | undefined {
  const m = meta(event)
  const parts: string[] = []
  const code = text(m.error_code)
  const codeText = code ? (errorText[code] ?? sentenceCase(code)) : undefined
  if (codeText) parts.push(codeText)
  if (m.kept_previous === true) parts.push("the previous version kept running")
  if (m.preview === true && typeof m.pull_request === "number") parts.push(`Pull request #${m.pull_request}`)
  const reason = text(m.reason)
  if (reason && event.action.startsWith("backup.")) parts.push(sentenceCase(reason))
  if (parts.length === 0) return undefined
  const joined = parts.join(", ")
  return joined.charAt(0).toUpperCase() + joined.slice(1)
}

export function activityEntry(event: ActivityItem, projectId: string, environments: readonly Environment[], timeLabel: string): ActivityEntry {
  const m = meta(event)
  const env = environments.find((item) => item.id === event.environment_id)
  const number = typeof m.number === "number" ? m.number : undefined
  const variable = event.action.startsWith("variable.") && event.action !== "variable.import" ? text(m.variable) : undefined
  const link = targetLink(event, projectId)
  const name = <span translate="no">{event.target.label}</span>
  const target = link ? (
    <Link {...link} className="link">
      {name}
    </Link>
  ) : (
    <b>{name}</b>
  )
  const preview = m.preview === true && event.target.type === "environment"
  const phrase = actionPhrase(event.action)
  let verb: ReactNode = phrase.known ? phrase.before : `made a change (${phrase.before}) to`
  const after = phrase.after ? ` ${phrase.after}` : ""
  if (preview && event.action === "environment.create") verb = "opened the preview"
  if (preview && event.action === "environment.delete") verb = "closed the preview"
  return {
    id: event.id,
    tone: tones[event.action],
    actor: actorName(event),
    action: variable ? (
      <>
        {event.action === "variable.create" ? "added" : event.action === "variable.delete" ? "deleted" : "changed"}{" "}
        <b className="mono" translate="no">
          {variable}
        </b>{" "}
        in {target}
        {env ? ` in ${env.name}` : ""}
      </>
    ) : (
      <>
        {verb} {target}
        {after}
        {number ? ` (#${number})` : ""}
        {env && event.target.type !== "environment" ? ` in ${env.name}` : ""}
      </>
    ),
    time: event.occurred_at,
    timeLabel,
    detail: detailFor(event),
  }
}

const dayFormat = new Intl.DateTimeFormat(undefined, { weekday: "long", month: "short", day: "numeric" })
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })

function dayLabel(date: Date, now: number): string {
  const today = new Date(now)
  const start = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime()
  if (date.getTime() >= start) return "Today"
  if (date.getTime() >= start - 86_400_000) return "Yesterday"
  return dayFormat.format(date)
}

// Newest first, grouped by local day.
export function activityDays(events: readonly ActivityItem[], now: number, projectId: string, environments: readonly Environment[]): ActivityDay[] {
  const days: ActivityDay[] = []
  for (const event of events) {
    const at = new Date(event.occurred_at)
    const label = dayLabel(at, now)
    let day = days.at(-1)
    if (!day || day.label !== label) {
      day = { label, entries: [] }
      days.push(day)
    }
    ;(day.entries as ActivityEntry[]).push(activityEntry(event, projectId, environments, timeFormat.format(at)))
  }
  return days
}
