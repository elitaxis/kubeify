import type { Route } from "next"
import Link from "next/link"
import type { ReactNode } from "react"
import type { ActivityDay, ActivityEntry } from "@/components/ui/activity"
import type { Tone } from "@/components/ui/status"
import { certificateHref } from "@/features/certs/certificates"
import { environmentSettingsHref, projectPolicyHref, requestHref } from "@/features/deploy-controls/model"
import { projectNotificationsHref } from "@/features/notifications/model"
import { deploymentHref, resourceHref } from "@/features/resources/model"
import type { ActivityItem, Environment } from "@/lib/api/types"

export type ActivityKind = ActivityItem["kind"]

export const kindOptions: readonly { value: ActivityKind; label: string }[] = [
  { value: "deploys", label: "Deploys" },
  { value: "approvals", label: "Approvals" },
  { value: "config", label: "Configuration" },
  { value: "domains", label: "Domains and certificates" },
  { value: "backups", label: "Backups" },
]

export type ActorFilter = "me" | "user" | "api_token" | "system"

export const actorOptions: readonly { value: ActorFilter; label: string }[] = [
  { value: "me", label: "You" },
  { value: "user", label: "People" },
  { value: "api_token", label: "API tokens" },
  { value: "system", label: "Kubeify" },
]

export function activityHref(projectId: string): Route {
  return `/projects/${projectId}/activity` as Route
}

// The rest of the sentence after the actor: "<actor> <verb> <name>", or "<actor> <before> <name> <after>".
const verbs: Record<string, string | readonly [string, string]> = {
  "deployment.deploy": "deployed",
  "deployment.redeploy": "redeployed",
  "deployment.rollback": "rolled back",
  "deployment.restart": "restarted",
  "deployment.stop": "stopped",
  "deployment.start": "started",
  "deployment.scale": "scaled",
  "deployment.cancel": "cancelled a deploy of",
  "deployment.succeeded": "finished deploying",
  "deployment.failed": "couldn’t deploy",
  "pod.restart": "restarted a pod of",
  "resource.create": "created",
  "resource.update": "changed the settings of",
  "resource.delete": "deleted",
  "resource.restore": "restored",
  "resource.purge": ["removed", "for good"],
  "resource.teardown": "tore down",
  "resource.scale": "scaled",
  "resource.variable_groups": "changed the shared groups of",
  "resource.kubernetes_overrides": "changed the Kubernetes overrides of",
  "resource.kubernetes_drift": "undid manual cluster changes to",
  "resource.build_cache.clear": "cleared the build cache of",
  "resource.log_settings": "changed the log settings of",
  "resource.image_updates": "changed the image updates of",
  "resource.image_update": "found a new image digest for",
  "resource.image_updates.check": "checked for image updates of",
  "resource.registry_credentials.set": "set registry credentials for",
  "resource.registry_credentials.delete": "removed the registry credentials of",
  "resource.git_credentials": "changed the Git credentials of",
  "variable.import": "imported variables into",
  "variable_group.create": "created the shared group",
  "variable_group.update": "changed the shared group",
  "variable_group.delete": "deleted the shared group",
  "database.create": "created the database",
  "database.expose": "opened public access to",
  "database.unexpose": "closed public access to",
  "database.tls_enable": "turned on TLS for the public access of",
  "database.tls_renew_request": "asked to renew the TLS certificate of",
  "database.tls_renew": "renewed the TLS certificate of",
  "database.tls_deliver": "delivered the TLS certificate to",
  "database.tls_renew_failed": "failed to renew the TLS certificate of",
  "cron_job.create": "added the scheduled job",
  "cron_job.update": "changed the scheduled job",
  "cron_job.delete": "deleted the scheduled job",
  "cron_job.run": "ran the scheduled job",
  "cron_run.cancel": "cancelled a run of",
  "environment.create": "created the environment",
  "environment.update": "changed the environment",
  "environment.delete": "deleted the environment",
  "environment.restore": "restored the environment",
  "environment.purge": ["removed the environment", "for good"],
  "environment.protection.update": "changed the protection of",
  "environment.allowed_sources.update": "changed the allowed sources of",
  "environment.preview_settings": "changed pull request previews of",
  "environment.routing.update": "changed the generated domains of",
  "environment.build_settings.update": "changed the build settings of",
  "environment.runtime.update": ["changed where", "runs"],
  "project.create": "created the project",
  "project.update": "changed the project",
  "project.restore": "restored the project",
  "deployment_request.create": "asked to deploy",
  "deployment_request.approve": "approved a deploy of",
  "deployment_request.approved": "completed the approvals for",
  "deployment_request.reject": "rejected a deploy of",
  "deployment_request.cancel": "cancelled a deploy request for",
  "deployment_request.supersede": "replaced a deploy request for",
  "deployment_request.expire": "let a deploy request expire for",
  "deployment_request.stale": ["marked a deploy request for", "out of date"],
  "deployment_request.wait": "is holding a deploy of",
  "deployment_request.fail": "couldn’t start a deploy of",
  "freeze_window.create": "added a freeze window to",
  "freeze_window.update": "changed a freeze window of",
  "freeze_window.delete": "removed a freeze window from",
  "quota.update": "changed the quota of",
  "runtime_policy.update": "changed the runtime policy of",
  "notification_rules.update": "changed the notification rules of",
  "github.preview.secrets_withdrawn": "withdrew secrets from a preview of",
  "domain.create": "added the domain",
  "domain.update": "changed the domain",
  "domain.delete": "removed the domain",
  "domain.generate": "generated the domain",
  "certificate.create": "added the certificate",
  "certificate.upload": "uploaded the certificate",
  "certificate.update": "changed the certificate",
  "certificate.delete": "deleted the certificate",
  "certificate.issue": "issued the certificate",
  "certificate.renew": "renewed the certificate",
  "certificate.renew_request": "asked to renew the certificate",
  "certificate.issue_failed": "couldn’t issue the certificate",
  "certificate.expiring": ["warned that the certificate", "expires soon"],
  "backup.create": "started a backup of",
  "backup.succeeded": "backed up",
  "backup.partial": "partly backed up",
  "backup.failed": "couldn’t back up",
  "backup.missed": "missed a scheduled backup of",
  "backup.cancelled": "cancelled a backup of",
  "backup.delete": "deleted a backup of",
  "backup.pruned": "removed expired backups of",
  "backup.restore_test": "started a restore test of",
  "backup.restore_test_passed": "verified a backup of",
  "backup.restore_test_failed": "couldn’t verify a backup of",
  "backup_policy.create": "added a backup schedule to",
  "backup_policy.update": "changed a backup schedule of",
  "backup_policy.delete": "removed a backup schedule from",
  "restore.create": "started a restore into",
  "restore.succeeded": "restored",
  "restore.failed": "couldn’t restore",
  "restore.cancelled": "cancelled a restore into",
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

function sentenceCase(value: string): string {
  const spaced = value.replaceAll("_", " ")
  return spaced.charAt(0).toUpperCase() + spaced.slice(1)
}

// Where the item's object lives, when it still has a page.
export function targetHref(event: ActivityItem, projectId: string): Route | undefined {
  const m = meta(event)
  const id = event.target.id ?? undefined
  const resourceId = text(m.resource_id) ?? (event.target.type === "resource" ? id : undefined)
  const family = event.action.split(".")[0]
  if (event.target.type === "deployment_request" && id) return requestHref(id)
  if (event.target.type === "certificate" && id) return certificateHref(id)
  if (family === "backup" || family === "restore") {
    const backup = text(m.backup_id)
    if (backup && event.action !== "backup.delete") return `/backups/${backup}` as Route
    return resourceId ? (`/backups/resources/${resourceId}` as Route) : undefined
  }
  if (family === "backup_policy" && resourceId) return `/backups/resources/${resourceId}` as Route
  if (family === "domain" && resourceId) return resourceHref(resourceId, "domains")
  if (family === "deployment") {
    const deployment = text(m.deployment_id)
    if (resourceId && deployment) return deploymentHref(resourceId, deployment)
    return resourceId ? resourceHref(resourceId, "deployments") : undefined
  }
  if (family === "variable" && resourceId) return resourceHref(resourceId, "environment")
  if (event.target.type === "resource" && resourceId) return resourceHref(resourceId)
  if (event.target.type === "environment" && id) {
    if (family === "freeze_window" || event.action.startsWith("environment.protection") || event.action.startsWith("environment.allowed_sources") || family === "quota")
      return environmentSettingsHref(projectId, id)
    if (event.action === "environment.preview_settings") return environmentSettingsHref(projectId, id, "previews")
    return `/projects/${projectId}?environment=${encodeURIComponent(id)}` as Route
  }
  if (family === "notification_rules") return projectNotificationsHref(projectId)
  if (event.target.type === "project" && (family === "quota" || family === "runtime_policy")) return projectPolicyHref(projectId)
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
  if (m.kept_previous === true) parts.push("the previous release kept running")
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
  const href = targetHref(event, projectId)
  const name = <span translate="no">{event.target.label}</span>
  const target = href ? (
    <Link href={href} className="link">
      {name}
    </Link>
  ) : (
    <b>{name}</b>
  )
  const preview = m.preview === true && event.target.type === "environment"
  const known = verbs[event.action]
  let verb: ReactNode = typeof known === "string" ? known : known ? known[0] : <span className="mono">{event.action}</span>
  const after = Array.isArray(known) ? ` ${known[1]}` : ""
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
