import type { Route } from "next"
import type { Tone } from "@/components/ui/status"
import type { components } from "@/lib/api/schema"
import { formatRelative, plural } from "@/lib/format"

type S = components["schemas"]

export type Backup = S["BackupView"]
export type BackupList = S["BackupList"]
export type BackupMethod = S["BackupMethod"]
export type BackupCopy = S["CopyView"]
export type BackupArtifact = S["ArtifactView"]
export type Destination = S["DestinationView"]
export type DestinationList = S["DestinationList"]
export type DestinationInput = S["DestinationInput"]
export type TestOutcome = S["TestOutcome"]
export type Policy = S["PolicyView"]
export type PolicyList = S["PolicyList"]
export type PolicyRequest = S["PolicyRequest"]
export type Retention = S["Retention"]
export type Restore = S["RestoreView"]
export type RestoreList = S["RestoreList"]
export type RestoreRequest = S["RestoreRequest"]
export type RestoreMode = S["RestoreMode"]
export type SourceKind = S["SourceKind"]
export type BackupSettings = S["BackupSettingsView"]
export type SelfBackupSettings = S["SelfBackupSettingsView"]
export type SelfBackupProblem = S["SelfBackupProblem"]
export type SelfBackupRun = S["SelfBackupView"]
export type SelfBackupList = S["SelfBackupList"]
export type Job = S["Job"]

export type DestinationKind = "s3" | "sftp" | "local" | "mesh"

// Where destinations live: an org's (workload backups) or the instance's (Kubeify's own backups).
export type DestinationScope = { kind: "org"; orgId: string } | { kind: "instance" }

export function destinationsPath(scope: DestinationScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/backup-destinations` : "/instance/backup-destinations"
}

export const backupRoutes = {
  overview: "/backups" as Route,
  destinations: "/backups/destinations" as Route,
  kubeify: "/backups/kubeify" as Route,
  privateEndpoints: "/backups/destinations#private-endpoints" as Route,
  backup: (id: string) => `/backups/${id}` as Route,
  resource: (id: string) => `/backups/resources/${id}` as Route,
}

export const kindLabels: Record<DestinationKind, string> = {
  s3: "S3-compatible",
  sftp: "SFTP",
  local: "Local disk",
  mesh: "Another server",
}

export function kindLabel(kind: string): string {
  return kindLabels[kind as DestinationKind] ?? words(kind)
}

// An unknown value from the API as plain words: "pre_restore" → "Pre restore".
export function words(value: string): string {
  const text = value.replace(/[_-]+/g, " ").trim()
  return text.charAt(0).toUpperCase() + text.slice(1)
}

const statusTones: Record<string, Tone> = {
  queued: "pending",
  running: "progress",
  succeeded: "success",
  partial: "warning",
  failed: "danger",
  cancelled: "idle",
  missed: "warning",
}

export function statusTone(status: string): Tone {
  return statusTones[status] ?? "idle"
}

export function running(status: string): boolean {
  return status === "queued" || status === "running"
}

const statusWords: Record<string, string> = {
  queued: "Queued",
  running: "Backing up",
  succeeded: "Stored",
  partial: "Missing a copy",
  failed: "Failed",
  cancelled: "Cancelled",
  missed: "Missed",
}

export function statusWord(status: string): string {
  return statusWords[status] ?? words(status)
}

// Why a stored Kubeify backup is not the restorable point an update needs (null when it is, or when it was never stored).
export function selfRunCaveat(run: Pick<SelfBackupRun, "status" | "pruned_at" | "verified" | "stored_copies" | "counts_for_update">): string | null {
  if (run.status !== "succeeded" || run.pruned_at || run.counts_for_update) return null
  if (!run.verified) return "not verified"
  if (run.stored_copies === 0) return "no copy left"
  return null
}

// The same reason as a sentence for the backup's details.
export function selfRunUpdateNote(run: Pick<SelfBackupRun, "status" | "pruned_at" | "verified" | "stored_copies" | "counts_for_update">): string | null {
  if (run.counts_for_update) return "Counts as the backup an update can go back to"
  const caveat = selfRunCaveat(run)
  if (caveat === "not verified") return "Doesn’t count: it was taken before Kubeify signed backups, so its signature can’t be checked. An update takes a new backup first."
  if (caveat === "no copy left") return "Doesn’t count: no complete copy is left on a destination that still exists. An update takes a new backup first."
  return null
}

// "Stored in 3 of 3", "Stored in 1 of 2" with the failing destination named, "Cluster snapshot" with its size.
export function backupStatus(backup: Pick<Backup, "status" | "method" | "copies" | "kubernetes" | "error" | "pruned_at">): { tone: Tone; label: string; detail?: string } {
  if (backup.pruned_at) return { tone: "idle", label: "Removed", detail: undefined }
  if (backup.method === "snapshot") {
    if (backup.status === "succeeded") return { tone: "success", label: "Cluster snapshot", detail: backup.kubernetes?.restore_size ?? undefined }
    return { tone: statusTone(backup.status), label: backup.status === "running" ? "Taking a snapshot" : statusWord(backup.status) }
  }
  const total = backup.copies.length
  const stored = backup.copies.filter((copy) => copy.status === "stored").length
  if (backup.status === "succeeded" || backup.status === "partial") {
    const failed = backup.copies.find((copy) => copy.status === "failed")
    const reason = failed ? `${failed.destination_name ?? "a destination"} failed` : undefined
    return { tone: statusTone(backup.status), label: `Stored in ${stored} of ${total}`, detail: backup.status === "partial" ? reason : undefined }
  }
  if (backup.status === "failed") return { tone: "danger", label: "Failed", detail: backup.error ? failureReason(backup.error) : undefined }
  return { tone: statusTone(backup.status), label: statusWord(backup.status) }
}

// The reason a backup failed in plain words, where the raw error is one we recognise. The full text is on the
// backup's own page; a list never shows raw tool output.
export function failureReason(error: string): string | undefined {
  if (/NOAUTH|authentication required|authentication failed|access denied|password/i.test(error)) return "The database refused the password"
  if (/timed out|timeout/i.test(error)) return "The connection timed out"
  if (/no space left|disk full/i.test(error)) return "The disk is full"
  if (/connection refused|could not connect|cannot connect/i.test(error)) return "Couldn’t connect"
  return undefined
}

// A sentence from the API’s lowercase reason: "the previous backup was still running" → "The previous backup was still running."
export function sentence(text: string): string {
  const trimmed = text.trim()
  if (!trimmed) return trimmed
  const capital = trimmed.charAt(0).toUpperCase() + trimmed.slice(1)
  return /[.!?]$/.test(capital) ? capital : `${capital}.`
}

const triggerWords: Record<string, string> = { schedule: "On a schedule", manual: "Started by hand", pre_restore: "Safety backup before a restore", cli: "From the server’s command line" }

export function triggerWord(trigger: string): string {
  return triggerWords[trigger] ?? words(trigger)
}

export function restoreTestStatus(status: string | null | undefined): { tone: Tone; label: string } | null {
  switch (status) {
    case "passed":
      return { tone: "success", label: "Restore test passed" }
    case "failed":
      return { tone: "danger", label: "Restore test failed" }
    case "running":
      return { tone: "progress", label: "Testing restore" }
    case "pending":
      return { tone: "pending", label: "Restore test queued" }
    default:
      return null
  }
}

export function restoreStatus(status: string): { tone: Tone; label: string } {
  switch (status) {
    case "succeeded":
      return { tone: "success", label: "Restored" }
    case "failed":
      return { tone: "danger", label: "Restore failed" }
    case "running":
      return { tone: "progress", label: "Restoring" }
    case "queued":
      return { tone: "pending", label: "Queued" }
    default:
      return { tone: "idle", label: words(status) }
  }
}

export const restoreModeWords: Record<string, string> = { same: "Replaced its data", new: "Into a new resource", other: "Into another resource" }

// "The latest 7, 7 daily, 4 weekly, 6 monthly".
export function retentionWords(retention: Retention): string {
  const parts = [`${retention.keep_last}`]
  if (retention.keep_daily) parts.push(`${retention.keep_daily} daily`)
  if (retention.keep_weekly) parts.push(`${retention.keep_weekly} weekly`)
  if (retention.keep_monthly) parts.push(`${retention.keep_monthly} monthly`)
  return `The latest ${parts.join(", ")}`
}

export const defaultRetention: Retention = { keep_last: 7, keep_daily: 7, keep_weekly: 4, keep_monthly: 6 }

export function retentionProblem(retention: Retention, minLast = 0): Partial<Record<keyof Retention, string>> {
  const problems: Partial<Record<keyof Retention, string>> = {}
  for (const key of ["keep_last", "keep_daily", "keep_weekly", "keep_monthly"] as const) {
    const value = retention[key]
    const min = key === "keep_last" ? minLast : 0
    if (!Number.isInteger(value) || value < min || value > 1000) problems[key] = `Enter ${min} to 1000.`
  }
  if (minLast === 0 && Object.keys(problems).length === 0 && retention.keep_last + retention.keep_daily + retention.keep_weekly + retention.keep_monthly === 0) {
    problems.keep_last = "Keep at least one backup."
  }
  return problems
}

export function sourceWords(backup: Pick<Backup, "source" | "volume" | "engine" | "method">): string {
  if (backup.source === "database") return backup.engine ? `${engineLabel(backup.engine)} export` : "Database export"
  const what = backup.method === "snapshot" ? "Cluster snapshot" : "Copy of the files"
  return backup.volume ? `${what} in ${backup.volume}` : what
}

const engines: Record<string, string> = { postgres: "PostgreSQL", postgresql: "PostgreSQL", mysql: "MySQL", mariadb: "MariaDB", mongodb: "MongoDB", mongo: "MongoDB", redis: "Redis", valkey: "Valkey" }

export function engineLabel(engine: string): string {
  return engines[engine] ?? engine
}

export function formatSize(bytes: number | null | undefined): string {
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

// A relative time inside a sentence: "3 hours ago", "yesterday", or "on Oct 24, 2026" once it's a date.
export function relativeIn(value: string | null | undefined, now?: number): string {
  const text = formatRelative(value, now)
  return /^[A-Z][a-z]{2} \d/.test(text) ? `on ${text}` : text.charAt(0).toLowerCase() + text.slice(1)
}

export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—"
  const seconds = Math.round(ms / 1000)
  if (seconds < 1) return `${ms} ms`
  if (seconds < 60) return `${seconds} s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`
}

export function usageWords(destination: Pick<Destination, "usage">): string {
  const { policies, stored_backups } = destination.usage
  if (!policies && !stored_backups) return "Not used yet"
  return `${plural(policies, "schedule")}, ${plural(stored_backups, "backup")}`
}

export function lastTest(destination: Pick<Destination, "last_test_at" | "last_test_ok" | "last_test_message">, now?: number): { tone: Tone; label: string; detail?: string } {
  if (!destination.last_test_at) return { tone: "idle", label: "Not tested" }
  return destination.last_test_ok
    ? { tone: "success", label: "Connected", detail: formatRelative(destination.last_test_at, now) }
    : { tone: "danger", label: "Connection failed", detail: formatRelative(destination.last_test_at, now) }
}

// Where a destination writes, in one line: bucket and endpoint, user@host:path, server and path.
export function destinationWhere(destination: Pick<Destination, "kind" | "config">, serverName?: string): string {
  const config = destination.config as Record<string, unknown>
  const text = (key: string) => (typeof config[key] === "string" ? (config[key] as string) : "")
  switch (destination.kind) {
    case "s3": {
      const host = text("endpoint").replace(/^https?:\/\//, "")
      const prefix = text("prefix")
      return `${text("bucket")}${prefix ? `/${prefix.replace(/^\/+/, "")}` : ""} on ${host}`
    }
    case "sftp": {
      const port = typeof config.port === "number" && config.port !== 22 ? `:${config.port}` : ""
      return `${text("username")}@${text("host")}${port}:${text("path")}`
    }
    case "local":
      return `${text("path")} on ${serverName ?? "its server"}`
    case "mesh":
      return `Kept by ${serverName ?? "another server"} over the private network`
    default:
      return ""
  }
}

// The org's private-endpoint refusal names the instance setting; admins get a link to it.
export function mentionsPrivateEndpoints(message: string | null | undefined): boolean {
  return Boolean(message && /private backup (?:endpoints|addresses|destinations)/i.test(message))
}

export interface ResourceHealth {
  resourceId: string | null
  resourceName: string
  projectId: string
  environmentId: string
  latest: Backup
  lastSuccess?: Backup
  failures: number
}

// Health per resource from recent history: the latest backup, the last stored one and recent failures.
export function healthByResource(backups: readonly Backup[]): ResourceHealth[] {
  const byResource = new Map<string, ResourceHealth>()
  for (const backup of backups) {
    if (backup.trigger === "pre_restore") continue
    const key = backup.resource_id ?? `deleted:${backup.resource_name}`
    let entry = byResource.get(key)
    if (!entry) {
      entry = { resourceId: backup.resource_id ?? null, resourceName: backup.resource_name, projectId: backup.project_id, environmentId: backup.environment_id, latest: backup, failures: 0 }
      byResource.set(key, entry)
    }
    if (!entry.lastSuccess && backup.status === "succeeded") entry.lastSuccess = backup
    if (!entry.lastSuccess && (backup.status === "failed" || backup.status === "partial")) entry.failures += 1
  }
  return [...byResource.values()]
}

export function healthLine(health: ResourceHealth, now?: number): { tone: Tone; label: string; detail?: string } {
  const latest = health.latest
  if (running(latest.status)) return { tone: "progress", label: "Backing up now" }
  if (latest.status === "failed") return { tone: "danger", label: `Last backup failed ${relativeIn(latest.created_at, now)}` }
  if (latest.status === "partial") return { tone: "warning", label: `Missing a copy, ${relativeIn(latest.created_at, now)}` }
  if (health.lastSuccess) return { tone: "success", label: `Last backup ${relativeIn(health.lastSuccess.finished_at ?? health.lastSuccess.created_at, now)}` }
  return { tone: "idle", label: "Never stored" }
}

export interface Problem {
  id: string
  tone: Tone
  title: string
  detail: string
  href?: Route
}

export function selfStatusLine(settings: SelfBackupSettings, now?: number): { tone: Tone; label: string } {
  if (settings.running) return { tone: "progress", label: "Backing up now" }
  const success = settings.last_success_at ? Date.parse(settings.last_success_at) : 0
  const failure = settings.last_failure_at ? Date.parse(settings.last_failure_at) : 0
  if (failure && failure > success) return { tone: "danger", label: `Last backup failed ${relativeIn(settings.last_failure_at, now)}` }
  if (success) return { tone: "success", label: `Last backup ${relativeIn(settings.last_success_at, now)}` }
  return { tone: "idle", label: "Never backed up" }
}

export const RECOVERY_KEY_COMMAND = "sudo kubeify backup recovery-key export"
