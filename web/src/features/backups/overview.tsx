import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { submitDialog, useAppForm, useFilters } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { SelectInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { AuditEvent, AuditPage } from "@/lib/api/types"
import { apiKey, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { useNow } from "@/lib/clock"
import { useDestinations } from "./destinations"
import { BackupsFrame } from "./frame"
import { BackupsTable } from "./history"
import { EnvironmentPicker, ResourceSelect, type Place } from "./pickers"
import { describeCron } from "@/features/resources/cron-jobs"
import { backupRoutes, healthByResource, healthLine, relativeIn, running, sentence, type Backup, type BackupList, type Destination, type Policy, type PolicyList, type ResourceHealth } from "./model"
import { newestPolicyBackup, summaryLine } from "./policy-backup"
import { canBackUp } from "./schedules"
import styles from "./backups.module.css"

const statusFilters = [
  { value: "", label: "Any status" },
  { value: "succeeded", label: "Stored" },
  { value: "partial", label: "Missing a copy" },
  { value: "failed", label: "Failed" },
  { value: "running", label: "Running" },
]

const HOUR = 3_600_000
const WEEK = 7 * 86_400_000

export function BackupsOverviewScreen() {
  const { org, permissions } = useWorkspace()
  const navigate = useNavigate()
  const [{ status }, setFilter] = useFilters({ status: "" })
  const [pages, setPages] = useState<Backup[][]>([])
  const [picking, setPicking] = useState(false)
  const destinations = useDestinations(org ? { kind: "org", orgId: org.id } : null)
  const recentKey = org ? apiKey(`/orgs/${org.id}/backups`, { limit: 200 }) : null
  const recent = useApi<BackupList>(recentKey)
  const schedules = useApi<PolicyList>(org ? `/orgs/${org.id}/backup-policies` : null)
  const listKey = org ? apiKey(`/orgs/${org.id}/backups`, { limit: 50, status: status || undefined }) : null
  const list = useApi<BackupList>(status ? listKey : null)
  const canAudit = permissions.can("audit:read")
  // Rounded to the hour, so revisits share one cached answer instead of a new key per mount.
  const [weekAgo] = useState(() => new Date(Math.floor((Date.now() - WEEK) / HOUR) * HOUR).toISOString())
  const missed = useApi<AuditPage>(org && canAudit ? apiKey(`/orgs/${org.id}/audit`, { action: "backup.missed", limit: 20, since: weekAgo }) : null)
  const busy = recent.data?.items.some((item) => running(item.status)) ?? false
  usePolling(recentKey, busy ? 5000 : 60_000)
  const now = useNow(30_000)

  const history = status ? list : recent
  const rows = useMemo(() => [...(status ? (list.data?.items ?? []) : (recent.data?.items.slice(0, 50) ?? [])), ...pages.flat()], [status, list.data, recent.data, pages])
  const nextBefore = pages.length ? null : status ? list.data?.next_before : recent.data?.items[49]?.created_at
  const loadMore = async (before: string) => {
    if (!org) return
    const page = await api.get<BackupList>(`/orgs/${org.id}/backups`, { query: { limit: 50, before, status: status || undefined } })
    setPages((current) => [...current, page.items])
  }

  const canAddDestination = permissions.can("provider:manage")
  const canSchedule = permissions.can("backup:manage")
  const noDestinations = destinations.data?.items.length === 0
  const noBackups = recent.data?.items.length === 0

  const primary = noDestinations
    ? canAddDestination
      ? { label: "Add destination", onAction: () => navigate(backupRoutes.addDestination) }
      : { label: "Add destination", unavailableReason: "Ask an organization admin to add one." }
    : canSchedule
      ? { label: "Create schedule", onAction: () => setPicking(true) }
      : { label: "Create schedule", unavailableReason: "Your role can’t create schedules. Ask an organization admin." }

  return (
    <BackupsFrame
      tab="overview"
      actions={
        !noDestinations && !noBackups && canSchedule ? (
          <Button variant="primary" onClick={() => setPicking(true)}>
            Create schedule
          </Button>
        ) : undefined
      }
    >
      {recent.error ? (
        <LoadError error={recent.error} onRetry={() => recent.reload()} what="backups" />
      ) : noDestinations || noBackups ? (
        <EmptyState id="backups-empty" title={noDestinations ? "No destinations yet" : "No backups yet"} action={primary}>
          {noDestinations
            ? "Add storage for backups: S3-compatible storage, SFTP, a server’s disk or another server."
            : "Schedule backups of a database or storage. They show here as they run."}
        </EmptyState>
      ) : (
        <BackupsOverviewView
          backups={recent.data?.items ?? []}
          loading={recent.loading && !recent.data}
          destinations={destinations.data?.items ?? []}
          missed={missed.data?.items ?? []}
          schedules={schedules.data?.items ?? []}
          schedulesLoading={schedules.loading && !schedules.data}
          now={now || undefined}
          history={
            <Section
              id="history"
              title="History"
              actions={<SelectInput aria-label="Status" options={statusFilters} value={status} onValueChange={(value) => { setFilter("status", value ?? ""); setPages([]) }} />}
            >
              {history.error ? (
                <LoadError error={history.error} onRetry={() => history.reload()} what="backups" />
              ) : (
                <BackupsTable
                  label="Backup history"
                  rows={rows}
                  loading={history.loading && !history.data}
                  now={now || undefined}
                  showResource
                  empty={status ? "No backups match." : "No backups yet."}
                  footer={
                    nextBefore ? (
                      <Button size="sm" variant="ghost" onClick={() => void loadMore(nextBefore)}>
                        Show older
                      </Button>
                    ) : undefined
                  }
                />
              )}
            </Section>
          }
        />
      )}
      {picking ? <PickResourceDialog onClose={() => setPicking(false)} /> : null}
    </BackupsFrame>
  )
}

export interface BackupsOverviewViewProps {
  backups: readonly Backup[]
  loading?: boolean
  destinations: readonly Destination[]
  missed: readonly AuditEvent[]
  schedules?: readonly Policy[]
  schedulesLoading?: boolean
  now?: number
  history: React.ReactNode
}

// One row per resource: its schedules, when the next backup is due and how its backups are doing.
interface Row {
  key: string
  resourceId: string | null
  resourceName: string
  health?: ResourceHealth
  policies: Policy[]
}

function rowsFor(health: readonly ResourceHealth[], schedules: readonly Policy[]): Row[] {
  const rows = new Map<string, Row>()
  for (const item of health) {
    const key = item.resourceId ?? `deleted:${item.resourceName}`
    rows.set(key, { key, resourceId: item.resourceId, resourceName: item.resourceName, health: item, policies: [] })
  }
  for (const policy of schedules) {
    const row = rows.get(policy.resource_id) ?? { key: policy.resource_id, resourceId: policy.resource_id, resourceName: policy.resource_name || "—", policies: [] }
    row.policies.push(policy)
    rows.set(policy.resource_id, row)
  }
  return [...rows.values()].sort((a, b) => (a.health ? rank(a.health) : 3) - (b.health ? rank(b.health) : 3) || a.resourceName.localeCompare(b.resourceName))
}

function ScheduleCell({ policies }: { policies: readonly Policy[] }) {
  if (policies.length === 0) return <span className={styles.faint}>No schedule</span>
  return (
    <div className={styles.scheduleList}>
      {policies.map((policy) => (
        <StackedCell
          key={policy.id}
          primary={policy.schedule ? describeCron(policy.schedule) : "Only when started by hand"}
          secondary={`${policy.name} · ${!policy.schedule ? "No schedule" : !policy.enabled ? "Paused" : policy.next_run_at ? `Next ${formatDateTime(policy.next_run_at)}` : policy.timezone}`}
        />
      ))}
    </div>
  )
}

// The health summary from recent history: what's stored, what failed or was missed, by resource.
export function BackupsOverviewView({ backups, loading = false, destinations, missed, schedules = [], schedulesLoading = false, now, history }: BackupsOverviewViewProps) {
  const health = useMemo(() => healthByResource(backups), [backups])
  const failing = health.filter((item) => item.latest.status === "failed").length
  const partial = health.filter((item) => item.latest.status === "partial").length
  const lastSuccess = backups.find((item) => item.status === "succeeded")
  const brokenDestinations = destinations.filter((item) => item.last_test_at && item.last_test_ok === false)
  const missedCount = missed.reduce((total, event) => total + (typeof event.metadata.missed === "number" ? event.metadata.missed : 1), 0)
  const rows = useMemo(() => rowsFor(health, schedules), [health, schedules])
  // The figures carry the counts; the line says only what they can't: that all is well, or that nothing is stored.
  const calm = !failing && !partial && !missedCount && !brokenDestinations.length

  return (
    <div className={styles.page}>
      <div className={styles.summary} role="group" aria-label="Backup health">
        <Figure value={String(health.length)} label={health.length === 1 ? "resource backed up" : "resources backed up"} />
        <Figure value={String(failing)} label="failing now" tone={failing ? "bad" : undefined} />
        <Figure value={String(partial)} label="missing a copy" tone={partial ? "warn" : undefined} />
        <Figure value={String(missedCount)} label="missed this week" tone={missedCount ? "warn" : undefined} />
      </div>
      {calm || brokenDestinations.length ? (
        <div className={styles.lines}>
          {calm ? <Status tone={lastSuccess ? "success" : "idle"} label={lastSuccess ? `All good. Last backup stored ${relativeIn(lastSuccess.finished_at ?? lastSuccess.created_at, now)}.` : "Nothing stored yet."} /> : null}
          {brokenDestinations.length ? (
            <span>
              <Status tone="warning" label={`${brokenDestinations.map((item) => item.name).join(", ")} failed ${brokenDestinations.length === 1 ? "its" : "their"} last connection test.`} />{" "}
              <Link className="link" {...backupRoutes.destinations}>
                Destinations
              </Link>
            </span>
          ) : null}
        </div>
      ) : null}
      <Section id="by-resource" title="Resources" description={rows.length ? String(rows.length) : undefined}>
        <DataTable<Row>
          label="Backups by resource"
          rows={rows}
          rowKey={(row) => row.key}
          loading={loading || schedulesLoading}
          empty="No backups or schedules yet."
          rowLink={(row) => (row.resourceId ? backupRoutes.resource(row.resourceId) : backupRoutes.backup(row.health!.latest.id))}
          columns={[
            { key: "resource", header: "Resource", cell: (row) => <StackedCell primary={<span translate="no">{row.resourceName}</span>} secondary={row.resourceId ? undefined : "Deleted"} /> },
            { key: "schedule", header: "Schedule", hideOnNarrow: true, cell: (row) => <ScheduleCell policies={row.policies} /> },
            {
              key: "status",
              header: "Last backup",
              cell: (row) => {
                if (!row.health) {
                  // Its backups aren't among the recent ones loaded here: the schedules still know the newest.
                  const newest = newestPolicyBackup(row.policies)
                  if (!newest) return <Status tone="idle" label="Never stored" />
                  const line = summaryLine(newest, (value) => relativeIn(value, now))
                  return <Status tone={line.tone} label={line.label} />
                }
                const line = healthLine(row.health, now)
                const stored = row.health.lastSuccess
                const note = [
                  stored && line.tone !== "success" && line.tone !== "progress" ? `Last stored ${formatDateTime(stored.finished_at ?? stored.created_at)}` : null,
                  row.health.failures ? `${plural(row.health.failures, "backup")} failed since` : null,
                ].filter(Boolean)
                return <StackedCell primary={<Status tone={line.tone} label={line.label} />} secondary={note.length ? note.join(" · ") : undefined} />
              },
            },
          ]}
        />
      </Section>
      {missed.length ? (
        <Section id="missed" title="Missed backups" description="Last 7 days">
          <DataTable<AuditEvent>
            label="Missed backups"
            dense
            rows={missed}
            rowKey={(row) => row.id}
            columns={[
              { key: "when", header: "When", cell: (row) => <time dateTime={row.occurred_at}>{formatRelative(row.occurred_at, now)}</time> },
              { key: "resource", header: "Resource", cell: (row) => <StackedCell primary={<span translate="no">{row.target.label || "—"}</span>} secondary={typeof row.metadata.policy === "string" ? row.metadata.policy : undefined} /> },
              { key: "why", header: "Reason", muted: true, cell: (row) => (typeof row.metadata.reason === "string" ? sentence(row.metadata.reason) : "—") },
            ]}
          />
        </Section>
      ) : null}
      {history}
    </div>
  )
}

function rank(item: ResourceHealth): number {
  switch (item.latest.status) {
    case "failed":
      return 0
    case "partial":
      return 1
    case "running":
    case "queued":
      return 2
    default:
      return item.lastSuccess ? 4 : 3
  }
}

function Figure({ value, label, tone }: { value: string; label: string; tone?: "bad" | "warn" }) {
  return (
    <div className={styles.figure}>
      <span className={styles.figureValue} data-tone={tone}>
        {value}
      </span>
      <span className={styles.figureLabel}>{label}</span>
    </div>
  )
}

// "Create schedule" from the overview: choose the resource, then its backups page opens with the form.
function PickResourceDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate()
  const form = useAppForm({
    defaultValues: { place: { projectId: null, environmentId: null } as Place, resource_id: null as string | null },
    onSubmit: ({ value }) => {
      if (value.resource_id) navigate(backupRoutes.resource(value.resource_id, { new: "1" }))
    },
  })
  const { place, resource_id: resourceId } = useSelector(form.store, (state) => state.values)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title="Create schedule"
      description="Choose what to back up: a database, a storage volume or an app with its own storage."
      submitLabel="Continue"
      submitDisabled={!resourceId}
      onSubmit={() => (resourceId ? submitDialog(form) : false)}
    >
      <EnvironmentPicker value={place} onChange={(next) => { form.setFieldValue("place", next); form.setFieldValue("resource_id", null) }} />
      <ResourceSelect environmentId={place.environmentId} value={resourceId} onChange={(resource) => form.setFieldValue("resource_id", resource?.id ?? null)} filter={canBackUp} />
    </TaskDialog>
  )
}
