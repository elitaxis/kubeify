"use client"

import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { SelectInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { AuditEvent, AuditPage, Resource } from "@/lib/api/types"
import { apiKey, useApi, useNow, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { useDestinations } from "./destinations"
import { BackupsFrame } from "./frame"
import { BackupsTable } from "./history"
import { EnvironmentPicker, ResourceSelect, type Place } from "./pickers"
import { describeCron } from "@/features/resources/cron-jobs"
import { backupRoutes, backupStatus, healthByResource, healthLine, relativeIn, running, type Backup, type BackupList, type Destination, type Policy, type PolicyList, type ResourceHealth } from "./model"
import { canBackUp } from "./schedules"
import styles from "./backups.module.css"

const statusFilters = [
  { value: "", label: "Any status" },
  { value: "succeeded", label: "Stored" },
  { value: "partial", label: "Partly stored" },
  { value: "failed", label: "Failed" },
  { value: "running", label: "Running" },
]

const HOUR = 3_600_000
const WEEK = 7 * 86_400_000

export function BackupsOverviewScreen() {
  const { org, permissions } = useWorkspace()
  const router = useRouter()
  const [status, setStatus] = useState("")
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
      ? { label: "Add destination", onAction: () => router.push(`${backupRoutes.destinations}?new=1` as Route) }
      : { label: "Add destination", unavailableReason: "Ask someone who manages providers in this org to add one." }
    : canSchedule
      ? { label: "Create schedule", onAction: () => setPicking(true) }
      : { label: "Create schedule", unavailableReason: "You can see backups here but not schedule them." }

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
            ? "Add S3-compatible storage, SFTP, a server’s disk or another server to keep encrypted copies."
            : "Schedule backups of a database, a volume or an app’s data. They show here as they run."}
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
              actions={<SelectInput aria-label="Status" options={statusFilters} value={status} onValueChange={(value) => { setStatus(value ?? ""); setPages([]) }} />}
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

// The health summary from recent history: what's stored, what failed or was missed, by resource.
export function BackupsOverviewView({ backups, loading = false, destinations, missed, schedules = [], schedulesLoading = false, now, history }: BackupsOverviewViewProps) {
  const health = useMemo(() => healthByResource(backups), [backups])
  const failing = health.filter((item) => item.latest.status === "failed").length
  const partial = health.filter((item) => item.latest.status === "partial").length
  const lastSuccess = backups.find((item) => item.status === "succeeded")
  const brokenDestinations = destinations.filter((item) => item.last_test_at && item.last_test_ok === false)
  const missedCount = missed.reduce((total, event) => total + (typeof event.metadata.missed === "number" ? event.metadata.missed : 1), 0)
  const attention = [...health].sort((a, b) => rank(a) - rank(b) || a.resourceName.localeCompare(b.resourceName))

  return (
    <div className={styles.page}>
      <div className={styles.summary} role="group" aria-label="Backup health">
        <Figure value={String(health.length)} label={health.length === 1 ? "resource backed up" : "resources backed up"} />
        <Figure value={String(failing)} label={failing === 1 ? "failing now" : "failing now"} />
        <Figure value={String(partial)} label="partly stored" />
        <Figure value={String(missedCount)} label="missed this week" />
      </div>
      <div className={styles.lines}>
        <Status
          tone={failing ? "danger" : partial || missedCount || brokenDestinations.length ? "warning" : "success"}
          label={
            failing
              ? `${plural(failing, "resource")} ${failing === 1 ? "has" : "have"} a failed last backup.`
              : partial
                ? `${plural(partial, "resource")} ${partial === 1 ? "is" : "are"} missing a copy.`
                : missedCount
                  ? `${plural(missedCount, "scheduled backup")} didn’t run this week.`
                  : lastSuccess
                    ? `All good. Last backup stored ${relativeIn(lastSuccess.finished_at ?? lastSuccess.created_at, now)}.`
                    : "Nothing stored yet."
          }
        />
        {brokenDestinations.length ? (
          <span>
            <Status tone="warning" label={`${brokenDestinations.map((item) => item.name).join(", ")} failed ${brokenDestinations.length === 1 ? "its" : "their"} last connection test.`} />{" "}
            <Link className="link" href={backupRoutes.destinations}>
              Destinations
            </Link>
          </span>
        ) : null}
      </div>
      <Section id="by-resource" title="By resource" description={health.length ? String(health.length) : undefined}>
        <DataTable<ResourceHealth>
          label="Backup health by resource"
          rows={attention}
          rowKey={(row) => row.resourceId ?? row.resourceName}
          loading={loading}
          empty="No backups in the recent history."
          rowHref={(row) => (row.resourceId ? backupRoutes.resource(row.resourceId) : backupRoutes.backup(row.latest.id))}
          columns={[
            { key: "resource", header: "Resource", cell: (row) => <StackedCell primary={<span translate="no">{row.resourceName}</span>} secondary={row.resourceId ? undefined : "Deleted"} /> },
            {
              key: "status",
              header: "Status",
              cell: (row) => {
                const line = healthLine(row, now)
                return <Status tone={line.tone} label={line.label} />
              },
            },
            {
              key: "stored",
              header: "Last stored",
              hideOnNarrow: true,
              muted: true,
              cell: (row) => (row.lastSuccess ? <time dateTime={row.lastSuccess.created_at}>{formatDateTime(row.lastSuccess.finished_at ?? row.lastSuccess.created_at)}</time> : "Never"),
            },
            { key: "failures", header: "Failed since", align: "end", hideOnNarrow: true, cell: (row) => (row.failures ? plural(row.failures, "backup") : <span className={styles.faint}>—</span>) },
          ]}
        />
      </Section>
      <Section id="schedules" title="Schedules" description={schedules.length ? String(schedules.length) : undefined}>
        <DataTable<Policy>
          label="Backup schedules in this organization"
          rows={schedules}
          rowKey={(row) => row.id}
          loading={schedulesLoading}
          empty="No schedules yet."
          rowHref={(row) => backupRoutes.resource(row.resource_id)}
          columns={[
            { key: "resource", header: "Resource", cell: (row) => <StackedCell primary={<span translate="no">{row.resource_name || "—"}</span>} secondary={row.name} /> },
            {
              key: "when",
              header: "When",
              cell: (row) => <StackedCell primary={row.schedule ? describeCron(row.schedule) : "On demand only"} secondary={row.schedule ? (row.enabled ? (row.next_run_at ? `Next ${formatDateTime(row.next_run_at)}` : row.timezone) : "Paused") : undefined} />,
            },
            {
              key: "last",
              header: "Last backup",
              hideOnNarrow: true,
              cell: (row) => {
                if (!row.last_backup) return <span className={styles.faint}>Never</span>
                const status = backupStatus({ status: row.last_backup.status, method: row.method, copies: [], kubernetes: null, error: null, pruned_at: null })
                const label = row.last_backup.status === "succeeded" ? "Stored" : row.last_backup.status === "partial" ? "Partly stored" : status.label
                return <Status tone={status.tone} label={label} detail={formatRelative(row.last_backup.created_at, now)} />
              },
            },
          ]}
        />
      </Section>
      {missed.length ? (
        <Section id="missed" title="Missed schedules" description="last 7 days">
          <DataTable<AuditEvent>
            label="Missed schedules"
            dense
            rows={missed}
            rowKey={(row) => row.id}
            columns={[
              { key: "when", header: "When", cell: (row) => <time dateTime={row.occurred_at}>{formatRelative(row.occurred_at, now)}</time> },
              { key: "resource", header: "Resource", cell: (row) => <StackedCell primary={<span translate="no">{row.target.label || "—"}</span>} secondary={typeof row.metadata.policy === "string" ? row.metadata.policy : undefined} /> },
              { key: "why", header: "Why", muted: true, cell: (row) => (typeof row.metadata.reason === "string" ? row.metadata.reason : "—") },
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

function Figure({ value, label }: { value: string; label: string }) {
  return (
    <div className={styles.figure}>
      <span className={styles.figureValue}>{value}</span>
      <span className={styles.figureLabel}>{label}</span>
    </div>
  )
}

// "Create schedule" from the overview: choose the resource, then its backups page opens with the form.
function PickResourceDialog({ onClose }: { onClose: () => void }) {
  const router = useRouter()
  const [place, setPlace] = useState<Place>({ projectId: null, environmentId: null })
  const [resource, setResource] = useState<Resource | null>(null)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title="Create schedule"
      description="Choose what to back up: a database, a volume, or an app or service with volumes."
      submitLabel="Continue"
      submitDisabled={!resource}
      onSubmit={() => {
        if (!resource) return false
        router.push(`${backupRoutes.resource(resource.id)}?new=1` as Route)
      }}
    >
      <EnvironmentPicker value={place} onChange={(next) => { setPlace(next); setResource(null) }} />
      <ResourceSelect environmentId={place.environmentId} value={resource?.id ?? null} onChange={setResource} filter={canBackUp} />
    </TaskDialog>
  )
}
