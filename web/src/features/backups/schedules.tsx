"use client"

import { Plus } from "lucide-react"
import { useMemo, useState } from "react"
import { Switch, SwitchThumb } from "@ui-sdk/react/switch"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, NumberField, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import formStyles from "@/components/ui/forms.module.css"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { formatDateTime, formatRelative } from "@/lib/format"
import { cronProblem, describeCron } from "@/features/resources/cron-jobs"
import { pathErrors, type FieldErrors } from "@/features/resources/spec-fields"
import {
  backupStatus,
  defaultRetention,
  lastTest,
  retentionProblem,
  retentionWords,
  type BackupMethod,
  type Destination,
  type Policy,
  type PolicyRequest,
  type Retention,
  type SourceKind,
} from "./model"
import styles from "./backups.module.css"

export const SNAPSHOT_NOTE = "Snapshots stay in the cluster, usually on the same storage. They are quick restore points, not off-site backups."

function zones(): string[] {
  try {
    return Intl.supportedValuesOf("timeZone")
  } catch {
    return ["UTC"]
  }
}

export function useTimeZones() {
  return useMemo(() => {
    const list = zones()
    return (list.includes("UTC") ? list : ["UTC", ...list]).map((zone) => ({ value: zone, label: zone }))
  }, [])
}

// The volumes a schedule can archive: a database's data volume, an app's own (not shared) volumes, a volume resource itself.
export function volumesOf(resource: Resource): string[] {
  if (resource.kind === "volume") return [resource.slug]
  if (resource.kind === "database") return ["data"]
  return (resource.spec.volumes ?? []).filter((volume) => !volume.shared).map((volume) => volume.name)
}

export function canBackUp(resource: Resource): boolean {
  return resource.kind === "database" || resource.kind === "volume" || volumesOf(resource).length > 0
}

export function policyWhat(policy: Pick<Policy, "source" | "volume" | "method">): string {
  if (policy.source === "database") return "Database dump"
  return `${policy.method === "snapshot" ? "Snapshot" : "Archive"} of ${policy.volume ?? "volume"}`
}

function LastBackup({ policy, now }: { policy: Policy; now?: number }) {
  const backup = policy.last_backup
  if (!backup) return <span className={styles.faint}>Never</span>
  const status = backupStatus({ status: backup.status, method: policy.method, copies: [], kubernetes: null, error: null, pruned_at: null })
  const label = backup.status === "succeeded" ? "Stored" : backup.status === "partial" ? "Partly stored" : status.label
  return <Status className={styles.scheduleStatus} tone={status.tone} label={label} detail={formatRelative(backup.created_at, now)} />
}

function ScheduleTime({ policy }: { policy: Policy }) {
  const { schedule, enabled, next_run_at, timezone } = policy
  return (
    <StackedCell
      primary={schedule ? describeCron(schedule) : "On demand only"}
      secondary={schedule ? (enabled && next_run_at ? `Next ${formatDateTime(next_run_at)} · ${timezone}` : enabled ? timezone : "Paused") : undefined}
    />
  )
}

export interface SchedulesSectionProps {
  resource: Resource
  policies: readonly Policy[]
  loading: boolean
  destinations: readonly Destination[]
  kubernetes: boolean
  canManage: boolean
  canRun: boolean
  now?: number
  // Controlled so a link can arrive with the form open (?new=1).
  creating: boolean
  onCreatingChange: (creating: boolean) => void
}

export function SchedulesSection({ resource, policies, loading, destinations, kubernetes, canManage, canRun, now, creating, onCreatingChange }: SchedulesSectionProps) {
  const [editing, setEditing] = useState<Policy | null>(null)
  const [deleting, setDeleting] = useState<Policy | null>(null)
  const key = `/resources/${resource.id}/backup-policies`
  const names = (ids: readonly string[]) => ids.map((id) => destinations.find((item) => item.id === id)?.name ?? "deleted destination").join(", ")

  const setEnabled = async (policy: Policy, enabled: boolean) => {
    try {
      await api.patch(`/backup-policies/${policy.id}`, { enabled })
      await invalidate(key)
    } catch (caught) {
      notify.error(`Couldn’t ${enabled ? "turn on" : "pause"} ${policy.name}`, { description: errorMessage(caught) })
    }
  }
  const runNow = async (policy: Policy) => {
    try {
      await api.post(`/backup-policies/${policy.id}/run`)
      notify.success(`Backing up ${resource.name}`, { description: `${policy.name} started. Progress shows in the history below.` })
      await invalidate(key, `/resources/${resource.id}/backups`)
    } catch (caught) {
      notify.error(`Couldn’t start ${policy.name}`, { description: errorMessage(caught) })
    }
  }

  return (
    <Section
      id="schedules"
      title="Schedules"
      description={policies.length ? String(policies.length) : undefined}
      actions={
        canManage ? (
          <Button size="sm" onClick={() => onCreatingChange(true)}>
            <Plus aria-hidden="true" />
            New schedule
          </Button>
        ) : undefined
      }
    >
      <DataTable<Policy>
        label="Schedules"
        rows={policies}
        rowKey={(row) => row.id}
        loading={loading}
        empty={canManage ? "No schedules. Add one to back this up automatically." : "No schedules."}
        onRowSelect={canManage ? (row) => setEditing(row) : undefined}
        columns={[
          {
            key: "name",
            header: "Schedule",
            cell: (row) => (
              <>
                <StackedCell primary={row.name} secondary={policyWhat(row)} />
                <span className={styles.scheduleTime}>
                  <ScheduleTime policy={row} />
                  <span>
                    <span className="visually-hidden">Last backup </span>
                    <LastBackup policy={row} now={now} />
                  </span>
                </span>
              </>
            ),
          },
          {
            key: "when",
            header: "When",
            hideOnNarrow: true,
            cell: (row) => <ScheduleTime policy={row} />,
          },
          { key: "keep", header: "Retention", cell: (row) => retentionWords(row.retention), muted: true, hideOnNarrow: true },
          { key: "where", header: "Destinations", cell: (row) => (row.method === "snapshot" ? "In the cluster" : names(row.destination_ids)), muted: true, hideOnNarrow: true },
          {
            key: "last",
            header: "Last backup",
            hideOnNarrow: true,
            cell: (row) => <LastBackup policy={row} now={now} />,
          },
          {
            key: "enabled",
            header: "On",
            cell: (row) => (
              <Switch className={[formStyles.switch, styles.scheduleSwitch].join(" ")} checked={row.enabled} disabled={!canManage || !row.schedule} aria-label={`${row.name} on schedule`} onCheckedChange={(checked: boolean) => void setEnabled(row, checked)}>
                <SwitchThumb className={formStyles.thumb} />
              </Switch>
            ),
          },
          {
            key: "actions",
            header: "",
            align: "end",
            width: "3rem",
            cell: (row) => (
              <ActionMenu
                label={`Actions for ${row.name}`}
                items={[
                  ...(canRun ? [{ id: "run", label: "Run now", onSelect: () => void runNow(row) }] : []),
                  ...(canManage
                    ? [
                        { id: "edit", label: "Edit…", onSelect: () => setEditing(row) },
                        { id: "delete", label: "Delete…", danger: true, separated: true, onSelect: () => setDeleting(row) },
                      ]
                    : []),
                ]}
              />
            ),
          },
        ]}
      />
      {creating || editing ? (
        <ScheduleDialog
          key={editing?.id ?? "new"}
          resource={resource}
          policy={editing}
          destinations={destinations}
          kubernetes={kubernetes}
          onClose={() => {
            setEditing(null)
            onCreatingChange(false)
          }}
        />
      ) : null}
      {deleting ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          title={`Delete ${deleting.name}?`}
          description="It stops running. Backups it made stay until you delete them; retention no longer removes them."
          confirmLabel="Delete schedule"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/backup-policies/${deleting.id}`)
            notify.success(`Deleted ${deleting.name}`)
            setDeleting(null)
            await invalidate(key)
          }}
        />
      ) : null}
    </Section>
  )
}

interface ScheduleForm {
  name: string
  source: SourceKind
  volume: string | null
  method: BackupMethod
  scheduled: boolean
  schedule: string
  timezone: string
  destinationIds: string[]
  retention: Retention
  restoreTest: boolean
  missedMinutes: number | null
  enabled: boolean
}

function initialForm(resource: Resource, policy: Policy | null, destinations: readonly Destination[]): ScheduleForm {
  const volumes = volumesOf(resource)
  if (policy) {
    return {
      name: policy.name,
      source: policy.source,
      volume: policy.volume ?? null,
      method: policy.method,
      scheduled: policy.schedule !== null && policy.schedule !== undefined,
      schedule: policy.schedule ?? "0 3 * * *",
      timezone: policy.timezone,
      destinationIds: [...policy.destination_ids],
      retention: { ...policy.retention },
      restoreTest: policy.restore_test,
      missedMinutes: Math.round(policy.missed_after_seconds / 60),
      enabled: policy.enabled,
    }
  }
  return {
    name: "nightly",
    source: resource.kind === "database" ? "database" : "volume",
    volume: resource.kind === "database" ? null : (volumes[0] ?? null),
    method: "archive",
    scheduled: true,
    schedule: "0 3 * * *",
    timezone: "UTC",
    destinationIds: destinations.length === 1 ? [destinations[0]!.id] : [],
    retention: { ...defaultRetention },
    restoreTest: false,
    missedMinutes: 60,
    enabled: true,
  }
}

export function scheduleProblems(form: ScheduleForm, resource: Resource): FieldErrors {
  const out: FieldErrors = {}
  if (!form.name.trim()) out.name = "Enter a name."
  else if (form.name.trim().length > 100) out.name = "At most 100 characters."
  if (form.scheduled) {
    const cron = cronProblem(form.schedule)
    if (cron) out.schedule = cron
  }
  if (!form.timezone) out.timezone = "Choose a time zone."
  if (form.source === "volume" && resource.kind !== "volume" && !form.volume) out.volume = "Choose the volume to archive."
  if (form.method === "archive" && form.destinationIds.length === 0) out.destination_ids = "Choose at least one destination."
  if (form.destinationIds.length > 10) out.destination_ids = "At most 10 destinations."
  const retention = retentionProblem(form.retention)
  for (const [key, message] of Object.entries(retention)) out[`retention/${key}`] = message
  if (form.missedMinutes === null || form.missedMinutes < 1 || form.missedMinutes > 1440) out.missed_after_seconds = "1–1440 minutes."
  return out
}

function requestFrom(form: ScheduleForm, resource: Resource): PolicyRequest {
  return {
    name: form.name.trim(),
    source: form.source,
    volume: form.source === "volume" && resource.kind !== "volume" ? form.volume : null,
    method: form.source === "volume" ? form.method : "archive",
    schedule: form.scheduled ? form.schedule.trim() : null,
    timezone: form.timezone,
    enabled: form.enabled,
    retention: form.retention,
    restore_test: form.method === "archive" ? form.restoreTest : false,
    missed_after_seconds: (form.missedMinutes ?? 60) * 60,
    destination_ids: form.method === "archive" ? form.destinationIds : [],
  }
}

export function ScheduleDialog({
  resource,
  policy,
  destinations,
  kubernetes,
  onClose,
}: {
  resource: Resource
  policy: Policy | null
  destinations: readonly Destination[]
  kubernetes: boolean
  onClose: () => void
}) {
  const [form, setForm] = useState<ScheduleForm>(() => initialForm(resource, policy, destinations))
  const [errors, setErrors] = useState<FieldErrors>({})
  const [touched, setTouched] = useState(false)
  const timezones = useTimeZones()
  const volumes = volumesOf(resource)
  const set = <K extends keyof ScheduleForm>(key: K, value: ScheduleForm[K]) => setForm((current) => ({ ...current, [key]: value }))
  const live = touched ? scheduleProblems(form, resource) : {}
  const error = (key: string) => live[key] ?? errors[key]
  const snapshot = form.source === "volume" && form.method === "snapshot"
  const scheduleHint = form.scheduled && !cronProblem(form.schedule) ? `${describeCron(form.schedule)}, ${form.timezone}` : "minute hour day month weekday, or @daily"

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={policy ? `Edit ${policy.name}` : `New schedule for ${resource.name}`}
      description={resource.kind === "database" ? "Logical dumps are consistent snapshots of the database." : "Volume archives are crash-consistent: the workload keeps running while it’s copied."}
      submitLabel={policy ? "Save schedule" : "Create schedule"}
      onSubmit={async () => {
        setTouched(true)
        const problems = scheduleProblems(form, resource)
        if (Object.keys(problems).length) return false
        setErrors({})
        try {
          const body = requestFrom(form, resource)
          if (policy) await api.patch(`/backup-policies/${policy.id}`, body)
          else await api.post(`/resources/${resource.id}/backup-policies`, body)
          notify.success(policy ? `Saved ${body.name}` : `Created ${body.name}`)
          await invalidate(`/resources/${resource.id}/backup-policies`)
        } catch (caught) {
          const byPath = pathErrors(caught)
          setErrors(byPath)
          if (Object.keys(byPath).length) return false
          throw caught
        }
      }}
    >
      <FormField label="Name" error={error("name")}>
        <TextInput value={form.name} onValueChange={(value: string) => set("name", value)} name="schedule-name" placeholder="nightly" autoFocus={!policy} />
      </FormField>

      {resource.kind === "database" ? (
        <FormField label="What" description={form.source === "database" ? "A logical dump (pg_dump, mysqldump, mongodump, Redis RDB)." : "A tar archive of the data volume."}>
          <Segmented
            aria-label="What"
            value={form.source}
            disabled={Boolean(policy)}
            onValueChange={(value) => {
              set("source", value as SourceKind)
              if (value === "database") set("method", "archive")
            }}
            options={[
              { value: "database", label: "Database dump" },
              { value: "volume", label: "Data volume" },
            ]}
          />
        </FormField>
      ) : resource.kind !== "volume" ? (
        <FormField label="Volume" error={error("volume")} description="One of this resource’s own volumes. Back up shared volumes from their volume resource.">
          <SelectInput options={volumes.map((name) => ({ value: name, label: name }))} value={form.volume} onValueChange={(value) => set("volume", value)} placeholder="Choose a volume" disabled={Boolean(policy)} />
        </FormField>
      ) : null}

      {form.source === "volume" && kubernetes ? (
        <FormField label="Method" error={error("method")} description={snapshot ? SNAPSHOT_NOTE : "Compressed, encrypted and written to your destinations."}>
          <Segmented
            aria-label="Method"
            value={form.method}
            onValueChange={(value) => set("method", value as BackupMethod)}
            options={[
              { value: "archive", label: "Archive" },
              { value: "snapshot", label: "CSI snapshot" },
            ]}
          />
        </FormField>
      ) : null}

      <SwitchField label="Run on a schedule" description={form.scheduled ? undefined : "Only when someone runs it."} checked={form.scheduled} onCheckedChange={(checked: boolean) => set("scheduled", checked)} />
      {form.scheduled ? (
        <div className={styles.formRow}>
          <FormField label="Schedule" description={scheduleHint} error={error("schedule")}>
            <TextInput mono value={form.schedule} onValueChange={(value: string) => set("schedule", value)} placeholder="0 3 * * *" spellCheck={false} name="schedule-cron" />
          </FormField>
          <FormField label="Time zone" error={error("timezone")}>
            <ComboInput options={timezones} value={form.timezone} onValueChange={(value) => set("timezone", value ?? "UTC")} placeholder="UTC" />
          </FormField>
        </div>
      ) : null}

      {snapshot ? null : (
        <fieldset className={styles.fieldset}>
          <legend className={styles.legend}>Destinations</legend>
          {destinations.length === 0 ? (
            <Notice tone="warning" title="No destination yet.">
              Add one under Backups → Destinations first.
            </Notice>
          ) : (
            <div className={styles.checks}>
              {destinations.map((destination) => {
                const test = lastTest(destination)
                return (
                  <CheckboxField
                    key={destination.id}
                    label={destination.name}
                    description={`${test.label}${test.detail ? `, ${test.detail.toLowerCase()}` : ""}`}
                    checked={form.destinationIds.includes(destination.id)}
                    onCheckedChange={(checked) => set("destinationIds", checked ? [...form.destinationIds, destination.id] : form.destinationIds.filter((id) => id !== destination.id))}
                  />
                )
              })}
            </div>
          )}
          {error("destination_ids") ? (
            <p className={formStyles.error} role="alert">
              {error("destination_ids")}
            </p>
          ) : null}
        </fieldset>
      )}

      <RetentionFields value={form.retention} onChange={(retention) => set("retention", retention)} errors={{ ...errors, ...live }} />

      {snapshot ? null : (
        <SwitchField
          label="Test every backup"
          description="Restores it into a throwaway container and checks that it opens. Adds load on the server."
          checked={form.restoreTest}
          onCheckedChange={(checked: boolean) => set("restoreTest", checked)}
        />
      )}
      <div className={styles.formRow}>
        <FormField label="Report missed after (minutes)" error={error("missed_after_seconds")} description="A slot that hasn’t started by then is recorded as missed.">
          <NumberField value={form.missedMinutes} onValueChange={(value: number | null) => set("missedMinutes", value)} min={1} max={1440} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
        </FormField>
      </div>
    </TaskDialog>
  )
}

export function RetentionFields({ value, onChange, errors, minLast = 0 }: { value: Retention; onChange: (next: Retention) => void; errors: FieldErrors; minLast?: number }) {
  const field = (key: keyof Retention) => errors[`retention/${key}`] ?? errors[key]
  const number = (key: keyof Retention, label: string) => (
    <FormField label={label} error={field(key)}>
      <NumberField value={value[key]} onValueChange={(next: number | null) => onChange({ ...value, [key]: next ?? 0 })} min={key === "keep_last" ? minLast : 0} max={1000} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
    </FormField>
  )
  return (
    <fieldset className={styles.fieldset}>
      <legend className={styles.legend}>Retention</legend>
      <div className={styles.retention}>
        {number("keep_last", "Keep last")}
        {number("keep_daily", "Daily")}
        {number("keep_weekly", "Weekly")}
        {number("keep_monthly", "Monthly")}
      </div>
      <p className={styles.note}>{retentionWords(value)}. A backup is kept when any rule keeps it.</p>
    </fieldset>
  )
}
