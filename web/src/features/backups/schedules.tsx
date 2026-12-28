import { Switch, SwitchThumb } from "@ui-sdk/react/switch"
import { useSelector } from "@tanstack/react-form"
import { useMemo, useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { Disclosure } from "@/components/ui/disclosure"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, NumberField, Segmented, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import formStyles from "@/components/ui/forms.module.css"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useIsPhone } from "@/lib/media"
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

export const SNAPSHOT_NOTE = "A cluster snapshot stays in the Kubernetes cluster, usually on the same storage. It restores quickly but isn’t an off-site backup."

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
  if (policy.source === "database") return "Database export"
  return `${policy.method === "snapshot" ? "Cluster snapshot" : "Copy of the files"} in ${policy.volume ?? "the volume"}`
}

function LastBackup({ policy, now }: { policy: Policy; now?: number }) {
  const backup = policy.last_backup
  if (!backup) return <span className={styles.faint}>Never</span>
  const status = backupStatus({ status: backup.status, method: policy.method, copies: [], kubernetes: null, error: null, pruned_at: null })
  const label = backup.status === "succeeded" ? "Stored" : backup.status === "partial" ? "Missing a copy" : status.label
  return <Status className={styles.scheduleStatus} tone={status.tone} label={label} detail={formatRelative(backup.created_at, now)} />
}

function ScheduleTime({ policy }: { policy: Policy }) {
  const { schedule, enabled, next_run_at, timezone } = policy
  return (
    <StackedCell
      primary={schedule ? describeCron(schedule) : "Only when started by hand"}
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
      announce(`Backing up ${resource.name}`)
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
          { key: "keep", header: "Keeps", cell: (row) => retentionWords(row.retention), muted: true, hideOnNarrow: true },
          { key: "where", header: "Destinations", cell: (row) => (row.method === "snapshot" ? "In the cluster" : names(row.destination_ids)), muted: true, hideOnNarrow: true },
          {
            key: "last",
            header: "Last backup",
            hideOnNarrow: true,
            cell: (row) => <LastBackup policy={row} now={now} />,
          },
          {
            key: "enabled",
            header: "Active",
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
          description="It stops running. Backups it made stay until you delete them; they are no longer cleaned up automatically."
          confirmLabel="Delete schedule"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/backup-policies/${deleting.id}`)
            announce(`Deleted ${deleting.name}`)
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
  destination_ids: string[]
  retention: Retention
  restore_test: boolean
  // In minutes here.
  missed_after_seconds: number | null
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
      destination_ids: [...policy.destination_ids],
      retention: { ...policy.retention },
      restore_test: policy.restore_test,
      missed_after_seconds: Math.round(policy.missed_after_seconds / 60),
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
    destination_ids: destinations.length === 1 ? [destinations[0]!.id] : [],
    retention: { ...defaultRetention },
    restore_test: false,
    missed_after_seconds: 60,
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
  if (form.source === "volume" && resource.kind !== "volume" && !form.volume) out.volume = "Choose the storage volume to back up."
  if (form.method === "archive" && form.destination_ids.length === 0) out.destination_ids = "Choose at least one destination."
  if (form.destination_ids.length > 10) out.destination_ids = "At most 10 destinations."
  const retention = retentionProblem(form.retention)
  for (const [key, message] of Object.entries(retention)) out[`retention/${key}`] = message
  if (form.missed_after_seconds === null || form.missed_after_seconds < 1 || form.missed_after_seconds > 1440) out.missed_after_seconds = "Enter 1 to 1440 minutes."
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
    restore_test: form.method === "archive" ? form.restore_test : false,
    missed_after_seconds: (form.missed_after_seconds ?? 60) * 60,
    destination_ids: form.method === "archive" ? form.destination_ids : [],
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
  // Kept from when it opened: the schedule and the destinations behind the dialog are polled.
  const [defaultValues] = useState(() => initialForm(resource, policy, destinations))
  // The four counts are one field of the form; the server's errors name each.
  const [retentionErrors, setRetentionErrors] = useState<FieldErrors>({})
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      setRetentionErrors({})
      try {
        const body = requestFrom(value, resource)
        if (policy) await api.patch(`/backup-policies/${policy.id}`, body)
        else await api.post(`/resources/${resource.id}/backup-policies`, body)
        announce(policy ? `Saved ${body.name}` : `Created ${body.name}`)
        await invalidate(`/resources/${resource.id}/backup-policies`)
      } catch (caught) {
        setRetentionErrors(pathErrors(caught))
        throw caught
      }
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const [touched, setTouched] = useState(false)
  const timezones = useTimeZones()
  const volumes = volumesOf(resource)
  // Once submitted, what's wrong follows the typing.
  const live: FieldErrors = touched ? scheduleProblems(values, resource) : {}
  const missedInvalid = useSelector(form.store, (state) => Boolean(state.fieldMeta.missed_after_seconds?.errors.length))
  const snapshot = values.source === "volume" && values.method === "snapshot"
  const scheduleHint = values.scheduled && !cronProblem(values.schedule) ? `${describeCron(values.schedule)}, ${values.timezone}` : "Minute, hour, day, month, weekday. 0 3 * * * is every day at 03:00."

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={policy ? `Edit ${policy.name}` : `New schedule for ${resource.name}`}
      description={resource.kind === "database" ? "The database keeps running while it’s exported." : "The app keeps running while its files are copied, so the copy is as it would be after a sudden restart."}
      submitLabel={policy ? "Save schedule" : "Create schedule"}
      onSubmit={() => {
        setTouched(true)
        if (Object.keys(scheduleProblems(values, resource)).length) return false
        return submitDialog(form, { errorsFor: pathErrors })
      }}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" error={live.name} name="schedule-name" placeholder="nightly" autoFocus={!policy} />}</form.AppField>

      {resource.kind === "database" ? (
        <form.AppField name="source">
          {(field) => (
            <field.Box label="What to back up" description={values.source === "database" ? "An export made with the database’s own tool." : "A compressed copy of the database’s data folder."}>
              <Segmented
                aria-label="What to back up"
                value={values.source}
                disabled={Boolean(policy)}
                onValueChange={(value) => {
                  field.handleChange(value as SourceKind)
                  if (value === "database") form.setFieldValue("method", "archive")
                }}
                options={[
                  { value: "database", label: "Database export" },
                  { value: "volume", label: "Copy of the files" },
                ]}
              />
            </field.Box>
          )}
        </form.AppField>
      ) : resource.kind !== "volume" ? (
        <form.AppField name="volume">
          {(field) => (
            <field.Box label="Storage volume" error={live.volume} description="One of this app’s own storage volumes. Shared storage is backed up from its own page.">
              <SelectInput options={volumes.map((name) => ({ value: name, label: name }))} value={values.volume} onValueChange={(value) => field.handleChange(value)} placeholder="Choose a storage volume" disabled={Boolean(policy)} />
            </field.Box>
          )}
        </form.AppField>
      ) : null}

      {values.source === "volume" && kubernetes ? (
        <form.AppField name="method">
          {(field) => (
            <field.Segments
              label="Method"
              description={snapshot ? SNAPSHOT_NOTE : "Compressed, encrypted and written to your destinations."}
              options={[
                { value: "archive", label: "Copy of the files" },
                { value: "snapshot", label: "Cluster snapshot" },
              ]}
            />
          )}
        </form.AppField>
      ) : null}

      <form.AppField name="scheduled">{(field) => <field.Switch label="Run on a schedule" description={values.scheduled ? undefined : "Runs only when someone starts it."} />}</form.AppField>
      {values.scheduled ? (
        <div className={styles.formRow}>
          <form.AppField name="schedule">
            {(field) => <field.Text label="Schedule" description={scheduleHint} error={live.schedule} mono placeholder="0 3 * * *" spellCheck={false} name="schedule-cron" />}
          </form.AppField>
          <form.AppField name="timezone">
            {(field) => (
              <field.Box label="Time zone" error={live.timezone}>
                <ComboInput options={timezones} value={values.timezone} onValueChange={(value) => field.handleChange(value ?? "UTC")} placeholder="UTC" />
              </field.Box>
            )}
          </form.AppField>
        </div>
      ) : null}

      {snapshot ? null : (
        <form.AppField name="destination_ids">
          {(field) => {
            const problem = field.state.meta.errors[0] ?? live.destination_ids
            return (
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
                          checked={field.state.value.includes(destination.id)}
                          onCheckedChange={(checked) => field.handleChange((ids) => (checked ? [...ids, destination.id] : ids.filter((id) => id !== destination.id)))}
                        />
                      )
                    })}
                  </div>
                )}
                {problem ? (
                  <p className={formStyles.error} role="alert">
                    {problem}
                  </p>
                ) : null}
              </fieldset>
            )
          }}
        </form.AppField>
      )}

      <RetentionFields value={values.retention} onChange={(retention) => form.setFieldValue("retention", retention)} errors={{ ...retentionErrors, ...live }} />

      <Disclosure title="More options" summary={values.restore_test ? "Tests every backup" : undefined} defaultOpen={values.restore_test} invalid={missedInvalid || Boolean(live.missed_after_seconds)}>
        {snapshot ? null : (
          <form.AppField name="restore_test">
            {(field) => <field.Switch label="Test every backup" description="Restores each backup into a temporary copy to check that it opens. Uses extra server resources." />}
          </form.AppField>
        )}
        <form.AppField name="missed_after_seconds">
          {(field) => (
            <field.Number
              label="Report as missed after"
              error={live.missed_after_seconds}
              description="If a backup hasn’t started by then, it’s recorded as missed."
              unit="minutes"
              min={1}
              max={1440}
              format={{ useGrouping: false, maximumFractionDigits: 0 }}
            />
          )}
        </form.AppField>
      </Disclosure>
    </TaskDialog>
  )
}

export function RetentionFields({ value, onChange, errors, minLast = 0 }: { value: Retention; onChange: (next: Retention) => void; errors: FieldErrors; minLast?: number }) {
  const field = (key: keyof Retention) => errors[`retention/${key}`] ?? errors[key]
  // On a phone the cells are narrow and the labels already say what is counted.
  const phone = useIsPhone()
  const number = (key: keyof Retention, label: string, unit: string) => (
    <FormField label={label} error={field(key)}>
      <NumberField unit={phone ? undefined : unit} value={value[key]} onValueChange={(next: number | null) => onChange({ ...value, [key]: next ?? 0 })} min={key === "keep_last" ? minLast : 0} max={1000} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
    </FormField>
  )
  return (
    <fieldset className={styles.fieldset}>
      <legend className={styles.legend}>How many to keep</legend>
      <div className={styles.retention}>
        {number("keep_last", "Most recent", "backups")}
        {number("keep_daily", "Daily", "days")}
        {number("keep_weekly", "Weekly", "weeks")}
        {number("keep_monthly", "Monthly", "months")}
      </div>
      <p className={styles.note}>Daily, weekly and monthly keep the newest backup of each day, week or month. A backup is kept while any one of these keeps it.</p>
    </fieldset>
  )
}
