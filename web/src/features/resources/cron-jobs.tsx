"use client"

import { Plus } from "lucide-react"
import { useMemo, useState } from "react"
import { Switch, SwitchThumb } from "@ui-sdk/react/switch"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, NumberField, RadioField, SelectInput, TextInput } from "@/components/ui/forms"
import { LogViewer } from "@/components/ui/log-viewer"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Concurrency, CronJob, CronRun, CronRunLogs, ItemList } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatDateTime, formatRelative } from "@/lib/format"
import { joinCommand, splitCommand } from "./model"
import { useResource } from "./resource-screen"
import { pathErrors, errorAt, type FieldErrors } from "./spec-fields"
import styles from "./resources.module.css"
import formStyles from "@/components/ui/forms.module.css"

const ALIASES: Record<string, string> = {
  "@yearly": "Once a year, on January 1 at midnight",
  "@annually": "Once a year, on January 1 at midnight",
  "@monthly": "On the first of every month at midnight",
  "@weekly": "Every Sunday at midnight",
  "@daily": "Every day at midnight",
  "@midnight": "Every day at midnight",
  "@hourly": "Every hour, on the hour",
}
const FIELD = /^(\*|\d{1,2}(-\d{1,2})?)(\/\d{1,2})?(,(\*|\d{1,2}(-\d{1,2})?)(\/\d{1,2})?)*$/
const DOW = /^(\*|[0-7](-[0-7])?|sun|mon|tue|wed|thu|fri|sat)(\/\d)?(,([0-7](-[0-7])?|sun|mon|tue|wed|thu|fri|sat))*$/i
const days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

// A quick check before the server's: five fields (minute hour day month weekday) or an @alias.
export function cronProblem(expression: string): string | undefined {
  const text = expression.trim()
  if (!text) return "Enter a schedule."
  if (text.startsWith("@")) return ALIASES[text] ? undefined : "Unknown shortcut. Use @hourly, @daily, @weekly, @monthly or @yearly."
  const fields = text.split(/\s+/)
  if (fields.length !== 5) return "Use five parts: minute, hour, day of month, month and day of week."
  const [minute, hour, dom, month, dow] = fields as [string, string, string, string, string]
  if (!FIELD.test(minute) || !FIELD.test(hour) || !FIELD.test(dom) || !FIELD.test(month) || !DOW.test(dow)) return "One of the five parts isn’t valid."
  const outOf = (value: string, max: number) => value.split(/[,/-]/).some((part) => /^\d+$/.test(part) && Number(part) > max)
  if (outOf(minute, 59)) return "Minutes go from 0 to 59."
  if (outOf(hour, 23)) return "Hours go from 0 to 23."
  return undefined
}

export function describeCron(expression: string): string {
  const text = expression.trim()
  if (ALIASES[text]) return ALIASES[text]!
  const [minute, hour, dom, month, dow] = text.split(/\s+/)
  const pad = (value: string) => value.padStart(2, "0")
  if (minute?.startsWith("*/") && hour === "*" && dom === "*" && month === "*" && dow === "*") return `Every ${minute.slice(2)} minutes`
  if (minute === "*" && hour === "*") return "Every minute"
  if (minute && /^\d+$/.test(minute) && hour === "*" && dom === "*" && month === "*" && dow === "*") return `Every hour at :${pad(minute)}`
  if (minute && hour && /^\d+$/.test(minute) && /^\d+$/.test(hour) && month === "*") {
    const time = `${pad(hour)}:${pad(minute)}`
    if (dom === "*" && dow === "*") return `Every day at ${time}`
    if (dom === "*" && dow && /^[0-7]$/.test(dow)) return `Every ${days[Number(dow)]} at ${time}`
    if (dom === "*" && dow === "1-5") return `Weekdays at ${time}`
    if (dom && /^\d+$/.test(dom) && dow === "*") return `On day ${dom} of every month at ${time}`
  }
  return text
}

const runTone = (state: string): Tone =>
  state === "succeeded" ? "success" : state === "failed" || state === "timed_out" ? "danger" : state === "running" || state === "queued" ? "progress" : "idle"
const runLabel = (state: string) => (state === "timed_out" ? "Timed out" : state.charAt(0).toUpperCase() + state.slice(1))

function zones(): string[] {
  try {
    return Intl.supportedValuesOf("timeZone")
  } catch {
    return ["UTC"]
  }
}

const NO_JOBS = "No scheduled jobs yet. A job runs a command in this app on a schedule."

// In a settings group that already carries the heading, `bare` leaves out the section around the table.
export function CronJobs({ bare = false }: { bare?: boolean }) {
  const { resource, perms } = useResource()
  const key = `/resources/${resource.id}/cron-jobs`
  const jobs = useApi<ItemList<CronJob>>(key)
  const [editing, setEditing] = useState<CronJob | "new" | null>(null)
  const [history, setHistory] = useState<CronJob | null>(null)
  const [deleting, setDeleting] = useState<CronJob | null>(null)
  const canEdit = perms.can("resource:update")
  const canRun = perms.can("resource:operate")

  const setEnabled = async (job: CronJob, enabled: boolean) => {
    try {
      await api.patch(`/cron-jobs/${job.id}`, { enabled })
      await invalidate(key)
    } catch (caught) {
      notify.error(`Couldn’t ${enabled ? "enable" : "pause"} ${job.name}`, { description: errorMessage(caught) })
    }
  }
  const runNow = async (job: CronJob) => {
    try {
      await api.post(`/cron-jobs/${job.id}/run`)
      notify.success(`Started ${job.name}`, { action: { label: "See its runs", onAction: () => setHistory(job) } })
      await invalidate(key)
    } catch (caught) {
      notify.error(`Couldn’t start ${job.name}`, { description: errorMessage(caught) })
    }
  }

  const add = canEdit ? (
    <Button size="sm" onClick={() => setEditing("new")}>
      <Plus aria-hidden="true" />
      New job
    </Button>
  ) : undefined
  const content = (
    <>
      {jobs.error ? (
        <LoadError error={jobs.error} onRetry={() => jobs.reload()} what="scheduled jobs" />
      ) : bare && jobs.data?.items.length === 0 ? (
        <p className={styles.later}>{NO_JOBS}</p>
      ) : (
        <DataTable<CronJob>
          label="Scheduled jobs"
          rows={jobs.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={jobs.loading && !jobs.data}
          empty={NO_JOBS}
          onRowSelect={(row) => setHistory(row)}
          columns={[
            { key: "name", header: "Job", cell: (row) => <StackedCell primary={row.name} secondary={joinCommand(row.command)} mono hideSecondaryOnNarrow /> },
            { key: "schedule", header: "Schedule", cell: (row) => <StackedCell primary={describeCron(row.schedule)} secondary={row.timezone} /> },
            { key: "next", header: "Next run", cell: (row) => (row.enabled ? formatDateTime(row.next_run_at) : "Paused"), muted: true, hideOnNarrow: true },
            { key: "last", header: "Last run", cell: (row) => (row.last_run ? <Status tone={runTone(row.last_run.state)} label={runLabel(row.last_run.state)} detail={formatRelative(row.last_run.slot_at)} /> : <span className={styles.faint}>Never</span>) },
            {
              key: "enabled",
              header: "Active",
              cell: (row) => (
                <Switch className={formStyles.switch} checked={row.enabled} disabled={!canEdit} aria-label={`${row.name} enabled`} onCheckedChange={(checked: boolean) => void setEnabled(row, checked)}>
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
                    { id: "history", label: "Run history", onSelect: () => setHistory(row) },
                    ...(canEdit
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
      )}
      {bare && add ? <div className={styles.groupActions}>{add}</div> : null}
      {editing ? <CronDialog key={editing === "new" ? "new" : editing.id} job={editing === "new" ? null : editing} onClose={() => setEditing(null)} /> : null}
      {history ? <RunHistory job={history} onClose={() => setHistory(null)} canCancel={canRun} /> : null}
      {deleting ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          title={`Delete ${deleting.name}?`}
          description="It stops running. Its run history is deleted with it."
          confirmLabel="Delete job"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/cron-jobs/${deleting.id}`)
            announce(`Deleted ${deleting.name}`)
            setDeleting(null)
            await invalidate(key)
          }}
        />
      ) : null}
    </>
  )
  return bare ? (
    <div>{content}</div>
  ) : (
    <Section id="cron" title="Scheduled jobs" actions={add}>
      {content}
    </Section>
  )
}

const overlapOptions: { value: Concurrency; label: string }[] = [
  { value: "forbid", label: "Skip the new run" },
  { value: "allow", label: "Run both at the same time" },
  { value: "replace", label: "Stop the old run and start the new one" },
]

// What a schedule means in words, when it is one Kubeify can put into words.
function echo(schedule: string): string | undefined {
  const text = schedule.trim()
  const said = describeCron(text)
  return said === text ? undefined : `Runs ${said.charAt(0).toLowerCase()}${said.slice(1)}`
}

export function CronDialog({ job, onClose }: { job: CronJob | null; onClose: () => void }) {
  const { resource } = useResource()
  const [name, setName] = useState(job?.name ?? "")
  const [schedule, setSchedule] = useState(job?.schedule ?? "")
  const [timezone, setTimezone] = useState(job?.timezone ?? "UTC")
  const [command, setCommand] = useState(joinCommand(job?.command))
  const [concurrency, setConcurrency] = useState<Concurrency>(job?.concurrency ?? "forbid")
  const [timeout, setTimeoutSeconds] = useState<number | null>(job?.timeout_seconds ?? 600)
  const [deadline, setDeadline] = useState<number | null>(job?.starting_deadline_seconds ?? 300)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [touched, setTouched] = useState(false)
  const [setAtStart] = useState(() => Boolean(job) && (job?.concurrency !== "forbid" || job?.timeout_seconds !== 600 || job?.starting_deadline_seconds !== 300))
  const timezones = useMemo(() => zones().map((zone) => ({ value: zone, label: zone })), [])
  const scheduleProblem = touched || schedule ? cronProblem(schedule) : undefined
  const commandProblem = touched && !command.trim() ? "Enter the command to run." : undefined
  const nameProblem = touched && !name.trim() ? "Enter a name." : undefined
  const timingWrong = Boolean(errorAt(errors, "timeout_seconds") || errorAt(errors, "starting_deadline_seconds") || errorAt(errors, "concurrency"))

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={job ? `Edit ${job.name}` : "New scheduled job"}
      description="Runs the command in a new copy of the app, with the app’s variables."
      submitLabel={job ? "Save job" : "Create job"}
      onSubmit={async () => {
        setTouched(true)
        if (!name.trim() || cronProblem(schedule) || !command.trim()) return false
        setErrors({})
        try {
          const body = { name: name.trim(), schedule: schedule.trim(), timezone, command: splitCommand(command), concurrency, timeout_seconds: timeout, starting_deadline_seconds: deadline }
          if (job) await api.patch(`/cron-jobs/${job.id}`, body)
          else await api.post(`/resources/${resource.id}/cron-jobs`, body)
          announce(job ? `Saved ${name.trim()}` : `Created ${name.trim()}`)
          await invalidate(`/resources/${resource.id}/cron-jobs`)
        } catch (caught) {
          const byPath = pathErrors(caught)
          setErrors(byPath)
          if (Object.keys(byPath).length) return false
          throw caught
        }
      }}
    >
      <FormField label="Name" error={nameProblem ?? errorAt(errors, "name")}>
        <TextInput value={name} onValueChange={(value: string) => setName(value)} autoFocus={!job} name="cron-name" placeholder="nightly-report" />
      </FormField>
      <div className={styles.formRow}>
        <FormField
          label="Schedule"
          description={!scheduleProblem && schedule.trim() ? (echo(schedule) ?? "Runs on this schedule.") : "Minute, hour, day of month, month, day of week. For example, 0 2 * * * runs every day at 02:00. @daily also works."}
          error={scheduleProblem ?? errorAt(errors, "schedule")}
        >
          <TextInput mono value={schedule} onValueChange={(value: string) => setSchedule(value)} placeholder="0 2 * * *" spellCheck={false} name="cron-schedule" />
        </FormField>
        <FormField label="Time zone" error={errorAt(errors, "timezone")}>
          <SelectInput options={timezones} value={timezone} onValueChange={(value) => setTimezone(value ?? "UTC")} />
        </FormField>
      </div>
      <FormField label="Command" description="The program and its arguments. Put quotes around an argument that has spaces." error={commandProblem ?? errorAt(errors, "command")}>
        <TextInput mono value={command} onValueChange={(value: string) => setCommand(value)} placeholder='sh -c "./report --since yesterday"' spellCheck={false} name="cron-command" />
      </FormField>
      <Disclosure title="Overlap and time limits" defaultOpen={setAtStart || timingWrong} key={timingWrong ? "wrong" : "fine"}>
        <div className={styles.form}>
          <RadioField label="If the last run is still going" name="concurrency" value={concurrency} onValueChange={(value) => setConcurrency(value as Concurrency)} options={overlapOptions} />
          <div className={styles.formPair}>
            <FormField label="Time limit" description="A run that takes longer is stopped." error={errorAt(errors, "timeout_seconds")}>
              <NumberField unit="seconds" value={timeout} onValueChange={(value: number | null) => setTimeoutSeconds(value)} min={1} max={3600} />
            </FormField>
            <FormField label="Skip if late by" description="A run that can’t start within this time is skipped." error={errorAt(errors, "starting_deadline_seconds")}>
              <NumberField unit="seconds" value={deadline} onValueChange={(value: number | null) => setDeadline(value)} min={0} max={86400} format={{ useGrouping: false }} />
            </FormField>
          </div>
        </div>
      </Disclosure>
      {job?.next_run_at ? <p className={styles.note}>Next run {formatDateTime(job.next_run_at)}.</p> : null}
    </TaskDialog>
  )
}

function RunHistory({ job, onClose, canCancel }: { job: CronJob; onClose: () => void; canCancel: boolean }) {
  const runs = useApi<ItemList<CronRun>>(`/cron-jobs/${job.id}/runs`)
  const [run, setRun] = useState<CronRun | null>(null)
  const logs = useApi<CronRunLogs>(run ? `/cron-runs/${run.id}/logs` : null)
  return (
    <SidePanel open onOpenChange={(open) => (open ? undefined : onClose())} title={`${job.name} runs`} description={`${describeCron(job.schedule)} · ${job.timezone}`}>
      {runs.error ? (
        <LoadError error={runs.error} onRetry={() => runs.reload()} what="runs" />
      ) : !runs.data ? (
        <SkeletonLines lines={4} label="Loading runs…" />
      ) : (
        <div className={styles.panel}>
          <DataTable<CronRun>
            label="Runs"
            dense
            rows={runs.data.items}
            rowKey={(row) => row.id}
            empty="It hasn’t run yet."
            onRowSelect={setRun}
            columns={[
              { key: "slot", header: "Started", cell: (row) => formatDateTime(row.started_at ?? row.slot_at) },
              { key: "state", header: "State", cell: (row) => <Status tone={runTone(row.state)} label={runLabel(row.state)} /> },
              { key: "trigger", header: "Started by", cell: (row) => (row.trigger === "manual" ? "Manually" : "Schedule"), muted: true },
              { key: "exit", header: "Result", cell: (row) => (row.exit_code === null || row.exit_code === undefined ? "—" : row.exit_code === 0 ? "No error" : `Error (code ${row.exit_code})`), align: "end" },
              { key: "took", header: "Took", cell: (row) => (row.duration_ms === null || row.duration_ms === undefined ? "—" : `${(row.duration_ms / 1000).toFixed(1)} s`), align: "end", muted: true },
            ]}
          />
          {run ? (
            <div className={styles.form}>
              {run.message ? <p className={styles.muted}>{run.message}</p> : null}
              {canCancel && (run.state === "queued" || run.state === "running") ? (
                <div>
                  <Button
                    size="sm"
                    onClick={async () => {
                      try {
                        await api.post(`/cron-runs/${run.id}/cancel`)
                        announce("Stopping the run")
                        await runs.reload()
                      } catch (caught) {
                        notify.error("Couldn’t stop it", { description: errorMessage(caught) })
                      }
                    }}
                  >
                    Stop run
                  </Button>
                </div>
              ) : null}
              {logs.error ? (
                <LoadError error={logs.error} onRetry={() => logs.reload()} what="the output" />
              ) : (
                <LogViewer
                  label={`Output of the run at ${formatDateTime(run.slot_at)}`}
                  height="20rem"
                  fileName={`${job.slug}-run`}
                  lines={(logs.data?.lines ?? []).map((line, index) => ({ id: String(index), time: Date.parse(run.started_at ?? run.slot_at), level: "info", text: line.stream === "stderr" ? `error  ${line.line}` : line.line }))}
                />
              )}
            </div>
          ) : null}
        </div>
      )}
    </SidePanel>
  )
}
