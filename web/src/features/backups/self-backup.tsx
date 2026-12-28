import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { saveForm, showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { Disclosure } from "@/components/ui/disclosure"
import { CheckboxField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import formStyles from "@/components/ui/forms.module.css"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { apiKey, invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, timeAttrs } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { cronProblem, describeCron } from "@/features/resources/cron-jobs"
import { pathErrors, type FieldErrors } from "@/features/resources/spec-fields"
import { useNow } from "@/lib/clock"
import { DestinationsSection, useDestinations } from "./destinations"
import { BackupsFrame } from "./frame"
import {
  formatSize,
  lastTest,
  RECOVERY_KEY_COMMAND,
  retentionProblem,
  running,
  selfRunCaveat,
  selfRunUpdateNote,
  selfStatusLine,
  statusTone,
  statusWord,
  triggerWord,
  type Destination,
  type Job,
  type SelfBackupList,
  type SelfBackupProblem,
  type SelfBackupRun,
  type SelfBackupSettings,
  relativeIn,
} from "./model"
import { RetentionFields, useTimeZones } from "./schedules"
import styles from "./backups.module.css"

const SETTINGS_KEY = "/instance/self-backup"
const RUNS_KEY = apiKey("/instance/self-backups", { limit: 50 })

export function SelfBackupScreen() {
  const { instanceAdmin } = useWorkspace()
  const settings = useApi<SelfBackupSettings>(instanceAdmin ? SETTINGS_KEY : null)
  const runs = useApi<SelfBackupList>(instanceAdmin ? RUNS_KEY : null)
  const destinations = useDestinations(instanceAdmin ? { kind: "instance" } : null)
  const [job, setJob] = useState<string | null>(null)
  const active = Boolean(settings.data?.running) || (runs.data?.items.some((run) => running(run.status)) ?? false)
  usePolling(instanceAdmin ? SETTINGS_KEY : null, active ? 3000 : 60_000)
  usePolling(instanceAdmin ? RUNS_KEY : null, active ? 3000 : 60_000)
  const now = useNow(30_000)
  const line = settings.data ? selfStatusLine(settings.data, now || undefined) : null
  const blocked = (settings.data?.problems.length ?? 0) > 0

  const backUpNow = async () => {
    try {
      const run = await api.post<SelfBackupRun>("/instance/self-backups")
      setJob(run.job_id ?? null)
      announce("Backing up Kubeify")
      await invalidate(SETTINGS_KEY, "/instance/self-backups")
    } catch (caught) {
      notify.error("Couldn’t start the backup", { description: errorMessage(caught) })
    }
  }

  return (
    <BackupsFrame
      tab="kubeify"
      status={line ? <Status tone={line.tone} label={line.label} /> : undefined}
      actions={
        instanceAdmin && settings.data ? (
          <span className={styles.toolbar}>
            {blocked ? <span className={styles.note} id="self-backup-blocked">Fix the problem below first.</span> : null}
            <Button variant="primary" onClick={() => void backUpNow()} disabled={blocked} pending={Boolean(settings.data.running)} focusableWhenDisabled aria-describedby={blocked ? "self-backup-blocked" : undefined}>
              Back up now
            </Button>
          </span>
        ) : undefined
      }
    >
      <RequireInstanceAdmin>
        {settings.error ? (
          <LoadError error={settings.error} onRetry={() => settings.reload()} what="Kubeify’s backup settings" />
        ) : !settings.data ? (
          <SkeletonLines lines={6} label="Loading…" />
        ) : (
          <SelfBackupView
            settings={settings.data}
            runs={runs.data?.items ?? []}
            runsLoading={runs.loading && !runs.data}
            runsError={runs.error}
            onRetryRuns={() => runs.reload()}
            destinations={destinations.data?.items ?? []}
            job={job}
            now={now || undefined}
            destinationsSection={<DestinationsSection scope={{ kind: "instance" }} canManage instanceAdmin title="Destinations for Kubeify’s backups" />}
          />
        )}
      </RequireInstanceAdmin>
    </BackupsFrame>
  )
}

export interface SelfBackupViewProps {
  settings: SelfBackupSettings
  runs: readonly SelfBackupRun[]
  runsLoading?: boolean
  runsError?: unknown
  onRetryRuns?: () => void
  destinations: readonly Destination[]
  job?: string | null
  now?: number
  destinationsSection: React.ReactNode
}

export function SelfBackupView({ settings, runs, runsLoading = false, runsError, onRetryRuns, destinations, job, now, destinationsSection }: SelfBackupViewProps) {
  return (
    <div className={styles.page}>
      {settings.problems.length ? <ProblemsNotice problems={settings.problems} /> : null}
      {job ? <JobProgress id={job} /> : null}
      <div className={styles.split}>
        <div className={styles.page}>
          <KeepDraft version={settings.updated_at}><ScheduleSection settings={settings} destinations={destinations} /></KeepDraft>
          <Section id="self-history" title="History" description={runs.length ? String(runs.length) : undefined}>
            {runsError ? <LoadError error={runsError} onRetry={() => onRetryRuns?.()} what="backups" /> : <SelfRunsTable runs={runs} loading={runsLoading} destinations={destinations} now={now} />}
          </Section>
          {destinationsSection}
        </div>
        <div className={styles.page}>
          <RecoveryKeySection settings={settings} />
          <Section id="self-status" title="Status">
            <DetailList
              termWidth="8rem"
              items={[
                { term: "Last stored", value: settings.last_success_at ? <time dateTime={settings.last_success_at} title={formatDateTime(settings.last_success_at)}>{formatRelative(settings.last_success_at, now)}</time> : "Never" },
                { term: "Last failure", value: settings.last_failure_at ? <time dateTime={settings.last_failure_at}>{formatRelative(settings.last_failure_at, now)}</time> : "—" },
                { term: "Next backup", value: settings.enabled && settings.next_run_at ? formatDateTime(settings.next_run_at) : settings.enabled ? "—" : "Schedule off" },
                { term: "Installation ID", value: <Copyable value={settings.installation_id} label="installation ID" display={settings.installation_id.slice(0, 8)} /> },
                {
                  term: "Install options",
                  value: settings.install_settings_recorded_at ? `Recorded ${relativeIn(settings.install_settings_recorded_at, now)}` : "Not recorded. A restore will need the original install options again.",
                },
              ]}
            />
          </Section>
          <DisasterRecovery settings={settings} destinations={destinations} />
        </div>
      </div>
    </div>
  )
}

function fixFor(problem: string): string | null {
  if (/recovery key/i.test(problem)) return `Run ${RECOVERY_KEY_COMMAND} on the main Kubeify server.`
  if (/destination/i.test(problem)) return "Add a destination below and choose it in the schedule."
  if (/agent/i.test(problem)) return "Check the main Kubeify server under Servers."
  return null
}

// What each problem code means for the person, in words. Codes the UI doesn’t know fall back to the API’s own text.
const problemWords: Record<string, { title: string; fix: string }> = {
  no_recovery_key: { title: "No recovery key is set.", fix: "Create one under Recovery key." },
  invalid_recovery_key: { title: "The saved recovery key isn’t valid.", fix: "Set a new one under Recovery key." },
  no_signing_key: { title: "Backups can’t be signed yet.", fix: "The recovery key was set before Kubeify signed backups. Export a new one with `sudo kubeify backup recovery-key export --rotate`." },
  no_destination: { title: "No destination is chosen.", fix: "Add a destination below and choose it in the schedule." },
  agent_offline: { title: "The main Kubeify server isn’t connected", fix: "Check that it is running under Servers, then try again." },
  agent_too_old: { title: "The main Kubeify server needs an update", fix: "Update it under Servers. Until then it can’t sign Kubeify’s own backups." },
}

// "no recovery key is set: run `kubeify …` on the control-plane host first" → a title and its fix, commands in mono.
export function splitProblem(raw: string, code?: string): { title: string; fix: string | null } {
  const known = code ? problemWords[code] : undefined
  if (known) return known
  // The API words each problem as its error, kind first ("precondition failed: …").
  const problem = raw.replace(/^(precondition failed|conflict|unavailable|internal error): /i, "").replace(/the control-plane host/gi, "the main Kubeify server")
  const at = problem.indexOf(": ")
  const head = at > 0 ? problem.slice(0, at) : problem
  const tail = at > 0 ? problem.slice(at + 2) : null
  return { title: /[.!?]$/.test(head) ? capitalize(head) : `${capitalize(head)}.`, fix: tail ? (/[.!?]$/.test(tail) ? capitalize(tail) : `${capitalize(tail)}.`) : fixFor(problem) }
}

function WithCode({ text }: { text: string }) {
  return (
    <>
      {text.split("`").map((part, index) =>
        index % 2 ? (
          <code key={`${index}-${part}`} className={styles.mono}>
            {part}
          </code>
        ) : (
          part
        ),
      )}
    </>
  )
}

// Every problem the same way: its own notice, the fix beside it.
export function ProblemsNotice({ problems }: { problems: readonly SelfBackupProblem[] }) {
  const list = problems.map((problem) => splitProblem(problem.message, problem.code))
  if (list.length === 0) return null
  return (
    <div className={styles.problems} role="status">
      {list.map((problem) => (
        <Notice key={problem.title} tone="warning" title={problem.title}>
          {problem.fix ? <WithCode text={problem.fix} /> : null}
        </Notice>
      ))}
    </div>
  )
}

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1).replace(/\.$/, "")
}

function JobProgress({ id }: { id: string }) {
  const key = `/jobs/${id}`
  const job = useApi<Job>(key)
  const active = !job.data || job.data.state === "queued" || job.data.state === "running"
  usePolling(active ? key : null, 2000)
  if (!job.data) return null
  const state = job.data.state
  const tone = state === "succeeded" ? "success" : state === "failed" ? "danger" : state === "cancelled" ? "idle" : "progress"
  const label = state === "succeeded" ? "Backup finished" : state === "failed" ? "Backup failed" : state === "cancelled" ? "Backup cancelled" : "Backing up Kubeify"
  return (
    <Notice tone={tone} title={label} live>
      {job.data.last_error ?? job.data.progress_message ?? (job.data.progress_percent !== null && job.data.progress_percent !== undefined ? `${job.data.progress_percent}%` : null)}
    </Notice>
  )
}

function RecoveryKeySection({ settings }: { settings: SelfBackupSettings }) {
  const [elsewhere, setElsewhere] = useState(false)
  const key = settings.recovery_key
  return (
    <Section id="recovery-key" title="Recovery key" actions={<Button size="sm" variant="ghost" onClick={() => setElsewhere(true)}>Use a key generated elsewhere</Button>}>
      <div className={styles.stack}>
        <p className={styles.muted}>The recovery key unlocks Kubeify’s backups on a new server. If you lose it, the backups can’t be opened.</p>
        {key.set ? (
          <>
            <DetailList
              termWidth="8rem"
              items={[
                { term: "Key ID", value: <span className={styles.mono}>{key.key_id ?? "—"}</span> },
                { term: "Set on", value: formatDateTime(key.set_at) },
              ]}
            />
            {key.manifest_verify_key ? (
              <div className={styles.stack}>
                <p className={styles.muted}>A restore checks each backup’s signature with this verify key. Keys exported by Kubeify already include it; for a key made elsewhere, keep it in the same file as the private key.</p>
                <Copyable value={key.manifest_verify_key} label="verify key" variant="block" />
              </div>
            ) : (
              <Status tone="warning" label="Set before backups were signed. Export a new key with --rotate." />
            )}
            <p className={styles.note}>Kubeify stores only the public half. Keep the private key offline. To replace the key, run the command with --rotate on the main Kubeify server.</p>
          </>
        ) : (
          <>
            <p className={styles.muted}>Create it by running this command on the main Kubeify server. The key is shown once and never reaches the browser. Store it offline, away from the backups.</p>
            <Copyable value={RECOVERY_KEY_COMMAND} label="command" variant="block" />
          </>
        )}
      </div>
      {elsewhere ? <RecoveryKeyDialog replacing={key.set ? (key.key_id ?? "the current key") : null} onClose={() => setElsewhere(false)} /> : null}
    </Section>
  )
}

function RecoveryKeyDialog({ replacing, onClose }: { replacing: string | null; onClose: () => void }) {
  const form = useAppForm({
    defaultValues: { public_key: "", rotate: false },
    onSubmit: async ({ value }) => {
      await api.put("/instance/self-backup/recovery-key", { public_key: value.public_key.trim(), rotate: Boolean(replacing) && value.rotate })
      notify.success("Recovery key set", { description: "Copy its verify key into the file that holds the private key." })
      await invalidate(SETTINGS_KEY)
    },
  })
  const { public_key: publicKey, rotate } = useSelector(form.store, (state) => state.values)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title="Use a key generated elsewhere"
      description="Paste the public half, which starts with kubeify-rk1-. Never paste the private key here."
      submitLabel={replacing ? "Replace recovery key" : "Set recovery key"}
      submitDisabled={Boolean(replacing) && !rotate}
      onSubmit={() => {
        const trimmed = publicKey.trim()
        if (!trimmed.startsWith("kubeify-rk1-")) {
          showFieldErrors(form, { public_key: /^KUBEIFY-RECOVERY/i.test(trimmed) ? "That’s the private key. Keep it offline and paste only the public half." : "A public recovery key starts with kubeify-rk1-." })
          return false
        }
        return submitDialog(form, { errorsFor: (error) => ({ public_key: pathErrors(error).public_key }) })
      }}
    >
      <form.AppField name="public_key">{(field) => <field.Text label="Public key" mono name="recovery-public-key" placeholder="kubeify-rk1-…" spellCheck={false} />}</form.AppField>
      {replacing ? (
        <form.AppField name="rotate">
          {(field) => <field.Checkbox label={`Replace ${replacing}`} description="New backups use the new key. Older backups still need the old one, so keep it until they expire." />}
        </form.AppField>
      ) : null}
    </TaskDialog>
  )
}

function ScheduleSection({ settings, destinations }: { settings: SelfBackupSettings; destinations: readonly Destination[] }) {
  // The four counts are one field of the form; errors name each.
  const [retentionErrors, setRetentionErrors] = useState<FieldErrors>({})
  const form = useAppForm({
    defaultValues: { enabled: settings.enabled, schedule: settings.schedule, timezone: settings.timezone, retention: settings.retention, destination_ids: settings.destination_ids },
    onSubmit: async ({ value }) => {
      try {
        await api.patch(SETTINGS_KEY, { ...value, schedule: value.schedule.trim() })
        void invalidate(SETTINGS_KEY)
      } catch (caught) {
        setRetentionErrors(pathErrors(caught))
        throw caught
      }
    },
  })
  const { enabled, schedule, timezone, retention, destination_ids: chosen } = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const save = saveForm(form, { errorsFor: pathErrors })
  const timezones = useTimeZones()
  const dirty =
    enabled !== settings.enabled ||
    schedule !== settings.schedule ||
    timezone !== settings.timezone ||
    JSON.stringify(retention) !== JSON.stringify(settings.retention) ||
    [...chosen].sort().join() !== [...settings.destination_ids].sort().join()
  const cron = cronProblem(schedule)

  // Checks before the server's.
  const localProblems = () => {
    const out: FieldErrors = {}
    if (cron) out.schedule = cron
    for (const [key, message] of Object.entries(retentionProblem(retention, 1))) out[`retention/${key}`] = message
    if (chosen.length > 8) out.destination_ids = "At most 8 destinations."
    return out
  }

  return (
    <Section id="self-schedule" title="Schedule">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          const local = localProblems()
          setRetentionErrors(local)
          if (Object.keys(local).length) showFieldErrors(form, local)
          else void save(event)
        }}
      >
        <form.AppField name="enabled">{(field) => <field.Switch label="Back up on a schedule" description="Back up now works either way." />}</form.AppField>
        <div className={styles.formRow}>
          <form.AppField name="schedule">
            {(field) => (
              <field.Text
                label="Schedule"
                error={schedule ? (cron ?? undefined) : undefined}
                description={!cron ? `${describeCron(schedule)}, ${timezone}` : "Minute, hour, day, month, weekday. 0 3 * * * is every day at 03:00."}
                mono
                name="self-schedule"
                placeholder="0 3 * * *"
                spellCheck={false}
              />
            )}
          </form.AppField>
          <form.AppField name="timezone">
            {(field) => (
              <field.Box label="Time zone">
                <ComboInput options={timezones} value={timezone} onValueChange={(value) => field.handleChange(value ?? "UTC")} placeholder="UTC" />
              </field.Box>
            )}
          </form.AppField>
        </div>
        <fieldset className={styles.fieldset}>
          <legend className={styles.legend}>Destinations</legend>
          {destinations.length === 0 ? (
            <p className={styles.muted}>No destinations yet. Add one below.</p>
          ) : (
            <div className={styles.checks}>
              {destinations.map((destination) => {
                const test = lastTest(destination)
                return (
                  <CheckboxField
                    key={destination.id}
                    label={destination.name}
                    description={destination.kind === "mesh" ? `${test.label}. The restore command can’t read it directly.` : test.label}
                    checked={chosen.includes(destination.id)}
                    onCheckedChange={(checked) => form.setFieldValue("destination_ids", (current) => (checked ? [...current, destination.id] : current.filter((id) => id !== destination.id)))}
                  />
                )
              })}
            </div>
          )}
          <form.AppField name="destination_ids">
            {(field) =>
              field.state.meta.errors[0] ? (
                <p className={formStyles.error} role="alert">
                  {field.state.meta.errors[0]}
                </p>
              ) : null
            }
          </form.AppField>
        </fieldset>
        <RetentionFields value={retention} onChange={(next) => form.setFieldValue("retention", next)} errors={retentionErrors} minLast={1} />
        <SaveBar dirty={dirty} pending={pending} saveLabel="Save schedule" />
      </form>
    </Section>
  )
}

export function SelfRunsTable({ runs, loading = false, destinations, now }: { runs: readonly SelfBackupRun[]; loading?: boolean; destinations: readonly Destination[]; now?: number }) {
  const [open, setOpen] = useState<SelfBackupRun | null>(null)
  const [deleting, setDeleting] = useState<SelfBackupRun | null>(null)
  const name = (id: string) => destinations.find((item) => item.id === id)?.name ?? "Deleted destination"
  return (
    <>
      <DataTable<SelfBackupRun>
        label="Kubeify backups"
        rows={runs}
        rowKey={(row) => row.id}
        loading={loading}
        empty="No backups yet."
        onRowSelect={setOpen}
        columns={[
          {
            key: "when",
            header: "Created",
            cell: (row) => <StackedCell primary={<time dateTime={row.created_at} title={formatDateTime(row.created_at)}>{formatRelative(row.created_at, now)}</time>} secondary={triggerWord(row.trigger)} />,
          },
          {
            key: "status",
            header: "Status",
            cell: (row) => {
              const caveat = selfRunCaveat(row)
              const detail = [caveat, row.restored_at ? "restored from" : null].filter(Boolean).join(", ")
              return <Status tone={row.pruned_at ? "idle" : caveat ? "warning" : statusTone(row.status)} label={row.pruned_at ? "Removed" : row.status === "missed" && row.missed_count > 1 ? `Missed ${row.missed_count} runs` : statusWord(row.status)} detail={detail || undefined} />
            },
          },
          { key: "size", header: "Size", align: "end", mono: true, hideOnNarrow: true, cell: (row) => (row.stored_size ? formatSize(row.stored_size) : "—") },
          { key: "version", header: "Version", mono: true, muted: true, hideOnNarrow: true, cell: (row) => row.kubeify_version || "—" },
          {
            key: "destinations",
            header: "Destinations",
            hideOnNarrow: true,
            cell: (row) => (row.destinations.length ? `${row.destinations.filter((item) => item.ok).length} of ${row.destinations.length}` : "—"),
          },
          {
            key: "actions",
            header: "",
            align: "end",
            width: "3rem",
            cell: (row) =>
              row.pruned_at || row.status === "missed" ? null : (
                <ActionMenu label={`Actions for the backup from ${formatDateTime(row.created_at)}`} items={[{ id: "delete", label: running(row.status) ? "Cancel…" : "Delete…", danger: true, onSelect: () => setDeleting(row) }]} />
              ),
          },
        ]}
      />
      {open ? (
        <SidePanel open onOpenChange={(next) => (next ? undefined : setOpen(null))} title={`Backup from ${formatDateTime(open.created_at)}`} description={`${triggerWord(open.trigger)} · Kubeify ${open.kubeify_version}`}>
          <div className={styles.page}>
            <DetailList
              termWidth="8rem"
              items={[
                { term: "Status", value: <Status tone={open.pruned_at ? "idle" : selfRunCaveat(open) ? "warning" : statusTone(open.status)} label={open.pruned_at ? "Removed" : statusWord(open.status)} detail={selfRunCaveat(open) ?? undefined} /> },
                ...(selfRunUpdateNote(open) ? [{ term: "Counts for updates", value: selfRunUpdateNote(open) }] : []),
                { term: "Started", value: <time {...timeAttrs(open.started_at ?? open.created_at)}>{formatDateTime(open.started_at ?? open.created_at)}</time> },
                { term: "Finished", value: <time {...timeAttrs(open.finished_at)}>{formatDateTime(open.finished_at)}</time> },
                { term: "Size", value: `${formatSize(open.stored_size)} stored · ${formatSize(open.plaintext_size)} before compression` },
                ...(open.restored_at ? [{ term: "Restored", value: `Used to rebuild Kubeify on a new server ${relativeIn(open.restored_at, now)}` }] : []),
                { term: "Backup ID", value: <Copyable value={open.id} label="backup ID" /> },
                { term: "Recovery key ID", value: <span className={styles.mono}>{open.recovery_key_id || "—"}</span> },
                { term: "Data format", value: String(open.schema_version) },
              ]}
            />
            {open.error ? <pre className={styles.error}>{open.error}</pre> : null}
            <DataTable
              label="Destinations"
              dense
              rows={open.destinations}
              rowKey={(row) => row.id}
              empty="Not written anywhere."
              columns={[
                { key: "name", header: "Destination", cell: (row) => name(row.id) },
                { key: "ok", header: "Status", cell: (row) => <Status tone={row.ok ? "success" : "danger"} label={row.ok ? "Stored" : "Failed"} detail={row.ok ? undefined : row.error} /> },
                { key: "size", header: "Size", align: "end", mono: true, cell: (row) => formatSize(row.stored_bytes) },
              ]}
            />
          </div>
        </SidePanel>
      ) : null}
      {deleting ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(next) => (next ? undefined : setDeleting(null))}
          resourceName={deleting.id}
          resourceKind="backup"
          confirmLabel="Type the backup ID to confirm"
          actionLabel={running(deleting.status) ? "Cancel backup" : "Delete backup"}
          description={running(deleting.status) ? "It stops before finishing. Here’s what happens:" : "This can’t be undone. Here’s what happens:"}
          consequences={
            running(deleting.status)
              ? ["The running backup is cancelled.", "Anything already written is removed."]
              : [`It’s removed from ${deleting.destinations.filter((item) => item.ok).length === 1 ? "its destination" : `${deleting.destinations.filter((item) => item.ok).length} destinations`}.`, "It can no longer be used to restore Kubeify.", "The history keeps a record that it existed."]
          }
          onConfirm={async () => {
            await api.delete(`/instance/self-backups/${deleting.id}`, { confirm: deleting.id })
            announce(running(deleting.status) ? "Backup cancelled" : "Backup deleted")
            setDeleting(null)
            await invalidate("/instance/self-backups", SETTINGS_KEY)
          }}
        />
      ) : null}
    </>
  )
}

const KEY_FILE = "/root/kubeify-recovery.key"

// The exact kubeify restore command per selected destination, secrets elided.
export function restoreCommand(destination: Destination): string | null {
  const config = destination.config as Record<string, unknown>
  const text = (key: string) => (typeof config[key] === "string" ? (config[key] as string) : "")
  const install = "curl -fsSL https://get.kubeify.dev | sudo"
  switch (destination.kind) {
    case "s3": {
      const prefix = text("prefix").replace(/^\/+|\/+$/g, "")
      const flags = [`--from s3://${text("bucket")}${prefix ? `/${prefix}` : ""}`, `--s3-endpoint ${text("endpoint")}`, `--s3-region ${text("region")}`]
      if (config.path_style === true) flags.push("--s3-path-style")
      flags.push(`--recovery-key-file ${KEY_FILE}`)
      return `${install} KUBEIFY_S3_ACCESS_KEY_ID=… KUBEIFY_S3_SECRET_ACCESS_KEY=… \\\n  sh -s -- restore ${flags.join(" \\\n    ")}`
    }
    case "sftp": {
      const port = typeof config.port === "number" && config.port !== 22 ? `:${config.port}` : ""
      const path = text("path").startsWith("/") ? text("path") : `/${text("path")}`
      const usesKey = config.private_key_set === true
      const flags = [`--from sftp://${text("username")}@${text("host")}${port}${path}`]
      if (text("host_key")) flags.push(`--sftp-host-key '${text("host_key")}'`)
      if (usesKey) flags.push("--sftp-key-file /root/sftp.key")
      flags.push(`--recovery-key-file ${KEY_FILE}`)
      return `${install}${usesKey ? "" : " KUBEIFY_SFTP_PASSWORD=…"} \\\n  sh -s -- restore ${flags.join(" \\\n    ")}`
    }
    case "local":
      return `${install} sh -s -- restore --from ${text("path")} \\\n    --recovery-key-file ${KEY_FILE}`
    default:
      return null
  }
}

function DisasterRecovery({ settings, destinations }: { settings: SelfBackupSettings; destinations: readonly Destination[] }) {
  const chosen = destinations.filter((item) => settings.destination_ids.includes(item.id))
  return (
    <Section id="disaster-recovery" title="If you lose this server">
      <div className={styles.commands}>
        <p className={styles.muted}>On a fresh server, with the recovery key saved as {KEY_FILE}, run the command for the destination you restore from.</p>
        {chosen.length === 0 ? <p className={styles.note}>Choose a destination in the schedule to see its restore command.</p> : null}
        {chosen.map((destination) => {
          const command = restoreCommand(destination)
          return (
            <Disclosure key={destination.id} title={`Restore from ${destination.name}`}>
              {command ? <Copyable value={command} label={`restore command for ${destination.name}`} variant="block" /> : <p className={styles.note}>The restore command can’t read another server’s store directly. Copy its folder to the new server first.</p>}
              {destination.kind === "local" ? <p className={styles.note}>Copy the folder to the new server first, or move the disk.</p> : null}
            </Disclosure>
          )
        })}
        <p className={styles.note}>Keep the recovery key offline. Without it a backup can’t be opened; with it and a backup, anyone can read Kubeify’s secrets.</p>
      </div>
    </Section>
  )
}
