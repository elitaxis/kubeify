"use client"

import type { Route } from "next"
import { useMemo, useState, type ComponentProps } from "react"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DeployStages, type DeployStage } from "@/components/ui/deploy-stages"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FieldRow, FormField, NumberField, Segmented, SwitchField, TextInput, CodeEditor } from "@/components/ui/forms"
import { Disclosure } from "@/components/ui/disclosure"
import { SaveBar } from "@/components/ui/save-bar"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { RequireInstancePermission } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type {
  AgentVersionView,
  PutUpdateSettings,
  UpdatePlan,
  UpdateRunSummary,
  UpdateRunView,
  UpdateSettingsView,
  UpdateStepView,
  UpdatesOverview,
} from "@/lib/api/types"
import { invalidate, setCached, useApi, usePolling } from "@/lib/data"
import { formatRelative, formatTimestamp, plural } from "@/lib/format"
import styles from "@/features/shared/screens.module.css"
import u from "./updates.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]
const OVERVIEW = "/instance/updates"
const AGENTS = "/instance/updates/agents"

const weekdays = [
  { value: 1, label: "Mon" },
  { value: 2, label: "Tue" },
  { value: 3, label: "Wed" },
  { value: 4, label: "Thu" },
  { value: 5, label: "Fri" },
  { value: 6, label: "Sat" },
  { value: 7, label: "Sun" },
] as const

export function UpdatesScreen() {
  return (
    <>
      <PageHeader title="Updates" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission
          permission="instance:update"
          title="You can’t manage Kubeify updates."
          reason="Kubeify admins install updates."
        >
          <Updates />
        </RequireInstancePermission>
      </SettingsBody>
    </>
  )
}

// Server reasons are clauses ("no update has completed …"); show them as sentences.
function sentence(text: string): string {
  const t = text.trim()
  if (!t) return t
  return `${t.charAt(0).toUpperCase()}${t.slice(1)}${/[.!?]$/.test(t) ? "" : "."}`
}

// The update plan's blockers and warnings come as lower-case fragments with no code. The known ones are said in plain
// words (crates/server/src/selfupdate/plan.rs); any other is shown as a sentence.
function planMessage(text: string): string {
  const t = text.trim()
  if (/^no control-plane host is enrolled/.test(t)) return "No main Kubeify server is connected to run the update. Run `kubeify update` on the main Kubeify server instead."
  const offlineHost = /^the agent of control-plane host (.+) is offline$/.exec(t)
  if (offlineHost) return `The Kubeify agent on the main server ${offlineHost[1]} isn’t connected.`
  if (/^this control plane is a development build/.test(t)) return "This is a development build, so it only accepts releases signed with the development key."
  if (/^this release's manifest does not list its migrations/.test(t)) return "This version’s release file doesn’t list its database changes, so they can’t be shown here."
  if (/^several control-plane hosts but fewer than two live instances/.test(t)) return "There are several main servers but fewer than two are running, so the dashboard is unavailable while one is replaced."
  const offlineAgents = /^(\d+) agent\(s\) are offline and will not be updated by this run$/.exec(t)
  if (offlineAgents) return `${plural(Number(offlineAgents[1]), "server isn’t", "servers aren’t")} connected and won’t be updated by this run.`
  if (/^no recent Kubeify self-backup/.test(t)) return "There is no recent backup of Kubeify. It is best to take one before updating."
  return sentence(t)
}

function runTone(state: string): Tone {
  switch (state) {
    case "succeeded":
      return "success"
    case "running":
      return "progress"
    case "queued":
      return "pending"
    case "failed":
      return "danger"
    case "rolled_back":
      return "warning"
    default:
      return "idle"
  }
}

const runStateLabel: Record<string, string> = {
  queued: "Waiting",
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  rolled_back: "Rolled back",
  cancelled: "Cancelled",
}

// Unknown states from a newer API read as words, not snake_case.
function humanize(state: string): string {
  const words = state.replace(/_/g, " ")
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function runTitle(r: UpdateRunSummary): string {
  if (r.kind === "rollback") return `Roll back ${r.from_version} → ${r.to_version}`
  if (r.kind === "agents") return `Server agents → ${r.to_version}`
  return `Update ${r.from_version} → ${r.to_version}`
}

function stepTone(state: string): DeployStage["tone"] {
  switch (state) {
    case "succeeded":
    case "skipped":
      return "success"
    case "running":
      return "progress"
    case "failed":
    case "rolled_back":
    case "cancelled":
      return "danger"
    default:
      return "idle"
  }
}

// A step's output in a log viewer, split into lines only when the text changes (it's polled every few seconds).
function StepLog({ step, ...props }: { step: UpdateStepView } & Omit<ComponentProps<typeof LogViewer>, "lines">) {
  const { log, key, started_at } = step
  const lines = useMemo(() => logLines({ log, key, started_at }), [log, key, started_at])
  return <LogViewer {...props} lines={lines} />
}

function logLines(step: Pick<UpdateStepView, "log" | "key" | "started_at">): LogLine[] {
  const base = step.started_at ? Date.parse(step.started_at) : Date.now()
  return step.log
    .split("\n")
    .filter((line) => line.length > 0)
    .map((text, index) => ({
      id: `${step.key}-${index}`,
      time: base,
      level: /fail|error|refus/i.test(text) ? "error" : /warning|rolling back/i.test(text) ? "warn" : "info",
      text,
    }))
}

function Updates() {
  const overview = useApi<UpdatesOverview>(OVERVIEW)
  const active = overview.data?.active_run
  usePolling(OVERVIEW, active ? 3000 : 30_000)
  if (overview.error && !overview.data) return <LoadError error={overview.error} onRetry={() => overview.reload()} what="the update settings" />
  if (!overview.data) return <SkeletonLines lines={8} label="Loading updates…" />
  const o = overview.data
  return (
    <>
      <CurrentRelease o={o} />
      {o.active_run ? <ActiveRun id={o.active_run.id} /> : <Available o={o} />}
      <SettingsForm key={o.settings.updated_at} settings={o.settings} />
      <Agents />
      <History runs={o.history} />
      <Rollback o={o} />
      <Upload />
    </>
  )
}

function CurrentRelease({ o }: { o: UpdatesOverview }) {
  const [checking, setChecking] = useState(false)
  const versions = [...new Set(o.instances.map((i) => i.version))]
  const items: DetailItem[] = [
    { term: "Version", value: <span className="mono">{o.current_version}</span> },
    { term: "Build", value: o.build_kind === "release" ? "Release build" : "Development build (accepts only updates signed with a development key)" },
    {
      term: "Running copies",
      value:
        o.instances.length === 0
          ? "None reported"
          : `${o.instances.length}${versions.length > 1 ? `, on ${versions.join(" and ")}` : ""}`,
    },
    { term: "New versions come from", value: <span className="mono">{o.source_url}</span> },
    {
      term: "Last checked",
      value: o.last_checked_at ? (
        <time dateTime={o.last_checked_at} title={formatTimestamp(o.last_checked_at)}>
          {formatRelative(o.last_checked_at)}
        </time>
      ) : (
        "Never"
      ),
    },
  ]
  return (
    <Section
      id="current"
      title="Running version"
      description="Kubeify, its database and the Kubeify agent on each server update together."
      layout="aside"
    >
      <div className={u.stack}>
        <DetailList items={items} termWidth="7rem" label="Running version" />
        {o.last_check_error ? (
          <Notice tone="warning" title="The last check for new versions failed">
            {o.last_check_error}
          </Notice>
        ) : null}
        {o.discovery_enabled ? null : <p className={styles.muted}>Checking for new versions is turned off (<span className="mono">updates.enabled</span>). Upload a signed version below instead.</p>}
        <div>
          <Button
            variant="secondary"
            pending={checking}
            onClick={async () => {
              setChecking(true)
              try {
                const next = await api.post<UpdatesOverview>("/instance/updates/check")
                setCached(OVERVIEW, next)
                notify.success(next.available ? `Kubeify ${next.available.version} is available` : "Kubeify is up to date")
              } catch (caught) {
                notify.error("Couldn’t check for new versions", { description: errorMessage(caught) })
              } finally {
                setChecking(false)
              }
            }}
          >
            Check for new versions
          </Button>
        </div>
      </div>
    </Section>
  )
}

function Available({ o }: { o: UpdatesOverview }) {
  const [planning, setPlanning] = useState(false)
  const a = o.available
  if (!a) {
    return (
      <Section id="available" title="New version" layout="aside">
        <p className={styles.muted}>Kubeify {o.current_version} is the newest version on this channel.</p>
      </Section>
    )
  }
  return (
    <Section id="available" title="New version" layout="aside">
      <div className={u.stack}>
        <DetailList
          termWidth="7rem"
          label="New version"
          items={[
            { term: "Version", value: <span className="mono">{a.version}</span> },
            { term: "Released", value: <time dateTime={a.released_at}>{formatTimestamp(a.released_at)}</time> },
            {
              term: "Notes",
              value: (
                <a className="link" href={a.release_notes_url} target="_blank" rel="noreferrer">
                  Read what changed
                </a>
              ),
            },
            { term: "Signature", value: a.source === "upload" ? "Verified (uploaded)" : "Verified" },
          ]}
        />
        <div>
          <Button variant="primary" onClick={() => setPlanning(true)}>
            Update to {a.version}
          </Button>
        </div>
      </div>
      {planning ? <PlanDialog version={a.version} onClose={() => setPlanning(false)} /> : null}
    </Section>
  )
}

function PlanDialog({ version, onClose }: { version: string; onClose: () => void }) {
  const plan = useApi<UpdatePlan>(`/instance/updates/plan?version=${encodeURIComponent(version)}`)
  const [reason, setReason] = useState("")
  const p = plan.data
  const needsReason = Boolean(p && p.backup.required && !p.backup.fresh)
  const blocked = Boolean(p && p.blockers.length > 0)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      size="lg"
      title={`Update to ${version}`}
      description="Kubeify updates the main server first, one at a time, then the other servers in batches. The dashboard can be unavailable for a moment while it restarts. If the new version isn’t healthy, Kubeify rolls back by itself."
      submitLabel="Start update"
      submitDisabled={!p || blocked || (needsReason && reason.trim().length === 0)}
      onSubmit={async () => {
        const run = await api.post<UpdateRunView>("/instance/updates/runs", {
          version,
          backup_override_reason: needsReason ? reason.trim() : null,
        })
        invalidate(OVERVIEW)
        announce(`Updating to ${run.to_version}`)
      }}
    >
      {plan.error && !p ? <Notice tone="danger" title="Couldn’t load the update details">{errorMessage(plan.error)}</Notice> : null}
      {!p ? <SkeletonLines lines={6} label="Loading the update details…" /> : <PlanView plan={p} />}
      {needsReason ? (
        <FormField
          label="Reason for updating without a recent backup of Kubeify"
          description={`The settings require a backup from the last ${p?.backup.max_age_hours ?? 24} hours. The reason is recorded in the audit log.`}
        >
          <TextInput name="override-reason" value={reason} onValueChange={(value: string) => setReason(value)} />
        </FormField>
      ) : null}
    </TaskDialog>
  )
}

// "ghcr.io/acme/kubeify-server@sha256:1a2b3c4d5e6f", the full reference one press away.
function ImageReference({ reference }: { reference: string }) {
  const short = reference.replace(/(@sha256:[0-9a-f]{12})[0-9a-f]+$/, "$1")
  return <Copyable value={reference} display={short} label="image reference" />
}

function PlanView({ plan }: { plan: UpdatePlan }) {
  const batches = plan.agents.batches
  return (
    <div className={u.plan}>
      {plan.blockers.map((b) => (
        <Notice key={b} tone="danger" title="Can’t update yet">
          {planMessage(b)}
        </Notice>
      ))}
      {plan.warnings.map((w) => (
        <Notice key={w} tone="warning" title="Good to know">
          {planMessage(w)}
        </Notice>
      ))}
      <DetailList
        termWidth="9rem"
        label="Update summary"
        items={[
          { term: "Version", value: <span className="mono">{`${plan.from_version} → ${plan.to_version}`}</span> },
          {
            term: "Backup of Kubeify",
            value: plan.backup.last_success_at
              ? `Last ${formatRelative(plan.backup.last_success_at)}${plan.backup.fresh ? "" : " (older than required)"}`
              : "None yet",
          },
          {
            term: "Servers to update",
            value:
              batches.length === 0
                ? `None, ${plan.agents.up_to_date} already up to date`
                : `${batches.reduce((n, b) => n + b.length, 0)} in ${batches.length} ${batches.length === 1 ? "batch" : "batches"}, ${plan.agents.up_to_date} already up to date. The first batch is a single server: if it fails, the update stops.`,
          },
        ]}
      />
      <Disclosure title="Update details" ruled>
        <div className={u.plan}>
          <DetailList termWidth="9rem" label="Main Kubeify servers" items={[{ term: "Main servers", value: plan.control_plane.map((h) => h.name).join(", ") || "No main Kubeify server has joined" }]} />
          <DetailList
            termWidth="9rem"
            label="Exact versions of the images"
            items={plan.images.map((image) => ({
              term: image.name,
              value: <ImageReference reference={image.reference} />,
            }))}
          />
          <DataTable
            label="Database changes"
            dense
            rows={[
              ...plan.expand_migrations.map((m) => ({ ...m, phase: "Before the update, while the current version runs" })),
              ...plan.contract_migrations.map((m) => ({ ...m, phase: "After every server is updated" })),
            ]}
            rowKey={(row) => String(row.version)}
            empty="No database changes."
            columns={[
              { key: "version", header: "Change", cell: (row) => <StackedCell primary={row.description} secondary={String(row.version)} /> },
              { key: "phase", header: "Runs", cell: (row) => row.phase, muted: true },
            ]}
          />
        </div>
      </Disclosure>
    </div>
  )
}

function ActiveRun({ id }: { id: string }) {
  const key = `/instance/updates/runs/${id}`
  const run = useApi<UpdateRunView>(key)
  usePolling(key, 2000)
  const [cancelling, setCancelling] = useState(false)
  if (!run.data) return <SkeletonLines lines={4} label="Loading the update…" />
  const r = run.data
  const current = r.steps.find((s) => s.state === "running") ?? r.steps.find((s) => s.state === "pending")
  return (
    <Section
      id="run"
      title={runTitle(r)}
      description={r.trigger === "auto" ? "Started automatically in the update window" : undefined}
      actions={
        r.cancellable ? (
          <Button variant="secondary" size="sm" onClick={() => setCancelling(true)}>
            Cancel update
          </Button>
        ) : null
      }
    >
      <div className={u.stack}>
        <Status tone={runTone(r.state)} label={runStateLabel[r.state] ?? humanize(r.state)} detail={current?.detail || current?.title} live />
        <DeployStages
          label="Update steps"
          stages={r.steps.map((s) => ({ name: s.title, tone: stepTone(s.state) }))}
        />
        {current && current.log ? <StepLog step={current} label={`${current.title} output`} height="16rem" live status={current.title} fileName="kubeify-update" /> : null}
        {!r.cancellable ? <p className={styles.note}>The main Kubeify server is being replaced, so the update can’t be cancelled any more. If its health check fails, Kubeify rolls back.</p> : null}
      </div>
      <ConfirmDialog
        open={cancelling}
        onOpenChange={setCancelling}
        title="Cancel this update?"
        description="Nothing has been replaced yet. Database changes that already ran stay; the current version works with them."
        confirmLabel="Cancel update"
        onConfirm={async () => {
          await api.post(`/instance/updates/runs/${r.id}/cancel`)
          invalidate(OVERVIEW)
          invalidate(key)
          announce("Cancelling the update")
        }}
      />
    </Section>
  )
}

function Rollback({ o }: { o: UpdatesOverview }) {
  const [open, setOpen] = useState(false)
  const target = o.rollback.target_version
  if (!target && !o.rollback.reason) return null
  return (
    <Section id="rollback" title="Roll back" description="Go back to the version before the last update." layout="aside">
      <div className={u.stack}>
        {target ? (
          <p className={styles.muted}>
            Kubeify {target} still works with the database, because the later database changes of {o.current_version} haven’t run.
          </p>
        ) : (
          <p className={styles.muted}>{sentence(o.rollback.reason ?? "")}</p>
        )}
        {target ? (
          <div>
            <Button variant="danger-secondary" disabled={!o.rollback.available} onClick={() => setOpen(true)}>
              Roll back to {target}
            </Button>
            {!o.rollback.available && o.rollback.reason ? <span className={u.reason}>{sentence(o.rollback.reason)}</span> : null}
          </div>
        ) : null}
      </div>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        tone="danger"
        title={`Roll back to ${target ?? ""}?`}
        description="Each main Kubeify server goes back to its previous version using that version’s own installer. The Kubeify agents on the servers keep their version."
        confirmLabel={`Roll back to ${target ?? ""}`}
        onConfirm={async () => {
          await api.post("/instance/updates/rollback")
          invalidate(OVERVIEW)
          announce(`Rolling back to ${target ?? ""}`)
        }}
      />
    </Section>
  )
}

function agentState(a: AgentVersionView): { tone: Tone; label: string } {
  if (a.last_update?.state === "updating") return { tone: "progress", label: "Updating" }
  if (a.last_update?.state === "failed" && a.update_available) return { tone: "danger", label: "Update failed" }
  if (!a.online) return { tone: "idle", label: "Not connected" }
  if (a.update_available) return { tone: "warning", label: "Update available" }
  return { tone: "success", label: "Up to date" }
}

function Agents() {
  const agents = useApi<AgentVersionView[]>(AGENTS)
  usePolling(AGENTS, 10_000)
  const [busy, setBusy] = useState<string | null>(null)
  if (agents.error && !agents.data) return <LoadError error={agents.error} onRetry={() => agents.reload()} what="the Kubeify agents" />
  return (
    <Section id="agents" title="Kubeify agents" description="Kubeify’s helper program on each server.">
      <DataTable
        label="Kubeify agents"
        loading={!agents.data}
        rows={agents.data ?? []}
        rowKey={(row) => row.server_id}
        empty="No servers yet."
        columns={[
          {
            key: "name",
            header: "Server",
            cell: (row) => <StackedCell primary={row.name} secondary={row.is_control_plane ? "Main Kubeify server" : undefined} />,
            sortValue: (row) => row.name,
          },
          { key: "version", header: "Running", cell: (row) => row.current_version || "—", mono: true },
          { key: "target", header: "Newest", cell: (row) => row.target_version, mono: true, hideOnNarrow: true },
          {
            key: "state",
            header: "Status",
            cell: (row) => {
              const s = agentState(row)
              return <Status tone={s.tone} label={s.label} detail={row.last_update?.state === "failed" ? (row.last_update.error ?? undefined) : undefined} />
            },
          },
          {
            key: "action",
            header: "",
            align: "end",
            cell: (row) =>
              row.can_update ? (
                <Button
                  variant="secondary"
                  size="sm"
                  pending={busy === row.server_id}
                  onClick={async () => {
                    setBusy(row.server_id)
                    try {
                      await api.post(`/servers/${row.server_id}/agent-update`)
                      invalidate(AGENTS)
                      notify.success(`Updating the agent on ${row.name}`)
                    } catch (caught) {
                      notify.error(`Couldn’t update the agent on ${row.name}`, { description: errorMessage(caught) })
                    } finally {
                      setBusy(null)
                    }
                  }}
                >
                  Update agent
                </Button>
              ) : null,
          },
        ]}
      />
    </Section>
  )
}

function SettingsForm({ settings }: { settings: UpdateSettingsView }) {
  const [channel, setChannel] = useState(settings.channel)
  const [auto, setAuto] = useState(settings.auto_update)
  const [days, setDays] = useState<number[]>(settings.window.weekdays)
  const [start, setStart] = useState(settings.window.start)
  const [minutes, setMinutes] = useState<number | null>(settings.window.minutes)
  const [timezone, setTimezone] = useState(settings.window.timezone)
  const [requireBackup, setRequireBackup] = useState(settings.require_backup)
  const [maxAge, setMaxAge] = useState<number | null>(settings.backup_max_age_hours)
  const [batch, setBatch] = useState<number | null>(settings.agent_batch_size)
  const [pause, setPause] = useState<number | null>(settings.agent_batch_pause_seconds)
  const [threshold, setThreshold] = useState<number | null>(settings.agent_failure_threshold)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)
  const w = settings.window
  const dirty =
    channel !== settings.channel ||
    auto !== settings.auto_update ||
    days.join(",") !== w.weekdays.join(",") ||
    start !== w.start ||
    minutes !== w.minutes ||
    timezone !== w.timezone ||
    requireBackup !== settings.require_backup ||
    maxAge !== settings.backup_max_age_hours ||
    batch !== settings.agent_batch_size ||
    pause !== settings.agent_batch_pause_seconds ||
    threshold !== settings.agent_failure_threshold
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        const attempt = startSave(event)
        setSaving(true)
        const body: PutUpdateSettings = {
          channel,
          auto_update: auto,
          window: { weekdays: days, start: start.trim(), minutes: minutes ?? 0, timezone: timezone.trim() },
          require_backup: requireBackup,
          backup_max_age_hours: maxAge ?? 0,
          agent_batch_size: batch ?? 0,
          agent_batch_pause_seconds: pause ?? 0,
          agent_failure_threshold: threshold ?? 0,
        }
        try {
          await api.put<UpdateSettingsView>("/instance/updates/settings", body)
          invalidate(OVERVIEW)
          attempt.saved()
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          attempt.failed(errorMessage(caught), byField)
        } finally {
          setSaving(false)
        }
      }}
    >
      <Section id="channel" title="Channel" description="Beta also gets stable versions." layout="aside">
        <div className={styles.form}>
          <Segmented
            aria-label="Update channel"
            value={channel}
            onValueChange={(value) => setChannel(value === "beta" ? "beta" : "stable")}
            options={[
              { value: "stable", label: "Stable" },
              { value: "beta", label: "Beta" },
            ]}
          />
          {errors.channel ? <p className={u.error}>{errors.channel}</p> : null}
        </div>
      </Section>
      <Section id="schedule" title="Automatic updates" description="Install new versions by themselves, only inside a weekly time window." layout="aside">
        <div className={styles.form}>
          <SwitchField label="Update automatically in the window" checked={auto} onCheckedChange={(checked: boolean) => setAuto(checked)} />
          <fieldset className={u.days} aria-describedby="window-days-hint">
            <legend className={u.legend}>Days</legend>
            <div className={u.dayList}>
              {weekdays.map((d) => (
                <CheckboxField
                  key={d.value}
                  label={d.label}
                  checked={days.includes(d.value)}
                  onCheckedChange={(checked) =>
                    setDays((prev) => (checked === true ? [...prev, d.value].sort((a, b) => a - b) : prev.filter((x) => x !== d.value)))
                  }
                />
              ))}
            </div>
            <p id="window-days-hint" className={styles.note}>
              {errors.weekdays ?? "None chosen: every day."}
            </p>
          </fieldset>
          <FieldRow>
            <FormField label="Starts at" description="In the time zone below, like 03:00." error={errors.start}>
              <TextInput name="window-start" mono value={start} onValueChange={(value: string) => setStart(value)} />
            </FormField>
            <FormField label="Lasts" error={errors.minutes}>
              <NumberField name="window-minutes" value={minutes} onValueChange={(value: number | null) => setMinutes(value)} min={15} max={1440} unit="minutes" format={{ useGrouping: false, maximumFractionDigits: 0 }} />
            </FormField>
          </FieldRow>
          <FormField label="Time zone" description="Like UTC or Europe/Berlin." error={errors.timezone}>
            <TextInput name="window-timezone" value={timezone} onValueChange={(value: string) => setTimezone(value)} />
          </FormField>
        </div>
      </Section>
      <Section id="preflight" title="Backup before updating" description="Kubeify checks for a recent backup of itself first." layout="aside">
        <div className={styles.form}>
          <SwitchField
            label="Require a recent backup of Kubeify"
            description="Without one, a manual update needs a reason to go ahead. An automatic update takes a backup first."
            checked={requireBackup}
            onCheckedChange={(checked: boolean) => setRequireBackup(checked)}
          />
          <FormField label="Backup must be newer than" error={errors.backup_max_age_hours}>
            <NumberField name="backup-max-age" value={maxAge} onValueChange={(value: number | null) => setMaxAge(value)} min={1} max={720} unit="hours" format={{ useGrouping: false, maximumFractionDigits: 0 }} />
          </FormField>
        </div>
      </Section>
      <Section id="batches" title="Update batches" description="One server goes first as a test, then the rest in batches. The update stops once too many fail." layout="aside">
        <div className={styles.form}>
          <FieldRow>
            <FormField label="Servers per batch" error={errors.agent_batch_size}>
              <NumberField name="agent-batch" value={batch} onValueChange={(value: number | null) => setBatch(value)} min={1} max={100} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
            </FormField>
            <FormField label="Pause between batches" error={errors.agent_batch_pause_seconds}>
              <NumberField name="agent-pause" value={pause} onValueChange={(value: number | null) => setPause(value)} min={0} max={3600} unit="seconds" format={{ useGrouping: false, maximumFractionDigits: 0 }} />
            </FormField>
            <FormField label="Failures allowed" description="A server whose update fails keeps its previous version." error={errors.agent_failure_threshold}>
              <NumberField name="agent-threshold" value={threshold} onValueChange={(value: number | null) => setThreshold(value)} min={0} max={1000} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
            </FormField>
          </FieldRow>
        </div>
      </Section>
      <SaveBar dirty={dirty} pending={saving} saveLabel="Save update settings" />
    </form>
  )
}

function Upload() {
  const [manifest, setManifest] = useState("")
  const [signature, setSignature] = useState("")
  return (
    <Section id="upload" title="Offline updates" description="For Kubeify servers without internet access." layout="aside">
      <div className={u.stack}>
        <p className={styles.muted}>
          Paste the two files of a release. Kubeify checks the signature, then gets the program and images from your own mirror and image registry.
        </p>
        <TaskDialog
          trigger={{ label: "Upload a release", variant: "secondary" }}
          title="Upload a release"
          description="Both files exactly as published."
          submitLabel="Verify and add"
          submitDisabled={!manifest.trim() || !signature.trim()}
          onSubmit={async () => {
            const next = await api.post<UpdatesOverview>("/instance/updates/releases", { manifest, signature })
            setCached(OVERVIEW, next)
            setManifest("")
            setSignature("")
            announce("Version verified and added")
          }}
        >
          <FormField label="manifest.json">
            <CodeEditor aria-label="manifest.json" name="manifest" rows={8} spellCheck={false} value={manifest} onChange={(e) => setManifest(e.target.value)} />
          </FormField>
          <FormField label="manifest.json.minisig">
            <CodeEditor aria-label="manifest.json.minisig" name="signature" rows={4} spellCheck={false} value={signature} onChange={(e) => setSignature(e.target.value)} />
          </FormField>
        </TaskDialog>
      </div>
    </Section>
  )
}

function History({ runs }: { runs: UpdateRunSummary[] }) {
  const [selected, setSelected] = useState<string | null>(null)
  return (
    <Section id="history" title="History">
      <DataTable
        label="Update history"
        rows={runs}
        rowKey={(row) => row.id}
        empty="No updates yet."
        onRowSelect={(row) => setSelected(row.id)}
        columns={[
          {
            key: "title",
            header: "Run",
            cell: (row) => <StackedCell primary={runTitle(row)} secondary={row.trigger === "auto" ? "Automatic" : row.trigger === "cli" ? "From the command line" : "Manual"} />,
          },
          {
            key: "state",
            header: "Result",
            cell: (row) => <Status tone={runTone(row.state)} label={runStateLabel[row.state] ?? humanize(row.state)} />,
          },
          {
            key: "when",
            header: "Started",
            cell: (row) => (
              <time dateTime={row.created_at} title={formatTimestamp(row.created_at)}>
                {formatRelative(row.created_at)}
              </time>
            ),
            muted: true,
            hideOnNarrow: true,
          },
        ]}
      />
      {selected ? <RunPanel id={selected} onClose={() => setSelected(null)} /> : null}
    </Section>
  )
}

function RunPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const run = useApi<UpdateRunView>(`/instance/updates/runs/${id}`)
  const r = run.data
  return (
    <SidePanel open onOpenChange={(open) => (open ? undefined : onClose())} title={r ? runTitle(r) : "Update"} description={r ? (runStateLabel[r.state] ?? humanize(r.state)) : undefined}>
      {!r ? (
        <SkeletonLines lines={5} label="Loading the update…" />
      ) : (
        <div className={u.stack}>
          {r.error ? (
            <Notice tone={r.state === "rolled_back" ? "warning" : "danger"} title={r.state === "rolled_back" ? "Rolled back" : "Failed"}>
              {r.error}
            </Notice>
          ) : null}
          {r.backup_override_reason ? <p className={styles.muted}>Started without a recent backup of Kubeify: {r.backup_override_reason}</p> : null}
          <ol className={u.steps}>
            {r.steps.map((s) => (
              <li key={s.key} className={u.step}>
                <Status tone={stepTone(s.state) === "success" && s.state === "skipped" ? "idle" : stepTone(s.state)} label={s.title} detail={s.detail || humanize(s.state)} />
                {s.log ? <StepLog step={s} label={`${s.title} output`} height="12rem" fileName={`kubeify-update-${s.key}`} /> : null}
              </li>
            ))}
          </ol>
        </div>
      )}
    </SidePanel>
  )
}
