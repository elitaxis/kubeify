"use client"

import type { Route } from "next"
import { useMemo, useState, type ComponentProps } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DeployStages, type DeployStage } from "@/components/ui/deploy-stages"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, NumberField, Segmented, SwitchField, TextInput } from "@/components/ui/forms"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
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
import { formatRelative, formatTimestamp } from "@/lib/format"
import styles from "@/features/shared/screens.module.css"
import instanceStyles from "./instance.module.css"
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
          reason="Instance admins install updates."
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
  queued: "Queued",
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  rolled_back: "Rolled back",
  cancelled: "Cancelled",
}

function runTitle(r: UpdateRunSummary): string {
  if (r.kind === "rollback") return `Rollback ${r.from_version} → ${r.to_version}`
  if (r.kind === "agents") return `Agents → ${r.to_version}`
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
      <Rollback o={o} />
      <Agents />
      <SettingsForm key={o.settings.updated_at} settings={o.settings} />
      <Upload />
      <History runs={o.history} />
    </>
  )
}

function CurrentRelease({ o }: { o: UpdatesOverview }) {
  const [checking, setChecking] = useState(false)
  const versions = [...new Set(o.instances.map((i) => i.version))]
  const items: DetailItem[] = [
    { term: "Version", value: <span className="mono">{o.current_version}</span> },
    { term: "Build", value: o.build_kind === "release" ? "Release (verifies with the Kubeify release key)" : "Development (verifies only with a development key)" },
    {
      term: "Instances",
      value:
        o.instances.length === 0
          ? "None reported"
          : `${o.instances.length} live${versions.length > 1 ? `, on ${versions.join(" and ")}` : ""}`,
    },
    { term: "Source", value: <span className="mono">{o.source_url}</span> },
    {
      term: "Last check",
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
      title="Kubeify"
      description="The control plane, its database migrations and every agent update together."
      layout="aside"
    >
      <div className={u.stack}>
        <DetailList items={items} termWidth="7rem" label="Current release" />
        {o.last_check_error ? (
          <Notice tone="warning" title="The last release check failed">
            {o.last_check_error}
          </Notice>
        ) : null}
        {o.discovery_enabled ? null : <p className={styles.muted}>Release checks are turned off (updates.enabled). Upload a signed manifest below instead.</p>}
        <div>
          <Button
            variant="secondary"
            disabled={checking}
            onClick={async () => {
              setChecking(true)
              try {
                const next = await api.post<UpdatesOverview>("/instance/updates/check")
                setCached(OVERVIEW, next)
                notify.success(next.available ? `Kubeify ${next.available.version} is available` : "Kubeify is up to date")
              } catch (caught) {
                notify.error("Couldn’t check for updates", { description: errorMessage(caught) })
              } finally {
                setChecking(false)
              }
            }}
          >
            {checking ? "Checking…" : "Check now"}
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
      <Section id="available" title="Available release" description={`Following the ${o.settings.channel} channel.`} layout="aside">
        <p className={styles.muted}>Kubeify {o.current_version} is the newest release on this channel.</p>
      </Section>
    )
  }
  return (
    <Section id="available" title="Available release" description={`Following the ${o.settings.channel} channel.`} layout="aside">
      <div className={u.stack}>
        <DetailList
          termWidth="7rem"
          label="Available release"
          items={[
            { term: "Version", value: <span className="mono">{a.version}</span> },
            { term: "Released", value: <time dateTime={a.released_at}>{formatTimestamp(a.released_at)}</time> },
            {
              term: "Notes",
              value: (
                <a className="link" href={a.release_notes_url} target="_blank" rel="noreferrer">
                  Release notes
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
      description="Control-plane hosts are replaced one at a time; agents follow in batches. Failed health checks roll back automatically."
      submitLabel="Start update"
      submitDisabled={!p || blocked || (needsReason && reason.trim().length === 0)}
      onSubmit={async () => {
        const run = await api.post<UpdateRunView>("/instance/updates/runs", {
          version,
          backup_override_reason: needsReason ? reason.trim() : null,
        })
        invalidate(OVERVIEW)
        notify.success(`Updating to ${run.to_version}`)
      }}
    >
      {plan.error && !p ? <Notice tone="danger" title="Couldn’t load the plan">{errorMessage(plan.error)}</Notice> : null}
      {!p ? <SkeletonLines lines={6} label="Loading the plan…" /> : <PlanView plan={p} />}
      {needsReason ? (
        <FormField
          label="Reason to update without a recent self-backup"
          description={`Settings require a self-backup from the last ${p?.backup.max_age_hours ?? 24} h. The reason is recorded in the audit log.`}
        >
          <TextInput name="override-reason" value={reason} onValueChange={(value: string) => setReason(value)} />
        </FormField>
      ) : null}
    </TaskDialog>
  )
}

function PlanView({ plan }: { plan: UpdatePlan }) {
  const batches = plan.agents.batches
  return (
    <div className={u.plan}>
      {plan.blockers.map((b) => (
        <Notice key={b} tone="danger" title="Blocked">
          {b}
        </Notice>
      ))}
      {plan.warnings.map((w) => (
        <Notice key={w} tone="warning" title="Note">
          {w}
        </Notice>
      ))}
      <DetailList
        termWidth="9rem"
        label="Plan"
        items={[
          { term: "Versions", value: <span className="mono">{`${plan.from_version} → ${plan.to_version}`}</span> },
          {
            term: "Self-backup",
            value: plan.backup.last_success_at
              ? `Last ${formatRelative(plan.backup.last_success_at)}${plan.backup.fresh ? "" : " (older than required)"}`
              : "None yet",
          },
          { term: "Control plane", value: plan.control_plane.map((h) => h.name).join(", ") || "No control-plane host" },
          {
            term: "Agents",
            value:
              batches.length === 0
                ? `${plan.agents.up_to_date} up to date`
                : `${batches.reduce((n, b) => n + b.length, 0)} in ${batches.length} batches, ${plan.agents.up_to_date} up to date. The first batch is a single canary: if it fails, the rollout stops.`,
          },
        ]}
      />
      <DetailList
        termWidth="9rem"
        label="Images, pinned by digest"
        items={plan.images.map((image) => ({
          term: image.name,
          value: <span className={`mono ${u.ref}`}>{image.reference}</span>,
        }))}
      />
      <DataTable
        label="Migrations"
        dense
        rows={[
          ...plan.expand_migrations.map((m) => ({ ...m, phase: "Expand, while the current release serves" })),
          ...plan.contract_migrations.map((m) => ({ ...m, phase: "Contract, after every instance is updated" })),
        ]}
        rowKey={(row) => String(row.version)}
        empty="No database migrations."
        columns={[
          { key: "version", header: "Migration", cell: (row) => <StackedCell primary={row.description} secondary={String(row.version)} /> },
          { key: "phase", header: "Runs", cell: (row) => row.phase, muted: true },
        ]}
      />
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
      description={r.trigger === "auto" ? "Automatic, in the update window" : undefined}
      actions={
        r.cancellable ? (
          <Button variant="secondary" size="sm" onClick={() => setCancelling(true)}>
            Cancel update
          </Button>
        ) : null
      }
    >
      <div className={u.stack}>
        <Status tone={runTone(r.state)} label={runStateLabel[r.state] ?? r.state} detail={current?.detail || current?.title} live />
        <DeployStages
          label="Update steps"
          stages={r.steps.map((s) => ({ name: s.title, tone: stepTone(s.state) }))}
        />
        {current && current.log ? <StepLog step={current} label={`${current.title} output`} height="16rem" live status={current.title} fileName="kubeify-update" /> : null}
        {!r.cancellable ? <p className={styles.note}>A control-plane host is being replaced: the update can no longer be cancelled. Failed health checks roll it back.</p> : null}
      </div>
      <ConfirmDialog
        open={cancelling}
        onOpenChange={setCancelling}
        title="Cancel this update?"
        description="Nothing has been replaced yet. Expand migrations that already ran stay; they are compatible with the current release."
        confirmLabel="Cancel update"
        onConfirm={async () => {
          await api.post(`/instance/updates/runs/${r.id}/cancel`)
          invalidate(OVERVIEW)
          invalidate(key)
          notify.success("Cancelling the update")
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
    <Section id="rollback" title="Rollback" description="Back to the release before the last update." layout="aside">
      <div className={u.stack}>
        {target ? (
          <p className={styles.muted}>
            Kubeify {target} still works with the database: the contract migrations of {o.current_version} have not run.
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
        description="Each control-plane host goes back to its previous release with that release's own installer. Agents keep their version."
        confirmLabel={`Roll back to ${target ?? ""}`}
        onConfirm={async () => {
          await api.post("/instance/updates/rollback")
          invalidate(OVERVIEW)
          notify.success(`Rolling back to ${target ?? ""}`)
        }}
      />
    </Section>
  )
}

function agentState(a: AgentVersionView): { tone: Tone; label: string } {
  if (a.last_update?.state === "updating") return { tone: "progress", label: "Updating" }
  if (a.last_update?.state === "failed" && a.update_available) return { tone: "danger", label: "Update failed" }
  if (!a.online) return { tone: "idle", label: "Offline" }
  if (a.update_available) return { tone: "warning", label: "Update available" }
  return { tone: "success", label: "Up to date" }
}

function Agents() {
  const agents = useApi<AgentVersionView[]>(AGENTS)
  usePolling(AGENTS, 10_000)
  const [busy, setBusy] = useState<string | null>(null)
  if (agents.error && !agents.data) return <LoadError error={agents.error} onRetry={() => agents.reload()} what="the agents" />
  return (
    <Section id="agents" title="Agents" description={agents.data ? String(agents.data.length) : undefined}>
      <DataTable
        label="Agents"
        loading={!agents.data}
        rows={agents.data ?? []}
        rowKey={(row) => row.server_id}
        empty="No servers yet."
        columns={[
          {
            key: "name",
            header: "Server",
            cell: (row) => <StackedCell primary={row.name} secondary={row.is_control_plane ? "Control plane" : undefined} />,
            sortValue: (row) => row.name,
          },
          { key: "version", header: "Agent", cell: (row) => row.current_version || "—", mono: true },
          { key: "target", header: "Target", cell: (row) => row.target_version, mono: true, hideOnNarrow: true },
          {
            key: "state",
            header: "State",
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
                  disabled={busy === row.server_id}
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
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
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
          notify.success("Update settings saved")
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length === 0) notify.error("Couldn’t save the update settings", { description: errorMessage(caught) })
        } finally {
          setSaving(false)
        }
      }}
    >
      <Section id="channel" title="Channel" description="Beta also gets stable releases." layout="aside">
        <div className={styles.form}>
          <Segmented
            aria-label="Release channel"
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
      <Section id="schedule" title="Automatic updates" description="Install new releases on their own, only inside a weekly window." layout="aside">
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
          <div className={instanceStyles.interval}>
            <FormField label="Starts at" description="Local time, HH:MM" error={errors.start}>
              <TextInput name="window-start" mono value={start} onValueChange={(value: string) => setStart(value)} />
            </FormField>
            <FormField label="For (minutes)" error={errors.minutes}>
              <NumberField name="window-minutes" value={minutes} onValueChange={(value: number | null) => setMinutes(value)} min={15} max={1440} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
            </FormField>
          </div>
          <FormField label="Time zone" description="IANA name, e.g. UTC or Europe/Berlin" error={errors.timezone}>
            <TextInput name="window-timezone" value={timezone} onValueChange={(value: string) => setTimezone(value)} />
          </FormField>
        </div>
      </Section>
      <Section id="preflight" title="Self-backup before updates" description="Updates check for a recent Kubeify self-backup first." layout="aside">
        <div className={styles.form}>
          <SwitchField
            label="Require a recent self-backup"
            description="Manual updates then need a reason to go ahead without one; automatic updates take one first."
            checked={requireBackup}
            onCheckedChange={(checked: boolean) => setRequireBackup(checked)}
          />
          <FormField label="Not older than (hours)" error={errors.backup_max_age_hours}>
            <NumberField name="backup-max-age" value={maxAge} onValueChange={(value: number | null) => setMaxAge(value)} min={1} max={720} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
          </FormField>
        </div>
      </Section>
      <Section id="batches" title="Agent batches" description="One canary agent first, then batches; the rollout stops past the failure limit." layout="aside">
        <div className={styles.form}>
          <FormField label="Agents per batch" error={errors.agent_batch_size}>
            <NumberField name="agent-batch" value={batch} onValueChange={(value: number | null) => setBatch(value)} min={1} max={100} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
          </FormField>
          <FormField label="Pause between batches (seconds)" error={errors.agent_batch_pause_seconds}>
            <NumberField name="agent-pause" value={pause} onValueChange={(value: number | null) => setPause(value)} min={0} max={3600} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
          </FormField>
          <FormField label="Failures allowed" description="A failed agent keeps its previous version." error={errors.agent_failure_threshold}>
            <NumberField name="agent-threshold" value={threshold} onValueChange={(value: number | null) => setThreshold(value)} min={0} max={1000} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
          </FormField>
        </div>
      </Section>
      <div className={instanceStyles.saveRow}>
        <Button type="submit" variant="secondary" disabled={saving}>
          {saving ? "Saving…" : "Save update settings"}
        </Button>
      </div>
    </form>
  )
}

function Upload() {
  const [manifest, setManifest] = useState("")
  const [signature, setSignature] = useState("")
  return (
    <Section id="upload" title="Offline releases" description="For servers without internet access." layout="aside">
      <div className={u.stack}>
        <p className={styles.muted}>
          Paste a release’s manifest.json and manifest.json.minisig. Kubeify verifies the signature with its release key; binaries and images then come from your mirror and registry.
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
            notify.success("Release verified and added")
          }}
        >
          <FormField label="manifest.json">
            <textarea className={u.textarea} aria-label="manifest.json" name="manifest" rows={8} spellCheck={false} value={manifest} onChange={(e) => setManifest(e.target.value)} />
          </FormField>
          <FormField label="manifest.json.minisig">
            <textarea className={u.textarea} aria-label="manifest.json.minisig" name="signature" rows={4} spellCheck={false} value={signature} onChange={(e) => setSignature(e.target.value)} />
          </FormField>
        </TaskDialog>
      </div>
    </Section>
  )
}

function History({ runs }: { runs: UpdateRunSummary[] }) {
  const [selected, setSelected] = useState<string | null>(null)
  return (
    <Section id="history" title="History" description={runs.length ? String(runs.length) : undefined}>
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
            cell: (row) => <StackedCell primary={runTitle(row)} secondary={row.trigger === "auto" ? "Automatic" : row.trigger === "cli" ? "From kubeify update" : "Manual"} />,
          },
          {
            key: "state",
            header: "Result",
            cell: (row) => <Status tone={runTone(row.state)} label={runStateLabel[row.state] ?? row.state} />,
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
    <SidePanel open onOpenChange={(open) => (open ? undefined : onClose())} title={r ? runTitle(r) : "Update"} description={r ? runStateLabel[r.state] : undefined}>
      {!r ? (
        <SkeletonLines lines={5} label="Loading the run…" />
      ) : (
        <div className={u.stack}>
          {r.error ? (
            <Notice tone={r.state === "rolled_back" ? "warning" : "danger"} title={r.state === "rolled_back" ? "Rolled back" : "Failed"}>
              {r.error}
            </Notice>
          ) : null}
          {r.backup_override_reason ? <p className={styles.muted}>Started without a recent self-backup: {r.backup_override_reason}</p> : null}
          <ol className={u.steps}>
            {r.steps.map((s) => (
              <li key={s.key} className={u.step}>
                <Status tone={stepTone(s.state) === "success" && s.state === "skipped" ? "idle" : stepTone(s.state)} label={s.title} detail={s.detail || s.state} />
                {s.log ? <StepLog step={s} label={`${s.title} output`} height="12rem" fileName={`kubeify-update-${s.key}`} /> : null}
              </li>
            ))}
          </ol>
        </div>
      )}
    </SidePanel>
  )
}
