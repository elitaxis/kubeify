// Kubernetes-mode parts of the resource screens (Phase 6): pods instead of containers on the
// overview, the cluster settings (rollout strategy and canary steps, autoscaling, scheduling,
// storage) and the advanced panel (generated YAML, override patches).

import { useSelector } from "@tanstack/react-form"
import { useEffect, useMemo, useState, type CSSProperties, type ReactNode } from "react"
import { SaveBar } from "@/components/ui/save-bar"
import { ActionMenu } from "@/components/ui/action-menu"
import { saveForm, sendForm, useAppForm, useFilters } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { TaskDialog } from "@/components/ui/dialog"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, LabelsInput, NumberField, Segmented, SelectInput, SwitchField, CodeEditor } from "@/components/ui/forms"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { WrappingStatus } from "@/features/cloudflare/wrapping-status"
import { notify } from "@/components/ui/toast"
import { api, ApiError, apiUrl } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Resource, ResourceSpec } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { plainer } from "./compose-problems"
import { useResource } from "./resource-screen"
import { updateResource } from "./update-resource"
import styles from "./resources.module.css"

// ---- API shapes (GET /resources/{id}/kubernetes…; see docs/api.md, "Kubernetes resource screens").

export interface KubernetesStatus {
  mode: "kubernetes" | "docker"
  cluster_id: string | null
  namespace: string | null
  strategy: string | null
  active_color: string | null
  release_id: string | null
  replicas: number | null
  stopped: boolean
  drift_corrections: number
  last_drift_at: string | null
  applied_at: string | null
  last_error: string | null
  status: {
    summary?: string
    level?: string
    ready?: number
    pods?: number
    restarts?: number
    node_pressure?: Record<string, string[]>
    warnings?: KubernetesEvent[]
  }
  status_at: string | null
}

export interface PodSummary {
  name: string
  workload: string
  role: string
  release_id: string | null
  phase: string
  ready: boolean
  restarts: number
  node: string | null
  started_at: string | null
  state: string
  level: string
}

export interface KubernetesEvent {
  type: string
  reason: string | null
  message: string | null
  object: string
  count: number
  at: string | null
}

interface PodList {
  summary: string
  level: string
  items: PodSummary[]
}

interface Manifest {
  scope: "environment" | "resource"
  kind: string
  name: string
  target: string
  yaml: string
}

interface OverridePatch {
  target: string
  type: "json" | "merge"
  patch: unknown
}

interface StorageClass {
  name: string
  provisioner: string
  default: boolean
  allow_expansion: boolean
}

interface CanaryStep {
  weight_percent: number
  pause_seconds: number
}

type Rollout =
  | { type: "rolling"; max_surge_percent?: number; max_unavailable_percent?: number }
  | { type: "blue_green" }
  | { type: "canary"; steps?: CanaryStep[]; max_error_rate_percent?: number | null; min_requests?: number }

interface Autoscaling {
  min_replicas: number
  max_replicas: number
  cpu_percent?: number | null
  memory_percent?: number | null
  custom_metrics?: { name: string; target_average_value: string }[]
}

export interface KubernetesSettings {
  rollout?: Rollout
  autoscaling?: Autoscaling | null
  disruption_budget?: boolean
  scheduling?: {
    node_selector?: Record<string, string>
    preferred_node_labels?: Record<string, string>
    tolerations?: unknown[]
    spread?: "preferred" | "required" | "none"
    zone_spread?: boolean
  }
  storage_class?: string | null
  volume_access_mode?: "read_write_once" | "read_write_many"
  session_affinity?: boolean
  read_only_root_filesystem?: boolean
  service_account_token?: boolean
}

type SpecWithKubernetes = ResourceSpec & { kubernetes?: KubernetesSettings }

export function kubernetesOf(resource: Resource): KubernetesSettings {
  return (resource.spec as SpecWithKubernetes).kubernetes ?? {}
}

const DEFAULT_STEPS: CanaryStep[] = [
  { weight_percent: 10, pause_seconds: 60 },
  { weight_percent: 50, pause_seconds: 60 },
]

export const strategyLabel: Record<string, string> = {
  rolling: "Rolling",
  blue_green: "Blue-green",
  canary: "Canary",
}

export function levelTone(level: string | undefined): Tone {
  switch (level) {
    case "ok":
      return "success"
    case "error":
      return "danger"
    case "warning":
      return "warning"
    case "progress":
      return "progress"
    default:
      return "idle"
  }
}

// Whether the resource runs in a cluster (the environment is bound to one).
export function useKubernetes(resourceId: string) {
  const key = `/resources/${resourceId}/kubernetes`
  const status = useApi<KubernetesStatus>(key)
  return { status: status.data, error: status.error, loading: status.loading, key, kubernetes: status.data?.mode === "kubernetes" }
}

// ---------------------------------------------------------------- overview

export function KubernetesPods() {
  const { resource, perms } = useResource()
  const key = resource.current_deployment_id ? `/resources/${resource.id}/kubernetes/pods` : null
  const pods = useApi<PodList>(key)
  usePolling(key, 10_000)
  return <PodsView pods={pods.data} error={pods.error} loading={pods.loading && !pods.data} canOperate={perms.can("resource:operate")} canReadLogs={perms.can("log:read")} />
}

// The pods table from data already loaded (the gallery renders it with sample data).
export function PodsView({ pods, error, loading, canOperate, canReadLogs }: { pods?: PodList; error?: unknown; loading: boolean; canOperate: boolean; canReadLogs: boolean }) {
  const { resource } = useResource()
  const [logsOf, setLogsOf] = useState<PodSummary | null>(null)
  const restart = async (pod: PodSummary) => {
    try {
      await api.post(`/resources/${resource.id}/kubernetes/pods/${encodeURIComponent(pod.name)}/actions`, { action: "restart" })
      notify.success(`Restarting ${pod.name}`, { description: "A fresh copy starts in its place." })
      await invalidate(`/resources/${resource.id}/kubernetes/pods`)
    } catch (caught) {
      notify.error(`Couldn’t restart ${pod.name}`, { description: errorMessage(caught) })
    }
  }
  const columns: Column<PodSummary>[] = [
    {
      key: "name",
      header: "Copy (pod)",
      cell: (row) => <StackedCell primary={row.name} secondary={row.role === "app" ? row.workload : row.role === "hook" ? "deploy command" : row.role === "cron" ? "scheduled job" : row.role} mono />,
      sortValue: (row) => row.name,
    },
    { key: "state", header: "State", cell: (row) => <WrappingStatus tone={levelTone(row.level)} label={row.state} /> },
    { key: "restarts", header: "Restarts", cell: (row) => <span className={styles.nowrap}>{row.restarts}</span>, align: "end", hideOnNarrow: true },
    { key: "node", header: "Server", cell: (row) => <span className={styles.nowrap}>{row.node ?? "—"}</span>, mono: true, muted: true, hideOnNarrow: true },
    { key: "started", header: "Started", cell: (row) => <span className={styles.nowrap}>{row.started_at ? formatRelative(row.started_at) : "—"}</span>, muted: true, align: "end", hideOnNarrow: true },
    ...(canOperate || canReadLogs
      ? [
          {
            key: "actions",
            header: "",
            align: "end" as const,
            width: "3rem",
            cell: (row: PodSummary) => (
              <ActionMenu
                label={`Actions for ${row.name}`}
                items={[
                  ...(canReadLogs ? [{ id: "logs", label: "Recent log", onSelect: () => setLogsOf(row) }] : []),
                  ...(canOperate && row.role === "app" ? [{ id: "restart", label: "Restart this copy", onSelect: () => void restart(row) }] : []),
                ]}
              />
            ),
          },
        ]
      : []),
  ]
  return (
    <Section id="pods" title="Copies" description={pods ? <Status tone={levelTone(pods.level)} label={pods.summary} /> : undefined}>
      {error && !pods ? (
        <Notice tone="warning" title="Couldn’t read the copies from the cluster">
          {errorMessage(error)}
        </Notice>
      ) : (
        <DataTable
          label="Copies (pods)"
          dense
          columns={columns}
          rows={pods?.items ?? []}
          rowKey={(row) => row.name}
          loading={loading}
          empty={resource.current_deployment_id ? "No copies running right now." : "No copies until the first deploy."}
        />
      )}
      {logsOf ? <PodLogDialog pod={logsOf} onClose={() => setLogsOf(null)} /> : null}
    </Section>
  )
}

function PodLogDialog({ pod, onClose }: { pod: PodSummary; onClose: () => void }) {
  const { resource } = useResource()
  const [{ previous }, setFilter] = useFilters({ previous: false })
  const log = useApi<{ lines: string[] }>(`/resources/${resource.id}/kubernetes/pods/${encodeURIComponent(pod.name)}/logs?tail=500${previous ? "&previous=true" : ""}`)
  // A log cached from an earlier look is old by now: fetch it again whenever the dialog opens or switches.
  const { reload } = log
  useEffect(() => {
    void reload()
  }, [reload])
  const lines: LogLine[] = useMemo(
    () =>
      (log.data?.lines ?? []).map((raw, index) => {
        const space = raw.indexOf(" ")
        const time = Date.parse(raw.slice(0, space))
        return { id: String(index), time: Number.isNaN(time) ? 0 : time, level: "info", text: Number.isNaN(time) ? raw : raw.slice(space + 1) }
      }),
    [log.data],
  )
  return (
    <TaskDialog open onOpenChange={(open) => (open ? undefined : onClose())} title={`Log of ${pod.name}`} description="The last 500 lines from the cluster. For search and older logs, open Troubleshoot → Logs." submitLabel="Close" onSubmit={() => true} size="lg">
      <div className={styles.form}>
        <SwitchField label="Before the last restart" description="Shows the run before the last restart, to see why it crashed." checked={previous} onCheckedChange={(checked) => setFilter("previous", checked)} disabled={pod.restarts === 0} />
        {log.error ? (
          <Notice tone="warning" title="Couldn’t read the log">
            {errorMessage(log.error)}
          </Notice>
        ) : !log.data ? (
          <SkeletonLines lines={6} label="Loading the log…" />
        ) : (
          <LogViewer label={`Log of ${pod.name}`} lines={lines} height="22rem" status={`${lines.length} lines`} fileName={pod.name} />
        )}
      </div>
    </TaskDialog>
  )
}

export function KubernetesCluster({ status }: { status: KubernetesStatus }) {
  const pressure = Object.entries(status.status.node_pressure ?? {})
  const items: DetailItem[] = [
    { term: "Namespace", value: status.namespace ? <Copyable value={status.namespace} label="namespace" /> : "—" },
    {
      term: "Update strategy",
      value: status.strategy ? `${strategyLabel[status.strategy] ?? status.strategy}${status.active_color ? ` · serving ${status.active_color}` : ""}` : "Not deployed yet",
    },
    { term: "Last applied", value: status.applied_at ? formatRelative(status.applied_at) : "—" },
    {
      term: "Changed outside Kubeify",
      value: status.drift_corrections > 0 ? `Put back ${status.drift_corrections} ${status.drift_corrections === 1 ? "time" : "times"}${status.last_drift_at ? `, last ${formatRelative(status.last_drift_at).toLowerCase()}` : ""}` : "Nothing found",
    },
  ]
  return (
    <Section id="cluster" title="Cluster">
      <DetailList items={items} />
      {status.last_error ? (
        <div className={styles.after}>
          <Notice tone="warning" title="The last sync with the cluster failed">
            {status.last_error}
          </Notice>
        </div>
      ) : null}
      {pressure.length ? (
        <div className={styles.after}>
          <Notice tone="warning" title="Servers running low on resources">
            {pressure.map(([node, kinds]) => `${node}: ${kinds.join(", ")}`).join("; ")}
          </Notice>
        </div>
      ) : null}
    </Section>
  )
}

export function KubernetesEvents() {
  const { resource } = useResource()
  const key = resource.current_deployment_id ? `/resources/${resource.id}/kubernetes/events` : null
  const events = useApi<{ items: KubernetesEvent[] }>(key)
  usePolling(key, 30_000)
  return <EventsView events={events.data?.items} error={events.error} />
}

export function EventsView({ events, error }: { events?: KubernetesEvent[]; error?: unknown }) {
  const columns: Column<KubernetesEvent>[] = [
    { key: "message", header: "Event", cell: (row) => <StackedCell primary={row.message ?? row.reason ?? ""} secondary={`${row.object}${row.count > 1 ? ` · ${row.count} times` : ""}`} /> },
    { key: "type", header: "Type", cell: (row) => <span className={styles.nowrap}><Status tone={row.type === "Warning" ? "warning" : "idle"} label={row.type === "Warning" ? "Warning" : "Normal"} /></span>, hideOnNarrow: true },
    { key: "at", header: "When", cell: (row) => <span className={styles.nowrap}>{row.at ? formatRelative(row.at) : "—"}</span>, muted: true, align: "end" },
  ]
  return (
    <Section id="events" title="Events" description="From the last hour, newest first">
      {error && !events ? (
        <Notice tone="warning" title="Couldn’t read the events">
          {errorMessage(error)}
        </Notice>
      ) : (
        <DataTable label="Cluster events" dense columns={columns} rows={(events ?? []).slice(0, 12)} rowKey={(row) => `${row.object}-${row.at}-${row.reason}`} loading={!events && !error} empty="Nothing happened recently." />
      )}
    </Section>
  )
}

// ---------------------------------------------------------------- settings

// The errors of the cluster settings, by their path in them (rollout/steps/0/weight_percent).
function kubernetesErrors(error: unknown): Record<string, string> {
  const out: Record<string, string> = {}
  if (error instanceof ApiError) for (const item of error.fieldErrors) out[item.field.replace(/^\/?spec\/kubernetes\//, "")] ??= item.message
  return out
}

function useKubernetesSave() {
  const { resource, reload } = useResource()
  const [errors, setErrors] = useState<Record<string, string>>({})
  const save = async (patch: (stored: KubernetesSettings) => Partial<KubernetesSettings>) => {
    setErrors({})
    try {
      await updateResource(resource.id, (stored) => ({ spec: { ...stored.spec, kubernetes: { ...kubernetesOf(stored), ...patch(kubernetesOf(stored)) } } as SpecWithKubernetes }))
    } catch (caught) {
      setErrors(kubernetesErrors(caught))
      throw caught
    }
    // It is saved by now: the row says so without waiting for the page to catch up.
    void reload()
  }
  // For saveForm.
  const options = { errorsFor: kubernetesErrors, note: resource.current_deployment_id ? "It applies with the next deploy." : undefined }
  return { save, errors, options }
}

function firstError(errors: Record<string, string>, prefix: string): string | undefined {
  return Object.entries(errors).find(([key]) => key.startsWith(prefix))?.[1]
}

// A canary's steps are always sent, the default ones too.
const withSteps = (rollout: Rollout): Rollout => (rollout.type === "canary" ? { ...rollout, steps: rollout.steps ?? DEFAULT_STEPS } : rollout)

export function RolloutSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const initial: Rollout = kubernetesOf(resource).rollout ?? { type: "rolling" }
  const { save, errors, options } = useKubernetesSave()
  const form = useAppForm({
    defaultValues: { rollout: initial },
    onSubmit: ({ value }) => save(() => ({ rollout: withSteps(value.rollout) })),
  })
  const rollout = useSelector(form.store, (state) => state.values.rollout)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const setRollout = (next: Rollout) => form.setFieldValue("rollout", next)
  const steps = rollout.type === "canary" ? (rollout.steps ?? DEFAULT_STEPS) : []
  const setSteps = (next: CanaryStep[]) => rollout.type === "canary" && setRollout({ ...rollout, steps: next })
  const app = resource.kind === "app" || resource.kind === "service"
  return (
    <Section id="rollout" title="Update strategy" description="How a new version replaces the running one." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <FormField label="Strategy" disabled={!canEdit || !app} error={firstError(errors, "rollout")}>
          <Segmented
            aria-label="Strategy"
            options={[
              { value: "rolling", label: "Rolling" },
              { value: "blue_green", label: "Blue-green", disabled: !app },
              { value: "canary", label: "Canary", disabled: !app || (resource.spec.ports ?? []).length === 0 },
            ]}
            value={rollout.type}
            disabled={!canEdit}
            onValueChange={(value) => {
              if (value === "canary") setRollout({ type: "canary", steps: DEFAULT_STEPS, min_requests: 20 })
              else if (value === "blue_green") setRollout({ type: "blue_green" })
              else setRollout({ type: "rolling" })
            }}
          />
        </FormField>
        <p className={styles.muted}>
          {rollout.type === "rolling"
            ? "Copies are replaced a few at a time. New ones get traffic once their health check passes."
            : rollout.type === "blue_green"
              ? "The new version starts next to the old one at full size, and traffic switches once every copy is ready. The old one stays at zero copies for an instant switch back."
              : "A share of requests goes to the new version, step by step. A failing health check or a high error rate sends everything back."}
        </p>
        {rollout.type === "canary" ? (
          <>
            <div className={styles.listEditor} role="group" aria-label="Canary steps">
              {steps.map((step, index) => (
                <div key={index} className={styles.listRow} style={{ "--cols": 2 } as CSSProperties}>
                  <FormField label={`Step ${index + 1} traffic`} error={errors[`rollout/steps/${index}/weight_percent`]}>
                    <NumberField unit="%" min={1} max={99} value={step.weight_percent} onValueChange={(value) => setSteps(steps.map((s, i) => (i === index ? { ...s, weight_percent: value ?? 1 } : s)))} disabled={!canEdit} />
                  </FormField>
                  <FormField label="Hold for" error={errors[`rollout/steps/${index}/pause_seconds`]}>
                    <NumberField unit="seconds" min={0} max={3600} value={step.pause_seconds} onValueChange={(value) => setSteps(steps.map((s, i) => (i === index ? { ...s, pause_seconds: value ?? 0 } : s)))} disabled={!canEdit} />
                  </FormField>
                  {canEdit && steps.length > 1 ? (
                    <Button variant="ghost" size="sm" onClick={() => setSteps(steps.filter((_, i) => i !== index))} aria-label={`Remove step ${index + 1}`}>
                      Remove
                    </Button>
                  ) : null}
                </div>
              ))}
              {canEdit && steps.length < 10 ? (
                <div>
                  <Button variant="secondary" size="sm" onClick={() => setSteps([...steps, { weight_percent: Math.min(99, (steps.at(-1)?.weight_percent ?? 0) + 20), pause_seconds: 60 }])}>
                    Add step
                  </Button>
                </div>
              ) : null}
            </div>
            <FormField label="Roll back above this error rate" description="Server errors from the new version, as seen by Kubeify’s web router. Leave empty to judge on health checks only." error={errors["rollout/max_error_rate_percent"]}>
              <NumberField
                unit="%"
                min={1}
                max={100}
                value={rollout.max_error_rate_percent ?? null}
                onValueChange={(value) => setRollout({ ...rollout, max_error_rate_percent: value })}
                disabled={!canEdit}
              />
            </FormField>
          </>
        ) : null}
        <SaveBar dirty={JSON.stringify(initial) !== JSON.stringify(withSteps(rollout))} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

export function AutoscalingSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const initial = kubernetesOf(resource).autoscaling ?? null
  const start: Autoscaling = initial ?? { min_replicas: Math.max(1, resource.spec.replicas ?? 1), max_replicas: Math.max(2, (resource.spec.replicas ?? 1) * 2), cpu_percent: 80, memory_percent: null }
  const { save, errors, options } = useKubernetesSave()
  const form = useAppForm({
    defaultValues: { enabled: initial !== null, autoscaling: start },
    onSubmit: ({ value: { enabled, autoscaling } }) => save(() => ({ autoscaling: enabled ? autoscaling : null })),
  })
  const { enabled, autoscaling: value } = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const setValue = (next: Autoscaling) => form.setFieldValue("autoscaling", next)
  return (
    <Section id="autoscaling" title="Scale with load" description="The number of copies follows load, between a minimum and a maximum. Limits count the maximum." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <form.AppField name="enabled">
          {(field) => (
            <field.Switch label="Add and remove copies with load" disabled={!canEdit} description={enabled ? undefined : `Runs ${resource.spec.replicas ?? 1} ${(resource.spec.replicas ?? 1) === 1 ? "copy" : "copies"}.`} />
          )}
        </form.AppField>
        {enabled ? (
          <div className={styles.formPair}>
            <FormField label="Fewest copies" error={errors["autoscaling/min_replicas"]}>
              <NumberField min={1} max={50} value={value.min_replicas} onValueChange={(v) => setValue({ ...value, min_replicas: v ?? 1 })} disabled={!canEdit} />
            </FormField>
            <FormField label="Most copies" error={errors["autoscaling/max_replicas"]}>
              <NumberField min={1} max={50} value={value.max_replicas} onValueChange={(v) => setValue({ ...value, max_replicas: v ?? 1 })} disabled={!canEdit} />
            </FormField>
            <FormField label="Target CPU use" error={errors["autoscaling/cpu_percent"] ?? errors["autoscaling"]}>
              <NumberField unit="%" min={1} max={100} value={value.cpu_percent ?? null} onValueChange={(v) => setValue({ ...value, cpu_percent: v })} disabled={!canEdit} />
            </FormField>
            <FormField label="Target memory use" error={errors["autoscaling/memory_percent"]}>
              <NumberField unit="%" min={1} max={100} value={value.memory_percent ?? null} onValueChange={(v) => setValue({ ...value, memory_percent: v })} disabled={!canEdit} />
            </FormField>
          </div>
        ) : null}
        <SaveBar dirty={JSON.stringify(enabled ? value : null) !== JSON.stringify(initial)} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

function labelsToMap(labels: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const label of labels) {
    const at = label.indexOf("=")
    if (at > 0) out[label.slice(0, at)] = label.slice(at + 1)
  }
  return out
}

export function SchedulingSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const k = kubernetesOf(resource)
  const initial = {
    node_selector: k.scheduling?.node_selector ?? {},
    spread: k.scheduling?.spread ?? "preferred",
    zone_spread: k.scheduling?.zone_spread ?? false,
    disruption_budget: k.disruption_budget ?? true,
    session_affinity: k.session_affinity ?? false,
  }
  const { save, errors, options } = useKubernetesSave()
  const form = useAppForm({
    defaultValues: initial,
    onSubmit: ({ value: { node_selector, spread, zone_spread, disruption_budget, session_affinity } }) =>
      save(({ scheduling }) => ({ scheduling: { ...scheduling, node_selector, spread, zone_spread }, disruption_budget, session_affinity })),
  })
  const value = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section id="scheduling" title="Where copies run" description="Which servers copies may run on and how they spread out." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <form.AppField name="node_selector">
          {(field) => (
            <field.Box label="Server labels" description="Copies run only on servers that have every label (key=value)." error={firstError(errors, "scheduling/node_selector")} disabled={!canEdit}>
              <LabelsInput defaultValue={Object.entries(initial.node_selector).map(([key, v]) => `${key}=${v}`)} onValueChange={(labels) => field.handleChange(labelsToMap(labels))} placeholder="disktype=ssd" disabled={!canEdit} />
            </field.Box>
          )}
        </form.AppField>
        <form.AppField name="spread">
          {(field) => (
            <field.Segments
              label="Spread copies over servers"
              options={[
                { value: "preferred", label: "When possible" },
                { value: "required", label: "Always" },
                { value: "none", label: "Off" },
              ]}
              disabled={!canEdit}
            />
          )}
        </form.AppField>
        <form.AppField name="zone_spread">{(field) => <field.Switch label="Also spread over zones" disabled={!canEdit} />}</form.AppField>
        <form.AppField name="disruption_budget">
          {(field) => <field.Switch label="Keep copies running during server maintenance" description="With 2 or more copies, apps are moved off a server one copy at a time." disabled={!canEdit} />}
        </form.AppField>
        <form.AppField name="session_affinity">
          {(field) => <field.Switch label="Keep each visitor on the same copy" description="A visitor keeps reaching the copy they started with." disabled={!canEdit} />}
        </form.AppField>
        <SaveBar dirty={JSON.stringify(value) !== JSON.stringify(initial)} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

export function StorageSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const k = kubernetesOf(resource)
  const classes = useApi<{ items: StorageClass[] }>(`/resources/${resource.id}/kubernetes/storage-classes`)
  const initial = { storage_class: k.storage_class ?? "", volume_access_mode: k.volume_access_mode ?? "read_write_once", read_only_root_filesystem: k.read_only_root_filesystem ?? false }
  const { save, options } = useKubernetesSave()
  const form = useAppForm({
    defaultValues: initial,
    onSubmit: ({ value: { storage_class, ...rest } }) => save(() => ({ storage_class: storage_class || null, ...rest })),
  })
  const value = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const hasVolumes = (resource.spec.volumes ?? []).length > 0 || resource.kind === "volume" || resource.kind === "database"
  return (
    <Section id="storage" title="Storage in the cluster" description="Each storage volume becomes a claim in the cluster. A claim keeps its storage class once created." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <form.AppField name="storage_class">
          {(field) => (
            <field.Select
              label="Storage class"
              description={hasVolumes ? undefined : "No storage to place yet."}
              options={[
                { value: "", label: "Cluster default" },
                ...(classes.data?.items ?? []).map((c) => ({ value: c.name, label: `${c.name}${c.default ? " (default)" : ""} · ${c.provisioner}` })),
              ]}
              disabled={!canEdit || !hasVolumes}
            />
          )}
        </form.AppField>
        <form.AppField name="volume_access_mode">
          {(field) => (
            <field.Segments
              label="Used by"
              aria-label="Volume access"
              options={[
                { value: "read_write_once", label: "One server" },
                { value: "read_write_many", label: "Many servers" },
              ]}
              disabled={!canEdit || !hasVolumes}
            />
          )}
        </form.AppField>
        <form.AppField name="read_only_root_filesystem">
          {(field) => <field.Switch label="Make the app’s own files read-only" description="Only storage volumes and /tmp can be written to." disabled={!canEdit} />}
        </form.AppField>
        <SaveBar dirty={JSON.stringify(value) !== JSON.stringify(initial)} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

export function ClusterPlacement({ status }: { status: KubernetesStatus }) {
  return (
    <Section id="placement" title="Cluster" description="This environment deploys to a Kubernetes cluster." layout="aside" level={3}>
      <DetailList
        items={[
          { term: "Namespace", value: status.namespace ? <Copyable value={status.namespace} label="namespace" /> : "—" },
          { term: "Cluster", value: status.cluster_id ? <span className="mono">{status.cluster_id}</span> : "—" },
        ]}
      />
    </Section>
  )
}

// ---------------------------------------------------------------- advanced

export function AdvancedSections({ canEdit }: { canEdit: boolean }) {
  return (
    <Disclosure title="Advanced">
      <GeneratedYaml />
      <OverridePatches canEdit={canEdit} />
    </Disclosure>
  )
}

function YamlFrame({ label, yaml, footer }: { label: string; yaml: string; footer?: ReactNode }) {
  return (
    <figure className={styles.yamlFrame} aria-label={label}>
      <pre className="mono" tabIndex={0}>
        {yaml}
      </pre>
      {footer ? <figcaption>{footer}</figcaption> : null}
    </figure>
  )
}

export function GeneratedYaml() {
  const { resource } = useResource()
  const manifests = useApi<{ namespace: string; objects: Manifest[] }>(`/resources/${resource.id}/kubernetes/manifests`)
  const [{ target }, setFilter] = useFilters<{ target: string | null }>({ target: null })
  const objects = manifests.data?.objects ?? []
  const shown = objects.find((o) => o.target === target) ?? objects.find((o) => o.scope === "resource" && (o.kind === "Deployment" || o.kind === "StatefulSet")) ?? objects[0]
  return (
    <Section id="yaml" title="Generated YAML" description="What Kubeify applies to the cluster, including your patches. Secret values are hidden." layout="aside" level={3}>
      {manifests.error ? (
        <Notice tone="warning" title="Couldn’t render the objects">
          {errorMessage(manifests.error)}
        </Notice>
      ) : !manifests.data ? (
        <SkeletonLines lines={5} label="Rendering…" />
      ) : (
        <div className={styles.form}>
          <FormField label="Object">
            <SelectInput
              aria-label="Object"
              options={objects.map((o) => ({ value: o.target, label: `${o.target}${o.scope === "environment" ? " (environment)" : ""}` }))}
              value={shown?.target ?? null}
              onValueChange={(value) => setFilter("target", value)}
            />
          </FormField>
          {shown ? <YamlFrame label={`YAML of ${shown.target}`} yaml={shown.yaml} footer={<Copyable value={shown.yaml} label={`YAML of ${shown.target}`} display={`${shown.yaml.split("\n").length} lines`} />} /> : null}
        </div>
      )}
    </Section>
  )
}

const EXAMPLE = `[
  {
    "target": "Deployment/${"<slug>"}",
    "type": "merge",
    "patch": { "spec": { "minReadySeconds": 10, "template": { "spec": { "terminationGracePeriodSeconds": 60 } } } }
  }
]`

// What the server's allow-list accepts (crates/server/src/k8s/overrides.rs).
const PATCHABLE =
  "Only these can change: annotations and labels (not those owned by Kubeify, Kubernetes, Traefik, k3s or MetalLB); resources and probe timing of each container; shutdown grace period, affinity, topology spread and tolerations; update and history settings; autoscaler metrics and behavior; larger storage sizes. Images, commands, variables, volumes, security settings, services, routes, middlewares and network policies can’t be changed. A merge patch replaces whole lists, so use a JSON Patch for container fields."

export function OverridePatches({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const key = `/resources/${resource.id}/kubernetes/overrides`
  const stored = useApi<{ patches: OverridePatch[]; revision: number }>(key)
  const [problems, setProblems] = useState<string[]>([])
  const [checked, setChecked] = useState<Manifest[] | null>(null)
  type Mode = "validate" | "save"
  const [pending, setPending] = useState<Mode | null>(null)
  const saved = stored.data ? JSON.stringify(stored.data.patches, null, 2) : ""
  const form = useAppForm({
    defaultValues: { patches: null as string | null },
    onSubmitMeta: { mode: "validate" as Mode },
    onSubmit: async ({ value, meta, formApi }) => {
      const patches: unknown = JSON.parse((value.patches ?? saved).trim() || "[]")
      if (!Array.isArray(patches)) throw new SyntaxError("A list of patches: [ { target, type, patch } ]")
      if (meta.mode === "validate") {
        const result = await api.post<{ objects: Manifest[]; server_validated: boolean }>(`${key}/validate`, { patches })
        if (formApi.state.values.patches !== value.patches) return
        setChecked(result.objects)
        notify.success(result.server_validated ? "The cluster accepts these patches" : "Valid", { description: result.server_validated ? undefined : "Checked by Kubeify; the cluster checks them once the namespace exists." })
      } else {
        await api.put(key, { patches })
        notify.success("Patches saved", { description: "They apply with the next deploy." })
        await Promise.all([stored.reload(), invalidate(`/resources/${resource.id}/kubernetes/manifests`)])
        // The editor stays usable during a save. Never replace a newer draft with the saved copy.
        if (formApi.state.values.patches === value.patches) formApi.reset()
      }
    },
  })
  const text = useSelector(form.store, (state) => state.values.patches)
  const run = async (mode: Mode) => {
    if (form.state.isSubmitting) return
    setPending(mode)
    setProblems([])
    setChecked(null)
    try {
      await sendForm(form, { mode })
    } catch (caught) {
      if (form.state.values.patches !== text) {
        // A failed save still matters, but its field errors describe the previous draft.
        if (mode === "save") notify.error("Couldn’t save patches", { description: "The earlier changes weren’t saved. Your current edits are still here." })
        return
      }
      if (caught instanceof SyntaxError) setProblems([`Not valid JSON: ${caught.message}`])
      else if (caught instanceof ApiError && caught.fieldErrors.length) setProblems(caught.fieldErrors.map((f) => `${f.field.replace(/^patches\//, "Patch ")}: ${plainer(f.message)}`))
      else setProblems([errorMessage(caught)])
    } finally {
      setPending(null)
    }
  }
  return (
    <Section id="overrides" title="Override patches" description="Change a few safe fields of what Kubeify applies. Anything else is refused, and the message names the field." layout="aside" level={3}>
      <div className={styles.form}>
        <FormField label="Patches (JSON)" description={`Name each object as Kind/name, as in the YAML above. ${PATCHABLE} Example: ${EXAMPLE.replace(/\s+/g, " ").replace("<slug>", resource.slug)}`} disabled={!canEdit}>
          <CodeEditor
            rows={10}
            value={text ?? saved}
            onChange={(event) => {
              form.setFieldValue("patches", event.target.value)
              setChecked(null)
              setProblems([])
            }}
            disabled={!canEdit}
          />
        </FormField>
        {problems.length ? (
          <Notice tone="danger" title="These patches can’t be used" live>
            <ul className={styles.errors}>
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </Notice>
        ) : null}
        {checked?.map((o) => <YamlFrame key={o.target} label={`Patched ${o.target}`} yaml={o.yaml} footer={`Patched ${o.target}`} />)}
        {canEdit ? (
          <div className={styles.formActions}>
            <Button type="button" variant="secondary" onClick={() => void run("validate")} disabled={pending !== null} pending={pending === "validate"}>
              Validate
            </Button>
            <Button type="button" onClick={() => void run("save")} disabled={pending !== null || text === null} pending={pending === "save"}>
              Save patches
            </Button>
          </div>
        ) : null}
      </div>
    </Section>
  )
}

// ---------------------------------------------------------------- claim files

interface ClaimView {
  name: string
  storage_class: string | null
  size: string | null
  phase: string | null
  access_modes: string[]
}

interface ClaimEntry {
  name: string
  type: "file" | "directory" | "symlink" | "other"
  size: number
  modified: number
}

// Read-only browser over the resource's claims (a helper pod mounts the claim read-only).
export function ClaimFiles() {
  const { resource } = useResource()
  const claims = useApi<{ items: ClaimView[] }>(`/resources/${resource.id}/kubernetes/volumes`)
  const [claim, setClaim] = useState<string | null>(null)
  const [path, setPath] = useState("")
  const [preview, setPreview] = useState<{ name: string; text: string; truncated: boolean } | null>(null)
  const listing = useApi<{ path: string; entries: ClaimEntry[] }>(claim ? `/resources/${resource.id}/kubernetes/volumes/${encodeURIComponent(claim)}/files?path=${encodeURIComponent(path)}` : null)
  const open = async (entry: ClaimEntry) => {
    if (!claim) return
    const next = path ? `${path}/${entry.name}` : entry.name
    if (entry.type === "directory") {
      setPath(next)
      setPreview(null)
      return
    }
    try {
      const response = await fetch(apiUrl(`/resources/${resource.id}/kubernetes/volumes/${encodeURIComponent(claim)}/files/content`, { path: next }), { credentials: "same-origin" })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      const text = await response.text()
      setPreview({ name: next, text, truncated: response.headers.get("x-kubeify-truncated") === "true" })
    } catch (caught) {
      notify.error(`Couldn’t read ${entry.name}`, { description: errorMessage(caught) })
    }
  }
  const claimColumns: Column<ClaimView>[] = [
    { key: "name", header: "Storage claim", cell: (row) => row.name, mono: true },
    { key: "class", header: "Storage class", cell: (row) => row.storage_class ?? "default", muted: true, hideOnNarrow: true },
    { key: "size", header: "Size", cell: (row) => row.size ?? "—", align: "end" },
    { key: "phase", header: "State", cell: (row) => <Status tone={row.phase === "Bound" ? "success" : row.phase === "Lost" ? "danger" : "progress"} label={row.phase === "Bound" ? "Ready" : row.phase === "Lost" ? "Lost" : "Waiting"} /> },
  ]
  const entryColumns: Column<ClaimEntry>[] = [
    { key: "name", header: "Name", cell: (row) => `${row.name}${row.type === "directory" ? "/" : ""}`, mono: true, sortValue: (row) => `${row.type === "directory" ? 0 : 1}${row.name}` },
    { key: "size", header: "Size", cell: (row) => (row.type === "file" ? `${row.size} B` : "—"), align: "end", hideOnNarrow: true },
    { key: "modified", header: "Modified", cell: (row) => formatRelative(new Date(row.modified * 1000).toISOString()), muted: true, align: "end", hideOnNarrow: true },
  ]
  return (
    <Section id="claims" title="Files in storage" description="You can look at these files here but not change them." layout="aside" level={3}>
      {claims.error ? (
        <Notice tone="warning" title="Couldn’t list the storage">
          {errorMessage(claims.error)}
        </Notice>
      ) : (
        <div className={styles.form}>
          <DataTable label="Storage claims" dense columns={claimColumns} rows={claims.data?.items ?? []} rowKey={(row) => row.name} loading={!claims.data} empty="No storage yet. It’s created on the first deploy." onRowSelect={(row) => {
                setClaim(row.name)
                setPath("")
                setPreview(null)
              }} />
          {claim ? (
            <>
              <p className={styles.muted}>
                <span className="mono">
                  {claim}:/{path}
                </span>
                {path ? (
                  <>
                    {" · "}
                    <button type="button" className="link" onClick={() => {
                        setPath(path.split("/").slice(0, -1).join("/"))
                        setPreview(null)
                      }}>
                      Up one level
                    </button>
                  </>
                ) : null}
              </p>
              {listing.error ? (
                <Notice tone="warning" title="Couldn’t list the folder">
                  {errorMessage(listing.error)}
                </Notice>
              ) : (
                <DataTable label={`Files in ${claim}`} dense columns={entryColumns} rows={listing.data?.entries ?? []} rowKey={(row) => row.name} loading={!listing.data} empty="Empty folder." onRowSelect={(row) => void open(row)} />
              )}
              {preview ? <YamlFrame label={`Content of ${preview.name}`} yaml={preview.text} footer={preview.truncated ? `${preview.name} · first 1 MB` : preview.name} /> : null}
            </>
          ) : null}
        </div>
      )}
    </Section>
  )
}
