"use client"

import { useEffect, useMemo, useState, type ComponentProps } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { ConfirmDialog, DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, Segmented, SelectInput, TextInput } from "@/components/ui/forms"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, StatusDot } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { agentConnected, formatBytes } from "@/features/resources/model"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type {
  DockerPrunePlan,
  DockerPruneResult,
  HostUpdatePlanView,
  HostUpdateRun,
  MaintenanceWindow,
  PruneCandidate,
  MaintenancePolicyOverride,
  Server,
  ServerDisk,
  ServerMaintenancePolicy,
  ServerUpdates,
  UpdateItem,
} from "@/lib/api/types"
import { apiKey, invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { MANAGE_REASON } from "./access"
import { minutes, runActive, runStatus, runSummary, stepTone, updatable, volumePhrase, weekdayOptions, windowLabel } from "./updates-model"
import styles from "./updates.module.css"

export function UpdatesTab({ server, canManage }: { server: Server; canManage: boolean }) {
  const base = `/servers/${server.id}`
  const key = `${base}/updates`
  const runsKey = apiKey(`${base}/updates/runs`, { limit: 20 })
  const updates = useApi<ServerUpdates>(server.removed_at ? null : key)
  const runs = useApi<HostUpdateRun[]>(server.removed_at ? null : runsKey)
  const active = updates.data?.active_run ?? null
  usePolling(server.removed_at ? null : key, runActive(active) ? 3_000 : 60_000)
  usePolling(server.removed_at ? null : runsKey, runActive(active) ? 3_000 : 60_000)
  const [checking, setChecking] = useState(false)
  const [dialogItems, setDialogItems] = useState<string[] | null>(null)
  const [rebooting, setRebooting] = useState(false)
  const [openRun, setOpenRun] = useState<string | null>(null)
  const [cancelling, setCancelling] = useState<HostUpdateRun | null>(null)

  if (server.removed_at) return <p className={styles.muted}>This server was removed.</p>

  const data = updates.data
  const connected = agentConnected(server)
  const items = data?.items ?? []
  const pending = updatable(items)
  const busy = runActive(active)

  const check = async () => {
    setChecking(true)
    try {
      await api.post(`${key}/detect`)
      await invalidate(key)
      notify.success("Checked for updates")
    } catch (caught) {
      notify.error("Couldn’t check for updates", { description: errorMessage(caught) })
    } finally {
      setChecking(false)
    }
  }

  const columns: Column<UpdateItem>[] = [
    { key: "item", header: "Item", cell: (row) => <StackedCell primary={row.label} secondary={row.note ?? undefined} hideSecondaryOnNarrow /> },
    { key: "current", header: "Installed", cell: (row) => <span className={`mono ${styles.version}`}>{row.current ?? "—"}</span>, hideOnNarrow: true },
    {
      key: "latest",
      header: "Available",
      cell: (row) =>
        row.update_available ? (
          <span className={styles.available}>
            <span className={row.component === "os" ? undefined : `mono ${styles.version}`}>{row.latest ?? "—"}</span>
            {row.security_updates > 0 ? <span className={styles.security}>{plural(row.security_updates, "security fix", "security fixes")}</span> : null}
          </span>
        ) : (
          <span className={styles.muted}>Up to date</span>
        ),
    },
    {
      key: "notes",
      header: "Release notes",
      hideOnNarrow: true,
      cell: (row) =>
        row.changelog_url ? (
          <a className="link muted" href={row.changelog_url} target="_blank" rel="noreferrer noopener">
            Release notes<span className="visually-hidden"> for {row.label} (opens in a new tab)</span>
          </a>
        ) : null,
    },
    {
      key: "actions",
      header: "",
      align: "end",
      cell: (row) =>
        row.action === "update" && row.update_available ? (
          canManage ? (
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => setDialogItems([row.component])}>
              Update…<span className="visually-hidden"> {row.label}</span>
            </Button>
          ) : null
        ) : row.action === "self_update" ? (
          <span className={styles.muted}>With Kubeify</span>
        ) : null,
    },
  ]

  return (
    <div className={styles.stack}>
      <Section
        id="updates"
        title="Updates"
        description={data?.scanned_at ? `Checked ${formatRelative(data.scanned_at).toLowerCase()}` : data ? "Not checked yet" : undefined}
        actions={
          canManage ? (
            <span className={styles.actions}>
              <Button size="sm" variant="secondary" onClick={() => void check()} disabled={checking || !connected} aria-busy={checking || undefined}>
                {checking ? "Checking…" : "Check now"}
              </Button>
              {pending.length > 0 ? (
                <Button size="sm" variant="primary" disabled={busy} onClick={() => setDialogItems(["all"])}>
                  Update all…
                </Button>
              ) : null}
            </span>
          ) : null
        }
      >
        {updates.error && !data ? (
          <LoadError error={updates.error} onRetry={() => updates.reload()} what="the updates" />
        ) : !data ? (
          <SkeletonLines lines={5} label="Loading updates…" />
        ) : (
          <div className={styles.content}>
            {!connected ? (
              <Notice tone="warning" title="The agent isn’t connected">
                Updates are checked and applied by the server’s agent. They run once it reconnects.
              </Notice>
            ) : null}
            {active ? <ActiveRun run={active} canManage={canManage} onOpen={() => setOpenRun(active.id)} onCancel={() => setCancelling(active)} /> : null}
            <SecurityNotice updates={data} onOpenRun={setOpenRun} />
            {data.scan_error ? (
              <Notice tone="warning" title="The last check failed">
                {data.scan_error}
              </Notice>
            ) : null}
            {data.warnings.length > 0 ? (
              <Notice tone="warning" title="Update check warnings">
                {data.warnings.join(" ")}
              </Notice>
            ) : null}
            {data.reboot_required ? (
              <Notice
                tone="warning"
                title="A reboot is pending"
                action={
                  canManage ? (
                    <Button size="sm" variant="secondary" disabled={busy} onClick={() => setRebooting(true)}>
                      Reboot…
                    </Button>
                  ) : null
                }
              >
                {sentence(data.reboot_reasons.join("; ")) || "Updated packages take effect after a reboot."} Kubeify never reboots on its own.
              </Notice>
            ) : null}
            <DataTable
              label={`Updates for ${server.name}`}
              columns={columns}
              rows={items}
              rowKey={(row) => row.component}
              empty={data.scanned_at ? "Nothing detected." : "Not checked yet. Check now to see what can be updated."}
            />
            {!canManage ? <p className={styles.hint}>{MANAGE_REASON}</p> : null}
            {!data.reboot_required && canManage ? (
              <p className={styles.hint}>
                <button type="button" className={`link muted ${styles.textButton}`} disabled={busy} onClick={() => setRebooting(true)}>
                  Reboot this server…
                </button>
              </p>
            ) : null}
          </div>
        )}
      </Section>

      <HistorySection runs={runs} onOpen={setOpenRun} />
      <WindowsSection server={server} updates={data} canManage={canManage} />
      <AutomaticSection server={server} canManage={canManage} />
      <DiskSection server={server} canManage={canManage} connected={connected} />

      {dialogItems && data ? <UpdateDialog server={server} updates={data} items={dialogItems} onClose={() => setDialogItems(null)} /> : null}
      {rebooting ? <RebootDialog server={server} hasWindow={(data?.windows.length ?? 0) > 0} onClose={() => setRebooting(false)} /> : null}
      <RunPanel server={server} runId={openRun} onClose={() => setOpenRun(null)} />
      {cancelling ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) setCancelling(null)
          }}
          title="Cancel this run?"
          description={
            cancelling.state === "running"
              ? "It stops before its next step. A package operation that already started always finishes."
              : "It won’t start. Nothing on the server changes."
          }
          confirmLabel="Cancel run"
          onConfirm={async () => {
            await api.post(`${base}/updates/runs/${cancelling.id}/cancel`)
            notify.success("Cancelling")
            await invalidate(key, runsKey)
            setCancelling(null)
          }}
        />
      ) : null}
    </div>
  )
}

// "kernel x is installed" → "Kernel x is installed."
function sentence(text: string): string {
  const t = text.trim()
  if (!t) return ""
  return `${t.charAt(0).toUpperCase()}${t.slice(1)}${/[.!?]$/.test(t) ? "" : "."}`
}

function ActiveRun({ run, canManage, onOpen, onCancel }: { run: HostUpdateRun; canManage: boolean; onOpen: () => void; onCancel: () => void }) {
  const status = runStatus(run)
  const step = run.steps.find((s) => s.state === "running")
  const when =
    run.state === "scheduled" && run.window_start ? `Starts ${formatDateTime(run.window_start)}` : step ? step.title : undefined
  return (
    <Notice
      tone={status.tone === "progress" ? "progress" : "pending"}
      title={`${runSummary(run)}: ${status.label.toLowerCase()}`}
      live
      action={
        <span className={styles.actions}>
          <Button size="sm" variant="ghost" onClick={onOpen}>
            Details
          </Button>
          {canManage && !run.cancel_requested_at ? (
            <Button size="sm" variant="ghost" onClick={onCancel}>
              Cancel…
            </Button>
          ) : null}
        </span>
      }
    >
      {when}
    </Notice>
  )
}

function HistorySection({ runs, onOpen }: { runs: ReturnType<typeof useApi<HostUpdateRun[]>>; onOpen: (id: string) => void }) {
  const columns: Column<HostUpdateRun>[] = [
    { key: "what", header: "Run", cell: (row) => runSummary(row) },
    { key: "state", header: "Result", cell: (row) => <Status {...runStatus(row)} /> },
    { key: "when", header: "Requested", cell: (row) => formatRelative(row.created_at), muted: true, hideOnNarrow: true, sortValue: (row) => row.created_at },
    {
      key: "finished",
      header: "Finished",
      cell: (row) => (row.finished_at ? formatDateTime(row.finished_at) : "—"),
      muted: true,
      hideOnNarrow: true,
    },
  ]
  return (
    <Section id="update-history" title="History" description={runs.data ? `${runs.data.length}` : undefined}>
      {runs.error && !runs.data ? (
        <LoadError error={runs.error} onRetry={() => runs.reload()} what="the update history" />
      ) : (
        <DataTable
          label="Update and reboot history"
          columns={columns}
          rows={runs.data ?? []}
          rowKey={(row) => row.id}
          loading={runs.loading && !runs.data}
          empty="No updates or reboots yet."
          onRowSelect={(row) => onOpen(row.id)}
        />
      )}
    </Section>
  )
}

// The run's log, split into lines only when the text changes (it's polled every few seconds while running).
function RunLog({ text, ...props }: { text: string } & Omit<ComponentProps<typeof LogViewer>, "lines">) {
  const lines = useMemo(() => logLines(text), [text])
  return <LogViewer {...props} lines={lines} />
}

function logLines(text: string): LogLine[] {
  return text
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((line, i) => {
      const m = /^(\d{4}-\d{2}-\d{2}T\S+)\s(.*)$/.exec(line)
      const time = m ? Date.parse(m[1] ?? "") : NaN
      const body = m ? (m[2] ?? "") : line
      const level = /\b(failed|error|E:)\b/i.test(body) ? "error" : /\b(rolled back|restoring|warning)\b/i.test(body) ? "warn" : "info"
      return { id: String(i), time: Number.isNaN(time) ? 0 : time, level, text: body }
    })
}

function RunPanel({ server, runId, onClose }: { server: Server; runId: string | null; onClose: () => void }) {
  const key = runId ? `/servers/${server.id}/updates/runs/${runId}` : null
  const run = useApi<HostUpdateRun>(key)
  usePolling(key, runActive(run.data) ? 3_000 : 60_000)
  const r = run.data
  return (
    <SidePanel open={Boolean(runId)} onOpenChange={(open) => (open ? undefined : onClose())} title={r ? runSummary(r) : "Run"} description={r ? <Status {...runStatus(r)} /> : undefined}>
      {!r ? (
        <SkeletonLines lines={6} label="Loading run…" />
      ) : (
        <div className={styles.stack}>
          {r.error_message ? (
            <Notice tone={r.state === "rolled_back" ? "warning" : "danger"} title={r.state === "rolled_back" ? "Rolled back" : "Failed"}>
              {r.error_message}
            </Notice>
          ) : null}
          <ol className={styles.steps} aria-label="Steps">
            {r.steps.map((s) => (
              <li key={s.key}>
                <StatusDot tone={stepTone(s.state)} />
                <span className={styles.stepTitle}>{s.title}</span>
                <span className={styles.stepState}>{s.state.replace("_", " ")}</span>
                {s.detail ? <span className={styles.stepDetail}>{s.detail}</span> : null}
              </li>
            ))}
          </ol>
          {r.items.some((i) => i.packages.length > 0) ? (
            <DetailList
              label="Packages"
              items={r.items
                .filter((i) => i.packages.length > 0)
                .map((i) => ({
                  term: i.label,
                  value: <span className="mono">{i.packages.map((p) => `${p.name} ${p.from} → ${p.to}`).join(", ")}</span>,
                }))}
            />
          ) : null}
          {r.plan.stop_order.length > 0 ? (
            <p className={styles.hint}>
              Stopped and restarted: {r.plan.stop_order.map((x) => x.slug).join(", ")}
            </p>
          ) : null}
          <RunLog text={r.log ?? ""} label="Run log" height="22rem" status={runActive(r) ? "Live" : formatDateTime(r.finished_at ?? r.created_at)} live={runActive(r)} fileName={`update-${r.id}`} />
        </div>
      )}
    </SidePanel>
  )
}

function UpdateDialog({ server, updates, items, onClose }: { server: Server; updates: ServerUpdates; items: string[]; onClose: () => void }) {
  const base = `/servers/${server.id}`
  const os = updates.items.find((i) => i.component === "os")
  const showPackages = (items.includes("all") || items.includes("os")) && os && os.packages.length > 0
  const [packages, setPackages] = useState<string[]>(() => os?.packages.map((p) => p.name) ?? [])
  // The plan of the current selection (answers for older selections are ignored).
  const [planned, setPlanned] = useState<{ key: string; plan?: HostUpdatePlanView; problem?: string } | null>(null)
  const [submitProblem, setSubmitProblem] = useState<string | null>(null)
  const [when, setWhen] = useState<"now" | "window">("now")
  const [typed, setTyped] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  const hasWindow = updates.windows.length > 0
  const allPackages = os ? packages.length === os.packages.length && os.packages.every((p) => packages.includes(p.name)) : true
  const securityPackages = os?.packages.filter((p) => p.security).map((p) => p.name) ?? []
  const body = useMemo(
    () => ({
      items: showPackages && packages.length === 0 ? items.filter((i) => i !== "os") : items,
      os_packages: showPackages && !allPackages ? packages : undefined,
    }),
    [items, packages, showPackages, allPackages],
  )

  const bodyKey = JSON.stringify(body)
  useEffect(() => {
    if (body.items.length === 0) return
    let live = true
    api
      .post<HostUpdatePlanView>(`${base}/updates/plan`, body)
      .then((p) => {
        if (live) setPlanned({ key: bodyKey, plan: p })
      })
      .catch((caught: unknown) => {
        if (live) setPlanned({ key: bodyKey, problem: errorMessage(caught) })
      })
    return () => {
      live = false
    }
  }, [base, body, bodyKey])
  const current = planned?.key === bodyKey ? planned : null
  const plan = current?.plan ?? null
  const problem = body.items.length === 0 ? "Choose at least one package." : (submitProblem ?? current?.problem ?? null)

  const confirmOk = !plan?.plan.confirm_required || typed.trim() === server.name
  const title = items.includes("all") ? "Update all" : `Update ${updates.items.find((i) => i.component === items[0])?.label ?? items[0]}`
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      size="lg"
      title={title}
      description={`${server.name}. One server at a time per cluster or pool; each item is verified before the next.`}
      submitLabel={when === "window" ? "Schedule" : "Update now"}
      submitDisabled={!plan || !confirmOk}
      onSubmit={async () => {
        setErrors({})
        try {
          await api.post<HostUpdateRun>(`${base}/updates/runs`, { ...body, when, confirm: plan?.plan.confirm_required ? typed.trim() : undefined })
          notify.success(when === "window" ? "Scheduled for the maintenance window" : "Update started")
          await invalidate(`${base}/updates`, (k) => k.startsWith(`${base}/updates/runs`))
          return true
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length === 0) setSubmitProblem(errorMessage(caught))
          return false
        }
      }}
    >
      {showPackages && os ? (
        <fieldset className={styles.packages}>
          <legend className={styles.legend}>OS packages{updates.package_manager ? ` (${updates.package_manager})` : ""}</legend>
          <div className={styles.actions}>
            <CheckboxField
              label="All packages"
              checked={allPackages ? true : packages.length === 0 ? false : "indeterminate"}
              onCheckedChange={(checked) => setPackages(checked ? os.packages.map((p) => p.name) : [])}
            />
            {items.length === 1 && items[0] === "os" && securityPackages.length > 0 && securityPackages.length < os.packages.length ? (
              <Button type="button" size="sm" variant="ghost" onClick={() => setPackages(securityPackages)}>
                Select security fixes only
              </Button>
            ) : null}
          </div>
          <div className={styles.packageList}>
            {os.packages.toSorted((a, b) => Number(b.security) - Number(a.security)).map((p) => (
              <CheckboxField
                key={p.name}
                mono
                label={p.name}
                description={`${p.current} → ${p.latest}${p.security ? " · security" : ""}`}
                checked={packages.includes(p.name)}
                onCheckedChange={(checked) => setPackages((cur) => (checked ? [...cur, p.name] : cur.filter((n) => n !== p.name)))}
              />
            ))}
          </div>
        </fieldset>
      ) : null}
      {problem ? (
        <Notice tone="warning" title="This update can’t start">
          {problem}
        </Notice>
      ) : null}
      {plan ? (
        <>
          <ol className={styles.planList} aria-label="What changes, in order">
            {plan.items.map((i) => (
              <li key={i.component}>
                <span className={styles.stepTitle}>{i.label}</span>{" "}
                {i.packages.length > 0 ? (
                  <span className={styles.hint}>{plural(i.packages.length, "package")}</span>
                ) : (
                  <span className="mono">
                    {i.from ?? "?"} → {i.to ?? "?"}
                  </span>
                )}
              </li>
            ))}
          </ol>
          {plan.plan.stop_order.length > 0 ? (
            <div>
              <p className={styles.legend}>Stops in this order, starts in reverse (databases first)</p>
              <ol className={styles.planList} aria-label="Affected workloads">
                {plan.plan.stop_order.map((r) => (
                  <li key={r.id}>
                    <span className={styles.stepTitle}>{r.slug}</span> <span className={styles.hint}>{r.kind} · {r.location}</span>
                  </li>
                ))}
              </ol>
            </div>
          ) : null}
          {plan.plan.notes.map((n) => (
            <p key={n} className={styles.note}>
              {n}
            </p>
          ))}
          <FormField label="When" description={hasWindow ? undefined : "Add a maintenance window below to schedule updates."}>
            <Segmented
              aria-label="When"
              value={when}
              onValueChange={(v: string | null) => setWhen(v === "window" ? "window" : "now")}
              options={[
                { value: "now", label: "Now" },
                { value: "window", label: "In the maintenance window", disabled: !hasWindow },
              ]}
            />
          </FormField>
          {plan.plan.confirm_required ? (
            <FormField label={`Type ${server.name} to confirm`} error={errors.confirm} name="confirm">
              <TextInput mono value={typed} onValueChange={(v: string) => setTyped(v)} autoComplete="off" spellCheck={false} autoCapitalize="off" />
            </FormField>
          ) : null}
        </>
      ) : !problem ? (
        <SkeletonLines lines={3} label="Planning…" />
      ) : null}
    </TaskDialog>
  )
}

function RebootDialog({ server, hasWindow, onClose }: { server: Server; hasWindow: boolean; onClose: () => void }) {
  const base = `/servers/${server.id}`
  const plan = useApi<HostUpdatePlanView>(`${base}/reboot/plan`)
  const consequences = plan.data
    ? [
        ...(plan.data.plan.stop_order.length > 0
          ? [`Stops ${plan.data.plan.stop_order.map((r) => r.slug).join(", ")} first (apps, then databases) and starts them again afterwards (databases first).`]
          : ["No Kubeify workloads run here."]),
        ...plan.data.plan.notes.filter((n) => !n.startsWith("Planned outage")),
        "Waits for the server to come back with a new boot, then checks Docker, the edge router and every workload.",
      ]
    : ["Loading what happens…"]
  return (
    <DestructiveConfirm
      trigger={false}
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      resourceName={server.name}
      resourceKind="server"
      actionLabel="Reboot now"
      description={hasWindow ? "It reboots right away (schedule it for the window from the API instead). Here’s what happens:" : "Here’s what happens:"}
      consequences={consequences}
      onConfirm={async () => {
        await api.post(`${base}/reboot`, { confirm: server.name })
        notify.success(`Rebooting ${server.name}`)
        await invalidate(`${base}/updates`, (k) => k.startsWith(`${base}/updates/runs`))
        onClose()
      }}
    />
  )
}

// Pending security updates up front, with what will happen to them (n70): the policy installs them in the next
// window, or they wait for someone. A failed automatic run is never retried for the same packages, so it's named.
function SecurityNotice({ updates, onOpenRun }: { updates: ServerUpdates; onOpenRun: (id: string) => void }) {
  const auto = updates.automatic
  const failed = auto.last_run_id && (auto.last_run_state === "failed" || auto.last_run_state === "rolled_back")
  const n = updates.security_updates
  // An agent older than guarded updates never updates automatically (it would drop the safeguards).
  const outdated = auto.enabled && !auto.agent_supported
  const nextWindow = updates.windows.map((w) => w.next_start).filter((t): t is string => Boolean(t)).sort()[0]
  return (
    <>
      {failed ? (
        <Notice
          tone="warning"
          title="The automatic security update didn’t go through"
          action={
            <Button size="sm" variant="secondary" onClick={() => onOpenRun(auto.last_run_id!)}>
              View run
            </Button>
          }
        >
          {auto.last_run_state === "rolled_back" ? "It was rolled back." : "It failed."} The same packages aren’t tried again automatically; update them by hand once the cause is fixed.
        </Notice>
      ) : null}
      {outdated && n === 0 ? (
        <Notice title="Automatic security updates are paused">
          This server’s agent is older than the control plane. Update the agent to enable automatic security updates.
        </Notice>
      ) : null}
      {n > 0 ? (
        <Notice tone="warning" title={`${plural(n, "security update", "security updates")} pending`}>
          {outdated
            ? "They wait for you: this server’s agent is older than the control plane. Update the agent to enable automatic security updates, or update now."
            : auto.enabled
              ? auto.has_window
                ? `They install automatically in the next maintenance window${nextWindow ? `, ${formatDateTime(nextWindow)}` : ""}. Nothing reboots on its own.`
                : "Automatic security updates are on, but this server has no maintenance window, so they wait for you. Add a window below or update now."
              : "Update now, or turn on automatic security updates below to install them in the maintenance window."}
        </Notice>
      ) : null}
    </>
  )
}

type Choice = "inherit" | "on" | "off"
const toChoice = (v: boolean | null | undefined): Choice => (v === true ? "on" : v === false ? "off" : "inherit")
const fromChoice = (c: Choice): boolean | null => (c === "on" ? true : c === "off" ? false : null)
const SOURCE: Record<string, string> = { instance: "instance default", cluster: "cluster setting", server: "this server" }

// This server's own choice over the instance (and cluster) setting: each field can follow the default.
function AutomaticSection({ server, canManage }: { server: Server; canManage: boolean }) {
  const key = `/servers/${server.id}/maintenance-policy`
  const policy = useApi<ServerMaintenancePolicy>(key)
  const [saving, setSaving] = useState(false)
  const data = policy.data
  const save = async (patch: Partial<MaintenancePolicyOverride>) => {
    if (!data) return
    setSaving(true)
    try {
      const body: MaintenancePolicyOverride = {
        auto_security_updates: data.auto_security_updates ?? null,
        auto_security_include_docker: data.auto_security_include_docker ?? null,
        ...patch,
      }
      await api.put(key, body)
      notify.success("Saved")
      await invalidate(key, `/servers/${server.id}/updates`)
    } catch (caught) {
      notify.error("Couldn’t save", { description: errorMessage(caught) })
    } finally {
      setSaving(false)
    }
  }
  const effective = data?.effective
  const label = (on: boolean) => (on ? "on" : "off")
  return (
    <Section
      id="automatic-security-updates"
      title="Automatic security updates"
      description={
        effective
          ? `${effective.enabled ? "On" : "Off"} (${SOURCE[effective.source] ?? effective.source}). Security packages install in the maintenance window; nothing reboots on its own.`
          : undefined
      }
    >
      {policy.error && !data ? (
        <LoadError error={policy.error} onRetry={() => policy.reload()} what="the setting" />
      ) : !data || !effective ? (
        <SkeletonLines lines={2} label="Loading the setting…" />
      ) : (
        <div className={styles.content}>
          <FormField label="Install security updates">
            <Segmented
              aria-label="Install security updates automatically"
              value={toChoice(data.auto_security_updates)}
              disabled={!canManage || saving}
              onValueChange={(v: string | null) => void save({ auto_security_updates: fromChoice((v as Choice) ?? "inherit") })}
              options={[
                { value: "inherit", label: data.auto_security_updates == null ? `Default (${label(effective.enabled)})` : "Default" },
                { value: "on", label: "Automatically" },
                { value: "off", label: "By hand" },
              ]}
            />
          </FormField>
          <FormField label="Docker and containerd" description="Updating them stops this server’s workloads and starts them again.">
            <Segmented
              aria-label="Include Docker and containerd"
              value={toChoice(data.auto_security_include_docker)}
              disabled={!canManage || saving || !effective.enabled}
              onValueChange={(v: string | null) => void save({ auto_security_include_docker: fromChoice((v as Choice) ?? "inherit") })}
              options={[
                { value: "inherit", label: data.auto_security_include_docker == null ? `Default (${effective.include_docker ? "included" : "left out"})` : "Default" },
                { value: "on", label: "Include" },
                { value: "off", label: "Leave out" },
              ]}
            />
          </FormField>
        </div>
      )}
    </Section>
  )
}

function WindowsSection({ server, updates, canManage }: { server: Server; updates: ServerUpdates | undefined; canManage: boolean }) {
  const key = `/servers/${server.id}/maintenance-windows`
  const own = useApi<MaintenanceWindow[]>(key)
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<MaintenanceWindow | null>(null)
  const inherited = updates?.window_source === "cluster" ? updates.windows : []
  const columns: Column<MaintenanceWindow>[] = [
    { key: "when", header: "Window", cell: (row) => windowLabel(row) },
    { key: "next", header: "Next", cell: (row) => (row.next_start ? formatDateTime(row.next_start) : "—"), muted: true, hideOnNarrow: true },
    {
      key: "actions",
      header: "",
      align: "end",
      width: "3rem",
      cell: (row) =>
        canManage && row.server_id ? <ActionMenu label={`Actions for window ${windowLabel(row)}`} items={[{ id: "remove", label: "Remove…", danger: true, onSelect: () => setRemoving(row) }]} /> : null,
    },
  ]
  const rows = (own.data?.length ?? 0) > 0 ? (own.data ?? []) : inherited
  return (
    <Section
      id="maintenance-windows"
      title="Maintenance windows"
      description={inherited.length > 0 && (own.data?.length ?? 0) === 0 ? "From its cluster" : undefined}
      actions={
        canManage ? (
          <Button size="sm" variant="secondary" onClick={() => setAdding(true)}>
            Add window
          </Button>
        ) : null
      }
    >
      <DataTable
        label="Maintenance windows"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        loading={own.loading && !own.data}
        empty="No window. Updates run only when started by hand."
        dense
      />
      {adding ? <WindowDialog serverId={server.id} onClose={() => setAdding(false)} /> : null}
      {removing ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) setRemoving(null)
          }}
          title="Remove this window?"
          description="Updates waiting for a window keep waiting until another window applies."
          confirmLabel="Remove window"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/maintenance-windows/${removing.id}`)
            notify.success("Window removed")
            await invalidate(key, `/servers/${server.id}/updates`)
            setRemoving(null)
          }}
        />
      ) : null}
    </Section>
  )
}

const DURATIONS = [30, 60, 120, 180, 240, 360, 480].map((m) => ({ value: String(m), label: minutes(m) }))

function WindowDialog({ serverId, onClose }: { serverId: string; onClose: () => void }) {
  const [days, setDays] = useState<number[]>([7])
  const [start, setStart] = useState("02:00")
  const [duration, setDuration] = useState("120")
  const [tz, setTz] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")
  const [errors, setErrors] = useState<Record<string, string>>({})
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      title="Add maintenance window"
      description="Scheduled updates start inside it. A started update finishes even if the window closes."
      submitLabel="Add window"
      submitDisabled={days.length === 0}
      onSubmit={async () => {
        setErrors({})
        try {
          await api.post(`/servers/${serverId}/maintenance-windows`, { weekdays: days, start_time: start, duration_minutes: Number(duration), timezone: tz.trim() })
          notify.success("Window added")
          await invalidate(`/servers/${serverId}/maintenance-windows`, `/servers/${serverId}/updates`)
          return true
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length === 0) notify.error("Couldn’t add the window", { description: errorMessage(caught) })
          return false
        }
      }}
    >
      <fieldset className={styles.days}>
        <legend className={styles.legend}>Days</legend>
        {weekdayOptions().map((d) => (
          <CheckboxField key={d.value} label={d.label} checked={days.includes(d.value)} onCheckedChange={(checked) => setDays((cur) => (checked ? [...cur, d.value].sort() : cur.filter((x) => x !== d.value)))} />
        ))}
      </fieldset>
      {errors.weekdays ? <p className={styles.error}>{errors.weekdays}</p> : null}
      <div className={styles.row}>
        <FormField label="Starts at" description="Local time, HH:MM" error={errors.start_time} name="start_time">
          <TextInput mono value={start} onValueChange={(v: string) => setStart(v)} inputMode="numeric" autoComplete="off" />
        </FormField>
        <FormField label="Length" error={errors.duration_minutes} name="duration">
          <SelectInput value={duration} onValueChange={(v: string | null) => setDuration(v ?? "120")} options={DURATIONS} />
        </FormField>
      </div>
      <FormField label="Time zone" description="IANA name, like Europe/Berlin" error={errors.timezone} name="timezone">
        <TextInput mono value={tz} onValueChange={(v: string) => setTz(v)} autoComplete="off" spellCheck={false} autoCapitalize="off" />
      </FormField>
    </TaskDialog>
  )
}

function DiskSection({ server, canManage, connected }: { server: Server; canManage: boolean; connected: boolean }) {
  const key = connected && canManage ? `/servers/${server.id}/disk` : null
  const disk = useApi<ServerDisk>(key)
  const [pruning, setPruning] = useState(false)
  const d = disk.data
  return (
    <Section
      id="docker-disk"
      title="Disk"
      description={d?.low ? "Low on space" : undefined}
      actions={
        canManage && connected ? (
          <Button size="sm" variant="secondary" onClick={() => setPruning(true)}>
            Review prune…
          </Button>
        ) : null
      }
    >
      {!canManage ? (
        <p className={styles.muted}>The Overview shows disk usage. Measuring Docker’s data and pruning are for instance admins.</p>
      ) : !connected ? (
        <p className={styles.muted}>Disk usage is measured by the agent once it reconnects.</p>
      ) : disk.error && !d ? (
        <LoadError error={disk.error} onRetry={() => disk.reload()} what="disk usage" />
      ) : !d ? (
        <SkeletonLines lines={4} label="Measuring…" />
      ) : (
        <>
          {d.low ? (
            <Notice tone="warning" title="Low on disk space">
              Less than {d.disk_low_percent}% of the root filesystem is free.
            </Notice>
          ) : null}
          <DetailList
            label="Disk usage"
            columns={2}
            items={[
              { term: "Root filesystem", value: `${formatBytes(d.disk_total_bytes - d.disk_available_bytes)} of ${formatBytes(d.disk_total_bytes)} used` },
              { term: "Images", value: d.docker ? formatBytes(d.docker.images_bytes) : "—" },
              { term: "Containers", value: d.docker ? formatBytes(d.docker.containers_bytes) : "—" },
              { term: "Volumes", value: d.docker ? formatBytes(d.docker.volumes_bytes) : "—" },
              { term: "Build cache", value: d.docker ? formatBytes(d.docker.build_cache_bytes) : "—" },
              { term: "Unused (Engine’s estimate)", value: d.docker ? formatBytes(d.docker.reclaimable_bytes) : "—" },
            ]}
          />
        </>
      )}
      {pruning ? (
        <PruneDialog
          server={server}
          onClose={() => setPruning(false)}
          onDone={() => {
            void disk.reload()
          }}
        />
      ) : null}
    </Section>
  )
}

function PruneDialog({ server, onClose, onDone }: { server: Server; onClose: () => void; onDone: () => void }) {
  const base = `/servers/${server.id}`
  const [plan, setPlan] = useState<DockerPrunePlan | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [selected, setSelected] = useState<string[]>([])
  const [volumes, setVolumes] = useState<string[]>([])
  const [typed, setTyped] = useState("")
  const [typedVolumes, setTypedVolumes] = useState("")

  useEffect(() => {
    let live = true
    api
      .post<DockerPrunePlan>(`${base}/docker/prune/plan`)
      .then((p) => {
        if (!live) return
        setPlan(p)
        setSelected(p.candidates.filter((c) => c.default_selected && c.kind !== "volume").map((c) => c.id))
      })
      .catch((caught: unknown) => {
        if (live) setProblem(errorMessage(caught))
      })
    return () => {
      live = false
    }
  }, [base])

  const candidates = plan?.candidates ?? []
  const ours = candidates.filter((c) => c.kubeify && c.kind !== "volume" && c.kind !== "build_cache")
  const cache = candidates.filter((c) => c.kind === "build_cache")
  const theirs = candidates.filter((c) => !c.kubeify && c.kind !== "volume" && c.kind !== "build_cache")
  const vols = candidates.filter((c) => c.kind === "volume")
  const bytes = candidates.filter((c) => selected.includes(c.id) || volumes.includes(c.id)).reduce((sum, c) => sum + c.size, 0)
  const count = selected.length + volumes.length
  const armed = count > 0 && typed.trim() === server.name && (volumes.length === 0 || typedVolumes.trim() === volumePhrase(volumes.length))

  const group = (title: string, list: PruneCandidate[], isVolume: boolean) =>
    list.length === 0 ? null : (
      <fieldset className={styles.packages}>
        <legend className={styles.legend}>
          {title} ({list.length})
        </legend>
        <div className={styles.packageList}>
          {list.map((c) => {
            const on = isVolume ? volumes.includes(c.id) : selected.includes(c.id)
            const set = isVolume ? setVolumes : setSelected
            return (
              <CheckboxField
                key={`${c.kind}-${c.id}`}
                mono={c.kind !== "build_cache"}
                label={c.name}
                description={`${c.kind.replace("_", " ")} · ${formatBytes(c.size)} · ${c.reason}`}
                checked={on}
                onCheckedChange={(checked) => set((cur) => (checked ? [...cur, c.id] : cur.filter((x) => x !== c.id)))}
              />
            )
          })}
        </div>
      </fieldset>
    )

  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      size="lg"
      title="Prune Docker"
      description="Exactly what is listed and checked is removed. Images of releases kept for rollback, Kubeify’s own images and data of existing resources are never listed."
      submitLabel={count > 0 ? `Remove ${plural(count, "object")} (${formatBytes(bytes)})` : "Remove"}
      submitDisabled={!plan || !armed}
      onSubmit={async () => {
        if (!plan) return false
        try {
          const r = await api.post<DockerPruneResult>(`${base}/docker/prune`, {
            plan_id: plan.id,
            ids: selected,
            volumes,
            confirm: typed.trim(),
            confirm_volumes: volumes.length > 0 ? typedVolumes.trim() : undefined,
          })
          notify.success(`Removed ${plural(r.removed.length, "object")}, freed ${formatBytes(r.reclaimed_bytes)}`, {
            description: r.skipped.length > 0 ? `${plural(r.skipped.length, "object")} skipped: ${r.skipped.map((s) => s.reason).join("; ")}` : undefined,
          })
          onDone()
          return true
        } catch (caught) {
          setProblem(errorMessage(caught))
          return false
        }
      }}
    >
      {problem ? (
        <Notice tone="warning" title="Couldn’t prune">
          {problem}
        </Notice>
      ) : null}
      {!plan && !problem ? <SkeletonLines lines={4} label="Listing Docker objects…" /> : null}
      {plan ? (
        candidates.length === 0 ? (
          <p className={styles.muted}>Nothing to remove.</p>
        ) : (
          <>
            {group("Kubeify leftovers", ours, false)}
            {group("Build cache", cache, false)}
            {group("Not created by Kubeify (only if you check them)", theirs, false)}
            {group("Unused volumes (their data is deleted)", vols, true)}
            {plan.protected.length > 0 ? (
              <details className={styles.kept}>
                <summary>Kept ({plan.protected.length})</summary>
                <ul>
                  {plan.protected.map((p) => (
                    <li key={`${p.kind}-${p.id}`}>
                      <span className="mono">{p.name}</span> <span className={styles.hint}>{p.reason}</span>
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
            {volumes.length > 0 ? (
              <FormField label={`Type ${volumePhrase(volumes.length)} to delete the volumes`} name="confirm_volumes">
                <TextInput mono value={typedVolumes} onValueChange={(v: string) => setTypedVolumes(v)} autoComplete="off" spellCheck={false} autoCapitalize="off" />
              </FormField>
            ) : null}
            <FormField label={`Type ${server.name} to confirm`} name="confirm">
              <TextInput mono value={typed} onValueChange={(v: string) => setTyped(v)} autoComplete="off" spellCheck={false} autoCapitalize="off" />
            </FormField>
          </>
        )
      ) : null}
    </TaskDialog>
  )
}
