import { useSelector } from "@tanstack/react-form"
import { useEffect, useMemo, useState, type ComponentProps } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { Disclosure } from "@/components/ui/disclosure"
import { ConfirmDialog, DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, Segmented } from "@/components/ui/forms"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, StatusDot } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { agentConnected, formatBytes } from "@/features/resources/model"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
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
import { inSentence, kindLabel, minutes, planNote, runActive, runStatus, runSummary, stepLabel, stepTone, updatable, volumePhrase, weekdayOptions, windowLabel } from "./updates-model"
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
      announce("Checked for updates")
    } catch (caught) {
      notify.error("Couldn’t check for updates", { description: errorMessage(caught) })
    } finally {
      setChecking(false)
    }
  }

  const columns: Column<UpdateItem>[] = [
    { key: "item", header: "Software", cell: (row) => <StackedCell primary={row.label} secondary={row.note ?? undefined} hideSecondaryOnNarrow /> },
    { key: "current", header: "Installed version", cell: (row) => <span className={`mono ${styles.version}`}>{row.current ?? "—"}</span>, hideOnNarrow: true },
    {
      key: "latest",
      header: "Newer version",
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
          <a className={`link muted ${styles.nowrap}`} href={row.changelog_url} target="_blank" rel="noreferrer noopener">
            What’s new<span className="visually-hidden"> in {row.label} (opens in a new tab)</span>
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
              Update…<span className="visually-hidden"> {inSentence(row.label)}</span>
            </Button>
          ) : null
        ) : row.action === "self_update" ? (
          <span className={styles.muted}>Updated with Kubeify</span>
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
              <Button size="sm" variant="secondary" onClick={() => void check()} disabledReason={connected ? null : "The server isn’t connected."} pending={checking}>
                Check now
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
            <UpdatesSummary updates={data} connected={connected} canManage={canManage} busy={busy} onOpenRun={setOpenRun} onRestart={() => setRebooting(true)} />
            {active ? <ActiveRun run={active} canManage={canManage} onOpen={() => setOpenRun(active.id)} onCancel={() => setCancelling(active)} /> : null}
            <DataTable
              label={`Updates for ${server.name}`}
              columns={columns}
              rows={items}
              rowKey={(row) => row.component}
              empty={data.scanned_at ? "No updates found." : "Not checked yet. Use Check now to see what can be updated."}
            />
            {!canManage ? <p className={styles.hint}>{MANAGE_REASON}</p> : null}
            {!data.reboot_required && canManage ? (
              <div>
                <Button size="sm" variant="ghost" disabled={busy} onClick={() => setRebooting(true)}>
                  Restart this server…
                </Button>
              </div>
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
            announce("Cancelling")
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
    <Section id="update-history" title="History">
      {runs.error && !runs.data ? (
        <LoadError error={runs.error} onRetry={() => runs.reload()} what="the update history" />
      ) : (
        <DataTable
          label="Update and restart history"
          columns={columns}
          rows={runs.data ?? []}
          rowKey={(row) => row.id}
          loading={runs.loading && !runs.data}
          empty="No updates or restarts yet."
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
                <span className={styles.stepState}>{stepLabel(s.state)}</span>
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
              Stopped, then started again: {r.plan.stop_order.map((x) => x.slug).join(", ")}
            </p>
          ) : null}
          <RunLog text={r.log ?? ""} label="Run log" height="22rem" status={runActive(r) ? "Live" : formatDateTime(r.finished_at ?? r.created_at)} live={runActive(r)} fileName={`update-${r.id}`} />
        </div>
      )}
    </SidePanel>
  )
}

type OsUpdates = ServerUpdates["items"][number] | undefined

const choosesPackages = (items: string[], os: OsUpdates) => (items.includes("all") || items.includes("os")) && os !== undefined && os.packages.length > 0
const hasAll = (os: OsUpdates, packages: string[]) => (os ? packages.length === os.packages.length && os.packages.every((p) => packages.includes(p.name)) : true)

// What to update, as the API takes it: packages are named only when some are left out.
function selectionOf(items: string[], os: OsUpdates, packages: string[]) {
  const some = choosesPackages(items, os)
  return {
    items: some && packages.length === 0 ? items.filter((i) => i !== "os") : items,
    os_packages: some && !hasAll(os, packages) ? packages : undefined,
  }
}

function UpdateDialog({ server, updates, items, onClose }: { server: Server; updates: ServerUpdates; items: string[]; onClose: () => void }) {
  const base = `/servers/${server.id}`
  const os = updates.items.find((i) => i.component === "os")
  const showPackages = choosesPackages(items, os)
  // Kept from when it opened: the updates behind the dialog are polled.
  const [defaultValues] = useState(() => ({ os_packages: os?.packages.map((p) => p.name) ?? [], when: "now" as "now" | "window", confirm: "" }))
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      await api.post<HostUpdateRun>(`${base}/updates/runs`, { ...selectionOf(items, os, value.os_packages), when: value.when, confirm: plan?.plan.confirm_required ? value.confirm.trim() : undefined })
      announce(value.when === "window" ? "Scheduled for the maintenance window" : "Update started")
      await invalidate(`${base}/updates`, (k) => k.startsWith(`${base}/updates/runs`))
    },
  })
  const { os_packages: packages, when, confirm: typed } = useSelector(form.store, (state) => state.values)
  // The plan of the current selection (answers for older selections are ignored).
  const [planned, setPlanned] = useState<{ key: string; plan?: HostUpdatePlanView; problem?: string } | null>(null)
  const [submitProblem, setSubmitProblem] = useState<string | null>(null)
  const hasWindow = updates.windows.length > 0
  const allPackages = hasAll(os, packages)
  const securityPackages = os?.packages.filter((p) => p.security).map((p) => p.name) ?? []
  const body = useMemo(() => selectionOf(items, os, packages), [items, os, packages])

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
  const title = items.includes("all") ? "Update all" : `Update ${inSentence(updates.items.find((i) => i.component === items[0])?.label ?? items[0] ?? "")}`
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      size="lg"
      title={title}
      description={`On ${server.name}. Each item is checked before the next one starts, and servers in a cluster or pool update one at a time.`}
      submitLabel={when === "window" ? "Schedule" : "Update now"}
      submitDisabled={!plan || !confirmOk}
      onSubmit={() =>
        submitDialog(form).catch((caught: unknown) => {
          setSubmitProblem(errorMessage(caught))
          return false
        })
      }
    >
      {showPackages && os ? (
        <fieldset className={styles.packages}>
          <legend className={styles.legend}>Operating system packages{updates.package_manager ? ` (${updates.package_manager})` : ""}</legend>
          <div className={styles.actions}>
            <CheckboxField
              label="All packages"
              checked={allPackages ? true : packages.length === 0 ? false : "indeterminate"}
              onCheckedChange={(checked) => form.setFieldValue("os_packages", checked ? os.packages.map((p) => p.name) : [])}
            />
            {items.length === 1 && items[0] === "os" && securityPackages.length > 0 && securityPackages.length < os.packages.length ? (
              <Button type="button" size="sm" variant="ghost" onClick={() => form.setFieldValue("os_packages", securityPackages)}>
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
                description={`${p.current} → ${p.latest}${p.security ? " · security fix" : ""}`}
                checked={packages.includes(p.name)}
                onCheckedChange={(checked) => form.setFieldValue("os_packages", (cur) => (checked ? [...cur, p.name] : cur.filter((n) => n !== p.name)))}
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
              <p className={styles.legend}>These stop in this order, then start again afterwards, databases first. There is no other server to move them to.</p>
              <ol className={styles.planList} aria-label="Apps and databases that stop">
                {plan.plan.stop_order.map((r) => (
                  <li key={r.id}>
                    <span className={styles.stepTitle}>{r.slug}</span> <span className={styles.hint}>{r.kind} · {r.location}</span>
                  </li>
                ))}
              </ol>
            </div>
          ) : null}
          {plan.plan.notes.flatMap((n) => planNote(n) ?? []).map((n) => (
            <p key={n} className={styles.note}>
              {n}
            </p>
          ))}
          <form.AppField name="when">
            {(field) => (
              <field.Segments
                label="When"
                description={hasWindow ? undefined : "To schedule updates, add a maintenance window on the Updates tab."}
                options={[
                  { value: "now", label: "Now" },
                  { value: "window", label: "In the maintenance window", disabled: !hasWindow },
                ]}
              />
            )}
          </form.AppField>
          {plan.plan.confirm_required ? (
            <form.AppField name="confirm">{(field) => <field.Text label={`Type ${server.name} to confirm`} name="confirm" mono autoComplete="off" spellCheck={false} autoCapitalize="off" />}</form.AppField>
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
          ? [`Stops ${plan.data.plan.stop_order.map((r) => r.slug).join(", ")} first (apps, then databases) and starts them again afterwards, databases first.`]
          : ["No Kubeify apps run on this server."]),
        ...plan.data.plan.notes.flatMap((n) => planNote(n) ?? []),
        "Waits for the server to come back, then checks Docker, Kubeify’s web router and every app.",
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
      actionLabel="Restart now"
      description={
        hasWindow
          ? "The whole server restarts right away, not in the maintenance window, so apps on it are unavailable until it’s back. To restart inside the window, use the API."
          : "The whole server restarts, so apps on it are unavailable until it’s back."
      }
      consequences={consequences}
      onConfirm={async () => {
        await api.post(`${base}/reboot`, { confirm: server.name })
        notify.success(`Restarting ${server.name}`)
        await invalidate(`${base}/updates`, (k) => k.startsWith(`${base}/updates/runs`))
        onClose()
      }}
    />
  )
}

// One summary above the table instead of a notice per fact (n70): what is waiting and what to do about it, in one
// or two sentences. The package names behind a restart, a failed automatic run, the last check's problems and the
// package manager's warnings sit behind "Details" under it. A failed automatic run is never retried for the same
// packages, so the details name it.
function UpdatesSummary({ updates, connected, canManage, busy, onOpenRun, onRestart }: { updates: ServerUpdates; connected: boolean; canManage: boolean; busy: boolean; onOpenRun: (id: string) => void; onRestart: () => void }) {
  const auto = updates.automatic
  const failed = auto.last_run_id && (auto.last_run_state === "failed" || auto.last_run_state === "rolled_back")
  const n = updates.security_updates
  // An agent older than guarded updates never updates automatically (it would drop the safeguards).
  const outdated = auto.enabled && !auto.agent_supported
  const nextWindow = updates.windows.map((w) => w.next_start).filter((t): t is string => Boolean(t)).sort()[0]
  const lines: string[] = []
  if (!connected) {
    lines.push("Updates are checked and applied once it reconnects.")
    if (n > 0) lines.push(`At the last check, ${plural(n, "security update")} ${n === 1 ? "was" : "were"} waiting.`)
  } else if (n > 0) {
    lines.push(
      outdated
        ? "They wait for you. Update the Kubeify agent on this server to turn on automatic updates, or update now."
        : auto.enabled
          ? auto.has_window
            ? `They install automatically in the next maintenance window${nextWindow ? `, ${formatDateTime(nextWindow)}` : ""}.`
            : "Automatic updates are on, but this server has no maintenance window, so they wait for you. Add one below or update now."
          : "Update now, or turn on automatic security updates below.",
    )
  } else if (outdated) {
    lines.push("Update the Kubeify agent on this server to turn them back on.")
  } else if (failed) {
    lines.push("Update the packages by hand once the cause is fixed.")
  }
  if (updates.reboot_required) lines.push("Kubeify never restarts a server by itself.")

  const details: string[] = []
  if (failed) {
    details.push(`The last automatic security update ${auto.last_run_state === "rolled_back" ? "was rolled back" : "failed"}. The same packages aren’t tried again automatically.`)
  }
  if (updates.reboot_required) details.push(sentence(updates.reboot_reasons.join("; ")) || "Updated packages take effect after a restart.")
  if (updates.scan_error) details.push(`The last check failed: ${updates.scan_error}`)
  if (updates.warnings.length > 0) details.push(updates.warnings.join(" "))
  if (lines.length === 0 && details.length === 0) return null

  const title = !connected
    ? "The server isn’t connected"
    : n > 0
      ? `${plural(n, "security update")} waiting${updates.reboot_required ? ". A restart is needed to finish." : ""}`
      : updates.reboot_required
        ? "A restart is needed to finish updating"
        : failed
          ? "The last automatic security update didn’t go through"
          : outdated
            ? "Automatic security updates are paused"
            : updates.scan_error
              ? "The last check failed"
              : "Update check warnings"
  const actions = [
    failed ? (
      <Button key="run" size="sm" variant="secondary" onClick={() => onOpenRun(auto.last_run_id!)}>
        View run
      </Button>
    ) : null,
    updates.reboot_required && canManage ? (
      <Button key="restart" size="sm" variant="secondary" disabled={busy} onClick={onRestart}>
        Restart…
      </Button>
    ) : null,
  ].filter(Boolean)
  return (
    <>
      <Notice tone="warning" title={title} action={actions.length > 0 ? <span className={styles.actions}>{actions}</span> : undefined}>
        {lines.join(" ") || undefined}
      </Notice>
      {details.length > 0 ? (
        <Disclosure title="Details">
          <div className={styles.details}>
            {details.map((line) => (
              <p key={line} className={styles.note}>
                {line}
              </p>
            ))}
          </div>
        </Disclosure>
      ) : null}
    </>
  )
}

type Choice = "inherit" | "on" | "off"
const toChoice = (v: boolean | null | undefined): Choice => (v === true ? "on" : v === false ? "off" : "inherit")
const fromChoice = (c: Choice): boolean | null => (c === "on" ? true : c === "off" ? false : null)
const SOURCE: Record<string, string> = { instance: "default for all servers", cluster: "set by its cluster", server: "set for this server" }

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
      announce("Saved")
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
          ? `${effective.enabled ? "On" : "Off"} (${SOURCE[effective.source] ?? effective.source}). Installs in the maintenance window; nothing restarts on its own.`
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
          <FormField label="Docker and containerd" description="Updating them stops this server’s apps and starts them again.">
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
    { key: "next", header: "Next start", cell: (row) => (row.next_start ? formatDateTime(row.next_start) : "—"), muted: true, hideOnNarrow: true },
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
        empty="No maintenance window. Updates run only when you start them."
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
            announce("Window removed")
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
  const [timezone] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")
  const form = useAppForm({
    defaultValues: { weekdays: [7], start_time: "02:00", duration_minutes: "120", timezone },
    onSubmit: async ({ value }) => {
      await api.post(`/servers/${serverId}/maintenance-windows`, { weekdays: value.weekdays, start_time: value.start_time, duration_minutes: Number(value.duration_minutes), timezone: value.timezone.trim() })
      announce("Window added")
      await invalidate(`/servers/${serverId}/maintenance-windows`, `/servers/${serverId}/updates`)
    },
  })
  const days = useSelector(form.store, (state) => state.values.weekdays)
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
      onSubmit={() =>
        submitDialog(form).catch((caught: unknown) => {
          notify.error("Couldn’t add the window", { description: errorMessage(caught) })
          return false
        })
      }
    >
      <form.AppField name="weekdays">
        {(field) => (
          <>
            <fieldset className={styles.days}>
              <legend className={styles.legend}>Days</legend>
              {weekdayOptions().map((d) => (
                <CheckboxField key={d.value} label={d.label} checked={days.includes(d.value)} onCheckedChange={(checked) => field.handleChange((cur) => (checked ? [...cur, d.value].sort() : cur.filter((x) => x !== d.value)))} />
              ))}
            </fieldset>
            {field.state.meta.errors[0] ? <p className={styles.error}>{field.state.meta.errors[0]}</p> : null}
          </>
        )}
      </form.AppField>
      <div className={styles.row}>
        <form.AppField name="start_time">
          {(field) => <field.Text label="Starts at" description="24-hour time in the time zone below, like 02:00" name="start_time" mono inputMode="numeric" autoComplete="off" />}
        </form.AppField>
        <form.AppField name="duration_minutes">{(field) => <field.Select label="Length" name="duration" fallback="120" options={DURATIONS} />}</form.AppField>
      </div>
      <form.AppField name="timezone">
        {(field) => <field.Text label="Time zone" description="Like Europe/Berlin" name="timezone" mono autoComplete="off" spellCheck={false} autoCapitalize="off" />}
      </form.AppField>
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
      actions={
        canManage && connected ? (
          <Button size="sm" variant="secondary" onClick={() => setPruning(true)}>
            Free up disk space…
          </Button>
        ) : null
      }
    >
      {!canManage ? (
        <p className={styles.muted}>The Overview shows disk usage. Docker’s disk use and freeing up space are for Kubeify admins.</p>
      ) : !connected ? (
        <p className={styles.muted}>Disk use is measured once the server reconnects.</p>
      ) : disk.error && !d ? (
        <LoadError error={disk.error} onRetry={() => disk.reload()} what="disk usage" />
      ) : !d ? (
        <SkeletonLines lines={4} label="Measuring…" />
      ) : (
        <div className={styles.content}>
          {d.low ? (
            <Notice tone="warning" title="Low on disk space">
              Less than {d.disk_low_percent}% of the main disk is free.
            </Notice>
          ) : null}
          <DetailList
            label="Disk usage"
            columns={2}
            items={[
              { term: "Main disk", value: `${formatBytes(d.disk_total_bytes - d.disk_available_bytes)} of ${formatBytes(d.disk_total_bytes)} used` },
              { term: "Images", value: d.docker ? formatBytes(d.docker.images_bytes) : "—" },
              { term: "Containers", value: d.docker ? formatBytes(d.docker.containers_bytes) : "—" },
              { term: "Storage volumes", value: d.docker ? formatBytes(d.docker.volumes_bytes) : "—" },
              { term: "Build cache", value: d.docker ? formatBytes(d.docker.build_cache_bytes) : "—" },
              { term: "Unused (Docker’s estimate)", value: d.docker ? formatBytes(d.docker.reclaimable_bytes) : "—" },
            ]}
          />
        </div>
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
  const form = useAppForm({
    defaultValues: { ids: [] as string[], volumes: [] as string[], confirm: "", confirm_volumes: "" },
    onSubmit: async ({ value }) => {
      const r = await api.post<DockerPruneResult>(`${base}/docker/prune`, {
        plan_id: plan?.id,
        ids: value.ids,
        volumes: value.volumes,
        confirm: value.confirm.trim(),
        confirm_volumes: value.volumes.length > 0 ? value.confirm_volumes.trim() : undefined,
      })
      notify.success(`Deleted ${plural(r.removed.length, "item")} and freed ${formatBytes(r.reclaimed_bytes)}`, {
        description: r.skipped.length > 0 ? `${plural(r.skipped.length, "item")} skipped: ${r.skipped.map((s) => s.reason).join("; ")}` : undefined,
      })
      onDone()
    },
  })
  const { ids: selected, volumes, confirm: typed, confirm_volumes: typedVolumes } = useSelector(form.store, (state) => state.values)

  useEffect(() => {
    let live = true
    api
      .post<DockerPrunePlan>(`${base}/docker/prune/plan`)
      .then((p) => {
        if (!live) return
        setPlan(p)
        form.setFieldValue("ids", p.candidates.filter((c) => c.default_selected && c.kind !== "volume").map((c) => c.id))
      })
      .catch((caught: unknown) => {
        if (live) setProblem(errorMessage(caught))
      })
    return () => {
      live = false
    }
  }, [base, form])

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
            return (
              <CheckboxField
                key={`${c.kind}-${c.id}`}
                mono={c.kind !== "build_cache"}
                label={c.name}
                description={`${kindLabel(c.kind)} · ${formatBytes(c.size)} · ${c.reason}`}
                checked={on}
                onCheckedChange={(checked) => form.setFieldValue(isVolume ? "volumes" : "ids", (cur) => (checked ? [...cur, c.id] : cur.filter((x) => x !== c.id)))}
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
      title="Free up disk space"
      description="Only what is checked below is deleted. Images kept for rollback, Kubeify’s own images and the data of existing apps are never listed."
      submitLabel={count > 0 ? `Delete ${plural(count, "item")} (${formatBytes(bytes)})` : "Delete"}
      submitDisabled={!plan || !armed}
      onSubmit={() => {
        if (!plan) return false
        // Whatever it's about, the notice at the top says it.
        return submitDialog(form, { errorsFor: () => ({}) }).catch((caught: unknown) => {
          setProblem(errorMessage(caught))
          return false
        })
      }}
    >
      {problem ? (
        <Notice tone="warning" title="Couldn’t free up space">
          {problem}
        </Notice>
      ) : null}
      {!plan && !problem ? <SkeletonLines lines={4} label="Looking for unused Docker data…" /> : null}
      {plan ? (
        candidates.length === 0 ? (
          <p className={styles.muted}>Nothing to delete.</p>
        ) : (
          <>
            {group("Left over from Kubeify", ours, false)}
            {group("Build cache", cache, false)}
            {group("Not created by Kubeify (deleted only if you check them)", theirs, false)}
            {group("Unused storage volumes (their data is deleted)", vols, true)}
            {plan.protected.length > 0 ? (
              <Disclosure title={`Kept on purpose (${plan.protected.length})`}>
                <ul className={styles.kept}>
                  {plan.protected.map((p) => (
                    <li key={`${p.kind}-${p.id}`}>
                      <span className="mono">{p.name}</span> <span className={styles.hint}>{p.reason}</span>
                    </li>
                  ))}
                </ul>
              </Disclosure>
            ) : null}
            {volumes.length > 0 ? (
              <form.AppField name="confirm_volumes">
                {(field) => <field.Text label={`Type ${volumePhrase(volumes.length)} to delete the volumes`} name="confirm_volumes" mono autoComplete="off" spellCheck={false} autoCapitalize="off" />}
              </form.AppField>
            ) : null}
            <form.AppField name="confirm">{(field) => <field.Text label={`Type ${server.name} to confirm`} name="confirm" mono autoComplete="off" spellCheck={false} autoCapitalize="off" />}</form.AppField>
          </>
        )
      ) : null}
    </TaskDialog>
  )
}
