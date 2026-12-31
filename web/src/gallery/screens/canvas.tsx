import { Maximize2, Minimize2, X } from "lucide-react"
import { useCallback, useEffect, useRef, useState, type CSSProperties } from "react"
import { ActivityFeed } from "@/components/ui/activity"
import { ApprovalCard } from "@/components/ui/approval-card"
import { buttonClass } from "@/components/ui/button-class"
import { ChangeList } from "@/components/ui/diff-view"
import { Segmented } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { StatusDot } from "@/components/ui/status"
import { Hint } from "@/components/ui/tooltip"
import { notify } from "@/components/ui/toast"
import { usePageApprovals, usePageView } from "@/components/shell/shell-actions"
import { useSingleKeyShortcuts } from "@/components/theme/shortcut-keys-switch"
import { TopbarPortal } from "@/components/shell/topbar-slot"
import { ProjectCanvas } from "@/features/canvas/canvas"
import { CanvasTable } from "@/features/canvas/canvas-table"
import type { CanvasNode, Edge } from "@/features/canvas/model"
import { PanelShell } from "@/features/canvas/panel-shell"
import { usePanelResize, type PanelKind } from "@/features/canvas/panel-resize"
import { PhoneRows } from "@/features/canvas/phone-list"
import { EnvironmentSwitcher, ProjectSwitcher } from "@/features/canvas/switchers"
import { DeploymentView, PanelDeploymentsView } from "@/features/resources/deployments-tab"
import { OverviewView } from "@/features/resources/overview-tab"
import { ResourceFrame } from "@/features/resources/resource-screen"
import { useIsPhone } from "@/lib/media"
import { useNow } from "@/lib/clock"
import { activity, deployLog, mockRoutes, pendingChanges } from "../fixtures"
import { SampleTag } from "../sample-tag"
import type { GhostDraft } from "@/features/create/parts"
import { CreateMock } from "./create"
import { useResourceSample } from "./resource-sample"
import styles from "@/features/canvas/canvas.module.css"

function sampleNodes(now: number, deploying: boolean): CanvasNode[] {
  const base = (id: string, kind: CanvasNode["kind"], kindLabel: string, meta: string, ago: string, tone: CanvasNode["tone"], status: string): CanvasNode => ({ id, slug: id, name: id, kind, kindLabel, meta, ago, tone, status })
  return [
    { ...base("web", "app", "App", "web:2.8.0", "3 hours ago", "success", "Running, 2 of 2 healthy"), address: { kind: "public", host: "larchwood.example" } },
    {
      ...base("api", "app", "App", "api:4.12.1", "42 minutes ago", "success", "Running, 3 of 3 healthy"),
      address: { kind: "tailscale", host: "api.larchwood.example" },
      ...(deploying ? { progress: { number: 1483, stage: 1, done: [true, false, false, false, false], startedAt: now - 72_000 } } : { pending: { age: "7 min" } }),
    },
    { ...base("worker", "app", "App", "worker:4.12.1", "42 minutes ago", "warning", "Degraded, 1 of 2 healthy"), address: { kind: "private" } },
    base("postgres", "database", "Database", "postgres:17.2", "14 days ago", "success", "Running, main copy + 1 standby"),
    base("nightly-report", "cron", "Scheduled job", "report:1.4.0", "9 hours ago", "idle", "Idle, next run 02:00 UTC"),
  ]
}

const edges: Edge[] = [
  ["web", "api"],
  ["api", "postgres"],
  ["worker", "postgres"],
  ["nightly-report", "postgres"],
]

const environments = [
  { slug: "production", name: "production", protected: true, tone: "warning" as const, summary: "1 partly working", count: 5 },
  { slug: "staging", name: "staging", protected: false, tone: "success" as const, summary: "All running", count: 5 },
  { slug: "preview-482", name: "preview-482", protected: false, tone: "progress" as const, summary: "Deploying from pull request #482", count: 2 },
]

const projects = [
  { id: "larchwood", name: "larchwood", link: mockRoutes.project },
  { id: "harbor-api", name: "harbor-api", link: mockRoutes.projects },
  { id: "atlas-docs", name: "atlas-docs", link: mockRoutes.projects },
  { id: "billing", name: "billing", link: mockRoutes.projects },
]

// The project canvas with sample data: tiles, edges, the approval waiting on api, and (optionally) api open
// in the panel on a tab. The gallery switches everything in place; the real screen keeps it in the URL.
export function CanvasMock({ initialOpen = null, initialTab = "overview", deploying = false, initialAdd = false }: { initialOpen?: string | null; initialTab?: string; deploying?: boolean; initialAdd?: boolean }) {
  const now = useNow(60_000)
  const phone = useIsPhone()
  const sample = useResourceSample()
  const keys = useSingleKeyShortcuts()
  const [open, setOpen] = useState<string | null>(initialOpen)
  const [tab, setTab] = useState(initialTab)
  const [view, setView] = useState<"canvas" | "table">("canvas")
  const [activityOpen, setActivityOpen] = useState(false)
  const [addOpen, setAddOpen] = useState(initialAdd)
  const [ghost, setGhost] = useState<GhostDraft | null>(null)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const panelRef = useRef<HTMLElement | null>(null)
  const activeKind: PanelKind | null = open ? "resource" : addOpen ? "add" : activityOpen ? "activity" : null
  const [measuredInset, setMeasuredInset] = useState(0)
  useEffect(() => {
    const el = panelRef.current
    if (!el || phone || !activeKind) {
      setMeasuredInset(0)
      return
    }
    const observer = new ResizeObserver(() => setMeasuredInset(el.offsetWidth))
    observer.observe(el)
    setMeasuredInset(el.offsetWidth)
    return () => observer.disconnect()
  }, [phone, activeKind])
  const resize = usePanelResize({ kind: activeKind, enabled: !phone && activeKind !== null, stageRef: rootRef, panelRef, measuredWidth: measuredInset })
  const toggleMaximize = useCallback(() => resize.setMaximized((current) => !current), [resize])
  const insetPx = phone || !activeKind ? 0 : resize.maximized ? resize.stageWidth : (resize.width ?? measuredInset)
  const insetCss = phone || !activeKind ? "0px" : resize.maximized ? "100%" : resize.width !== null ? `${resize.width}px` : measuredInset > 0 ? `${measuredInset}px` : activeKind === "activity" ? "26rem" : "clamp(26.25rem, 45%, 42.5rem)"
  const nodes = sampleNodes(now || Date.UTC(2026, 11, 2, 13), deploying)
  usePageApprovals(deploying ? 0 : 1, activityOpen, () => {
    setOpen(null)
    setActivityOpen((value) => !value)
  })
  usePageView(view, () => setView((value) => (value === "table" ? "canvas" : "table")))

  const onOpen = (id: string) => {
    setActivityOpen(false)
    setAddOpen(false)
    setOpen(id === "api" ? "api" : null)
    if (id !== "api") notify.success(`${id} opens beside the canvas`, { description: "Only api has sample details here." })
  }

  return (
    <>
      <TopbarPortal slot="start">
        <ProjectSwitcher projects={projects} current={projects[0]!} settingsLink={mockRoutes.project} />
        <EnvironmentSwitcher environments={environments} current="production" onSelect={() => notify.success("Switching environments is a route change", { description: "Sample only." })} />
      </TopbarPortal>
      <TopbarPortal slot="end">
        <SampleTag />
      </TopbarPortal>
      <div ref={rootRef} className={styles.root} data-bleed="" data-resizing={resize.resizing ? "" : undefined} style={{ "--panel-w": insetCss } as CSSProperties}>
        <div className={styles.stage}>
          <h1 className="visually-hidden">larchwood, production</h1>
          <div className={styles.desktopOnly}>
            {view === "canvas" ? (
              <ProjectCanvas label="production resources, canvas" nodes={nodes} edges={edges} openId={open} onOpen={onOpen} insetRight={insetPx || (open || addOpen ? 620 : activityOpen ? 416 : 0)} resizing={resize.resizing} resetKey="production" ghost={addOpen ? ghost : null} />
            ) : (
              <CanvasTable label="Resources in production" nodes={nodes} edges={edges} openId={open} onOpen={onOpen} />
            )}
            <div className={styles.toolbar}>
              <div className={styles.header}>
                <Segmented
                  aria-label="View"
                  aria-keyshortcuts={keys ? "V" : undefined}
                  value={view}
                  onValueChange={(next: string | null) => setView(next === "table" ? "table" : "canvas")}
                  options={[
                    { value: "canvas", label: "Canvas" },
                    { value: "table", label: "Table" },
                  ]}
                />
                {keys ? (
                      <kbd aria-hidden="true" data-shortcut-hint="">
                        V
                      </kbd>
                    ) : null}
                <span className={styles.headerFacts}>
                  <span>5 resources</span>
                  <span className={styles.headerStatus}>
                    <StatusDot tone="warning" />1 partly working
                  </span>
                </span>
              </div>
              <button
                type="button"
                className={`${buttonClass({ variant: "secondary" })} ${styles.newResource}`}
                aria-expanded={addOpen}
                onClick={() => {
                  setOpen(null)
                  setActivityOpen(false)
                  setAddOpen(true)
                }}
              >
                <span>New resource</span>
                {keys ? (
                  <kbd aria-hidden="true" data-shortcut-hint="">
                    N
                  </kbd>
                ) : null}
              </button>
            </div>
          </div>
          <div className={styles.phoneList}>
            <div className={styles.phoneApprovals}>
              {deploying ? null : (
                <Section id="sample-phone-approvals" title="Waiting for approval">
                  <ApprovalCard
                    id="sample-phone-approval"
                    title="Deploy api 4.12.1 to production"
                    requester="mira"
                    requestedLabel="7 min ago"
                    summary="2 variables changed"
                    policy="Needs 1 Maintainer approval. You are a Maintainer."
                    change={<ChangeList label="Variable changes" changes={pendingChanges} />}
                    onApprove={() => {
                      notify.success("Approved", { description: "Sample only." })
                    }}
                  />
                </Section>
              )}
            </div>
            <div className={styles.phoneHead}>
              <h2>Resources</h2>
              <span className={styles.quiet}>5</span>
              <span className={styles.phoneSummary}>
                <StatusDot tone="warning" />1 partly working
              </span>
            </div>
            <PhoneRows label="Resources in production" nodes={nodes} onOpen={onOpen} />
          </div>
        </div>
        {open && sample ? (
          <PanelShell ref={panelRef} kind="resource" labelledBy="sample-panel-title" modal={false} resize={resize}>
            <ResourceFrame
              value={sample.value}
              tab={tab}
              onTabChange={setTab}
              panel={{
                headingId: "sample-panel-title",
                onClose: () => setOpen(null),
                expandLink: { to: "/_gallery/screens/resource-sample" },
                maximized: resize.maximized,
                onToggleMaximize: toggleMaximize,
                backLabel: "larchwood / production",
                tabLink: () => mockRoutes.app,
              }}
            >
              {(current) =>
                current !== tab ? null : current === "overview" ? (
                  <OverviewView containers={sample.containers} reportedAt={now ? new Date(now - 20_000).toISOString() : undefined} />
                ) : current === "deployments" ? (
                  <PanelDeploymentsView
                    rows={deploying ? sample.history.slice(0, 4) : sample.history.slice(1, 5)}
                    selectedId={deploying ? sample.history[0]!.id : sample.history[1]!.id}
                    onSelect={() => undefined}
                    detail={
                      <DeploymentView
                        variant="panel"
                        deployment={deploying ? sample.history[0]! : sample.history[1]!}
                        trail={[]}
                        lines={deployLog}
                        logsAllowed
                        streaming={deploying}
                        progress={deploying ? "build: [6/9] RUN pnpm build" : null}
                        sampleDiff={{ to: sample.history[0]!.id, from: sample.history[1]!.id, diff: { commit: { before: "9c1e4b2d71", after: "e71d0c3aa9" }, variables: [] } }}
                      />
                    }
                  />
                ) : (
                  <p>This tab is shown on a real resource.</p>
                )
              }
            </ResourceFrame>
          </PanelShell>
        ) : open ? (
          <PanelShell ref={panelRef} kind="resource" labelledBy="sample-panel-loading" modal={false} resize={resize}>
            <h2 id="sample-panel-loading" className="visually-hidden">
              api
            </h2>
            <SkeletonLines lines={6} label="Loading sample…" />
          </PanelShell>
        ) : addOpen ? (
          <PanelShell ref={panelRef} kind="add" labelledBy="sample-add-title" modal={false} resize={resize}>
            <CreateMock onClose={() => setAddOpen(false)} onGhost={setGhost} maximized={resize.maximized} onToggleMaximize={toggleMaximize} />
          </PanelShell>
        ) : activityOpen ? (
          <PanelShell ref={panelRef} kind="activity" labelledBy="sample-activity-title" modal={false} resize={resize}>
            <div className={styles.activityHead}>
              <h2 id="sample-activity-title" tabIndex={-1} className={styles.activityTitle}>
                Approvals and activity
              </h2>
              <span className={styles.quiet}>All environments</span>
              <div className={styles.activityActions}>
                <Hint
                  hint={resize.maximized ? "Restore panel size" : "Maximize panel"}
                  side="bottom"
                  className={buttonClass({ variant: "ghost", iconOnly: true })}
                  aria-label={resize.maximized ? "Restore panel" : "Maximize panel"}
                  aria-pressed={resize.maximized}
                  onClick={toggleMaximize}
                  data-panel-maximize=""
                >
                  {resize.maximized ? <Minimize2 aria-hidden="true" /> : <Maximize2 aria-hidden="true" />}
                </Hint>
                <Hint hint="Close (Esc)" side="bottom" className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Close approvals and activity" onClick={() => setActivityOpen(false)}>
                  <X aria-hidden="true" />
                </Hint>
              </div>
            </div>
            <div className={styles.activityBody}>
              <Section id="sample-approvals" title="Waiting for approval">
                <ApprovalCard
                  id="sample-approval"
                  title="Deploy api 4.12.1 to production"
                  requester="mira"
                  requestedLabel="7 min ago"
                  summary="2 variables changed"
                  policy="Needs 1 Maintainer approval. You are a Maintainer."
                  change={<ChangeList label="Variable changes" changes={pendingChanges} />}
                  onApprove={() => {
                    notify.success("Approved", { description: "Deploy #1483 starts now. Sample only." })
                  }}
                />
              </Section>
              <Section id="sample-recent" title="Recent">
                <ActivityFeed days={activity} />
              </Section>
            </div>
          </PanelShell>
        ) : null}
      </div>
    </>
  )
}
