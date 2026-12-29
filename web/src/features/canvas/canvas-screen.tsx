import { useNavigate, useRouter, useSearch } from "@tanstack/react-router"
import { useShortcut } from "@ui-sdk/react/shortcuts"
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, Box, ChevronRight, CornerDownLeft, Database, FileText, FolderGit2, GitBranch, HardDrive, History, Layers, Maximize2, Minimize2, Plus, Rocket, RotateCw, Settings, ShieldCheck, SquareTerminal, Table2, X } from "lucide-react"
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { useRegisterCommands, type PaletteCommand, type PaletteGroup } from "@/components/command/registry"
import { usePageApprovals, usePageView } from "@/components/shell/shell-actions"
import { useSingleKeyShortcuts } from "@/components/theme/shortcut-keys-switch"
import { TopbarPortal } from "@/components/shell/topbar-slot"
import { useWorkspace } from "@/lib/workspace"
import { buttonClass } from "@/components/ui/button-class"
import { EmptyState } from "@/components/ui/empty-state"
import { Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { SkeletonLines } from "@/components/ui/skeleton"
import { StatusDot } from "@/components/ui/status"
import { Hint } from "@/components/ui/tooltip"
import { activityLink } from "@/features/activity/model"
import { ActivityPreview } from "@/features/activity/project-activity"
import { useFreezeStatus } from "@/features/deploy-controls/freeze"
import { environmentSettingsLink, formatWhen, projectPolicyLink } from "@/features/deploy-controls/model"
import { ProjectRequests, projectRequestsKey } from "@/features/deploy-controls/requests"
import { notify } from "@/components/ui/toast"
import { AddPanel } from "@/features/create/add-panel"
import type { AwayResult, Bound, Outcome } from "@/features/create/flow"
import { readAddQuery, sourceLabels, addSearch, type AddQuery } from "@/features/create/model"
import type { GhostDraft } from "@/features/create/parts"
import { NewEnvironmentDialog } from "@/features/projects/new-environment"
import { summarize, useAllResources } from "@/features/projects/project-overview"
import { ResourceLinksProvider, type ResourceLinks } from "@/features/resources/links"
import { inFlight } from "@/features/resources/model"
import { resourceLink } from "@/features/resources/pages"
import { useServerAccess } from "@/features/servers/access"
import { addServerLink } from "@/features/servers/add-intent"
import { isBuildServer } from "@/features/servers/model"
import { LoadError } from "@/features/shared/load-error"
import { ApiError } from "@/lib/api"
import type { Catalogue, DeploymentRequestList, DeploymentState, Environment, EnvironmentRuntime, EnvironmentVulnerabilities, ItemList, Project, ProjectDetail, Resource, Server } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { plural } from "@/lib/format"
import { useIsPhone } from "@/lib/media"
import { useGo, useReplaceWhen } from "@/lib/navigation"
import { usePermissions } from "@/lib/workspace"
import { addressOf, linkTo, type AppLink } from "@/lib/links"
import { useNow } from "@/lib/clock"
import { ProjectCanvas } from "./canvas"
import { CanvasTable } from "./canvas-table"
import { toNode, useReferenceEdges, useTileAddresses } from "./data"
import type { CanvasNode } from "./model"
import { applyPendingFocus, findVisible, visible, type PendingFocus } from "./focus"
import { PanelShell } from "./panel-shell"
import { usePanelResize, type PanelKind } from "./panel-resize"
import { PhoneList } from "./phone-list"
import { ResourcePanel } from "./resource-panel"
import { EnvironmentSwitcher, ProjectSwitcher, type EnvironmentChoice } from "./switchers"
import { kindIcon } from "./tile"
import styles from "./canvas.module.css"

const TABS = ["overview", "deployments", "logs", "terminal", "environment", "domains", "security", "settings"] as const

// Where the canvas is, all in the URL so every state can be shared and Back undoes it:
// /projects/{id}?environment=production&view=table&resource=api&tab=logs&deployment=…&panel=activity, or the add
// panel: …&new= (the list), …&new=github&repo=larchwood/docs, …&new=database&engine=postgres.
export interface CanvasQuery {
  environment: string
  view?: "table" | null
  resource?: string | null
  tab?: string | null
  deployment?: string | null
  panel?: "activity" | null
  add?: AddQuery | null
}

export function canvasLink(projectId: string, { environment, view, resource, tab, deployment, panel, add }: CanvasQuery): AppLink {
  return linkTo({
    to: "/projects/$projectId",
    params: { projectId },
    search: {
      environment,
      view: view === "table" ? "table" : undefined,
      ...(resource
        ? { resource, tab: tab && tab !== "overview" ? tab : undefined, deployment: deployment || undefined }
        : add
          ? addSearch(add)
          : { panel: panel === "activity" ? "activity" : undefined }),
    },
  })
}

export function ProjectCanvasScreen({ projectId }: { projectId: string }) {
  const navigate = useNavigate()
  const search = useSearch({ from: "/_app/projects/$projectId/" })
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const environments = useMemo(() => detail.data?.environments ?? [], [detail.data])
  const wanted = search.environment

  // An environment named in the URL that doesn't exist: say so and show the first one, with the URL to match.
  const unknown = project && wanted && environments.length > 0 && !environments.some((env) => env.slug === wanted || env.id === wanted) ? wanted : null
  const fallback = environments[0]
  useEffect(() => {
    if (!unknown || !project || !fallback) return
    notify.warning(`No environment named ${unknown}`, { description: `Showing ${fallback.name}.` })
    navigate({ ...canvasLink(project.id, { environment: fallback.slug }), replace: true, resetScroll: false })
  }, [unknown, project, fallback, navigate])

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "Project not found" : "Project"} trail={[{ label: "Projects", link: linkTo({ to: "/projects" }) }]} />
        {missing ? (
          <Notice title="This project doesn’t exist, or you don’t have access to it." action={<Link to="/projects" className="link">Go to Projects</Link>} />
        ) : (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="this project" />
        )}
      </>
    )
  }

  if (!project) {
    return (
      <div className={styles.pageNotice}>
        <h1 className="visually-hidden">Project</h1>
        <SkeletonLines lines={5} label="Loading project…" />
      </div>
    )
  }

  const selected = environments.find((env) => env.slug === wanted || env.id === wanted) ?? environments[0]
  if (!selected) {
    return (
      <>
        <ProjectCrumbs project={project} />
        <div className={styles.pageNotice}>
          <h1 className="visually-hidden">{project.name}</h1>
          <EmptyState id="environments-empty" title="No environments yet" action={{ label: "Add an environment", onAction: () => navigate({ to: "/projects/$projectId/settings", params: { projectId: project.id }, hash: "environments-title" }) }}>
            Apps and databases live in an environment, like production or staging.
          </EmptyState>
        </div>
      </>
    )
  }

  return <CanvasWorkspace key={project.id} project={project} environments={environments} selected={selected} />
}

function ProjectCrumbs({ project, children }: { project: Project; children?: ReactNode }) {
  const { projects } = useWorkspace()
  const phone = useIsPhone()
  const settingsLink = linkTo({ to: "/projects/$projectId/settings", params: { projectId: project.id } })
  const choices = useMemo(() => {
    const list = projects.map((item) => ({ id: item.id, name: item.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: item.id } }) }))
    return list.some((item) => item.id === project.id) ? list : [{ id: project.id, name: project.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }) }, ...list]
  }, [projects, project.id, project.name])
  return (
    <>
      <TopbarPortal slot="start">
        <ProjectSwitcher projects={choices} current={{ id: project.id, name: project.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }) }} settingsLink={settingsLink} />
        {children}
      </TopbarPortal>
      <TopbarPortal slot="end">
        <Link {...settingsLink} className={buttonClass({ variant: "ghost", size: "sm", iconOnly: phone })} aria-label="Project settings" data-project-settings="">
          <Settings aria-hidden="true" />
          {phone ? null : "Project settings"}
        </Link>
      </TopbarPortal>
    </>
  )
}

function CanvasWorkspace({ project, environments, selected }: { project: Project; environments: Environment[]; selected: Environment }) {
  const navigate = useNavigate()
  const go = useGo()
  const router = useRouter()
  const search = useSearch({ from: "/_app/projects/$projectId/" })
  const phone = useIsPhone()
  const now = useNow(30_000)
  const perms = usePermissions({ orgId: project.org_id, projectId: project.id, environmentId: selected.id })
  const keys = useSingleKeyShortcuts()

  // URL state
  const view: "canvas" | "table" = search.view === "table" ? "table" : "canvas"
  const resourceSlug = search.resource || null
  const rawTab = search.tab ?? "overview"
  const tab = (TABS as readonly string[]).includes(rawTab) ? rawTab : "overview"
  // An empty ?deployment= is the same as none.
  const deploymentId = search.deployment || null
  const addRaw = resourceSlug ? null : readAddQuery(search)
  const addKey = addRaw ? `${addRaw.step}|${addRaw.repo ?? ""}|${addRaw.engine ?? ""}` : null
  // eslint-disable-next-line react-hooks/exhaustive-deps -- `addKey` stands for `addRaw`
  const addQuery = useMemo(() => addRaw, [addKey])
  const addOpen = addQuery !== null
  const activityOpen = !resourceSlug && !addOpen && search.panel === "activity"

  const query = useMemo<CanvasQuery>(
    () => ({ environment: selected.slug, view: view === "table" ? "table" : null, resource: resourceSlug, tab, deployment: deploymentId, panel: activityOpen ? "activity" : null, add: addQuery }),
    [selected.slug, view, resourceSlug, tab, deploymentId, activityOpen, addQuery],
  )
  const href = useCallback((patch: Partial<CanvasQuery>) => canvasLink(project.id, { ...query, ...patch }), [project.id, query])

  // Data
  const key = `/environments/${selected.id}/resources`
  const list = useApi<ItemList<Resource>>(key)
  const resources = useMemo(() => list.data?.items ?? [], [list.data])
  const flying = resources.some((item) => item.release?.latest && inFlight(item.release.latest.state as DeploymentState))
  usePolling(key, flying ? 3000 : 15_000)
  const all = useAllResources(environments)
  const frozen = useFreezeStatus(environments.map((env) => env.id))
  const requestsKey = projectRequestsKey(project.org_id, project.id)
  const requests = useApi<DeploymentRequestList>(requestsKey)
  usePolling(requestsKey, 30_000)
  const pending = useMemo(() => requests.data?.items ?? [], [requests.data])
  // Phones show a list without edges: nothing to fetch there.
  const { edges } = useReferenceEdges(resources, !phone)
  const addresses = useTileAddresses(resources, !phone)
  const addressSignature = JSON.stringify(addresses)
  // Fixable critical/high vulnerabilities per resource (image scans), for the tiles' badge.
  const vulnerabilitiesKey = `/environments/${selected.id}/vulnerabilities`
  const vulnerabilities = useApi<EnvironmentVulnerabilities>(vulnerabilitiesKey)
  usePolling(vulnerabilitiesKey, 300_000)
  const vulnerable = vulnerabilities.data?.items
  const vulnerableSignature = JSON.stringify(vulnerable ?? [])

  const nodes = useMemo<CanvasNode[]>(
    () =>
      resources.map((resource) =>
        toNode(
          resource,
          pending.find((request) => request.resource_id === resource.id && request.environment_id === selected.id),
          now,
          addresses[resource.id],
          ((v) => (v ? { critical: v.fixable_critical, high: v.fixable_high } : undefined))(vulnerable?.find((item) => item.resource_id === resource.id)),
        ),
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `addressSignature` and `vulnerableSignature` stand for `addresses` and `vulnerable`
    [resources, pending, selected.id, now, addressSignature, vulnerableSignature],
  )
  const open = useMemo(() => (resourceSlug ? resources.find((item) => item.slug === resourceSlug) : undefined), [resourceSlug, resources])
  const openId = useMemo(() => open?.id ?? null, [open])

  // While a resource is open, picking another deploy on the same tab replaces the history entry; another tab
  // adds one, like the full page's tabs, so Back returns to the tab you came from.
  useReplaceWhen(
    resourceSlug
      ? (target: string) => {
          const url = new URL(target, window.location.href)
          return (
            url.pathname === `/projects/${project.id}` &&
            url.searchParams.get("environment") === selected.slug &&
            url.searchParams.get("resource") === resourceSlug &&
            (url.searchParams.get("tab") ?? "overview") === tab
          )
        }
      : null,
  )

  // A resource slug that doesn't exist in this environment (another environment was chosen): drop the panel.
  useEffect(() => {
    // Not while the list is being fetched again: a resource just created may not be in the cached answer yet.
    if (resourceSlug && list.data && !list.loading && !open) navigate({ ...href({ resource: null, tab: null, deployment: null }), replace: true })
  }, [resourceSlug, list.data, list.loading, open, navigate, href])

  const summary = summarize(list.data?.items)
  const choices = environments.map<EnvironmentChoice>((env) => {
    const s = summarize(env.id === selected.id ? list.data?.items : all[env.id])
    const freeze = frozen[env.id]
    return {
      slug: env.slug,
      name: env.name,
      protected: env.protected,
      tone: freeze ? "warning" : s.tone,
      summary: freeze ? `Deploy freeze until ${formatWhen(freeze.frozen_until)}` : s.status,
      count: (env.id === selected.id ? list.data?.items : all[env.id])?.length,
    }
  })

  // Focus that has to wait for the next render (the panel heading after opening, a tile after closing).
  const pendingFocus = useRef<PendingFocus>(null)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const panelRef = useRef<HTMLElement | null>(null)
  useLayoutEffect(() => {
    applyPendingFocus(pendingFocus)
  })

  const openResource = useCallback(
    (id: string, how: "pointer" | "keyboard" | "arrow" = "pointer", options: { tab?: string; focus?: PendingFocus } = {}) => {
      const resource = resources.find((item) => item.id === id)
      if (!resource) return
      const target = href({ resource: resource.slug, tab: options.tab ?? (resourceSlug ? tab : "overview"), deployment: null, panel: null, add: null })
      if (how === "arrow") {
        navigate({ ...target, replace: true, resetScroll: false })
        return
      }
      pendingFocus.current = options.focus ?? { kind: "heading" }
      // Opening pushes; another tab of the resource already open stays in its entry (the policy below).
      go(target, { resetScroll: false })
    },
    [resources, href, resourceSlug, tab, navigate, go],
  )

  const closePanel = useCallback(() => {
    if (openId) pendingFocus.current = { kind: "node", id: openId }
    else if (activityOpen) pendingFocus.current = { kind: "selector", selector: "[data-approvals-indicator]" }
    // Replace, not push: Back after closing goes where you were before opening, not into the panel again.
    navigate({ ...href({ resource: null, tab: null, deployment: null, panel: null, add: null }), replace: true, resetScroll: false })
  }, [openId, activityOpen, navigate, href])

  // ---- The add panel ----
  // The control that opened it gets focus back when it closes (Escape, the close button or Back).
  const addOpener = useRef<HTMLElement | null>(null)
  const [ghost, setGhost] = useState<GhostDraft | null>(null)
  const restoreAddOpener = useCallback(() => {
    const opener = addOpener.current
    addOpener.current = null
    // The opener may still sit behind the phone dialog's inert; the pending focus waits for it to lift.
    const target = opener && opener.isConnected ? opener : document.querySelector<HTMLElement>("[data-new-resource], section[aria-labelledby='resources-empty-title'] button")
    if (target) pendingFocus.current = { kind: "element", element: target }
  }, [])
  const openAdd = useCallback(
    (target: AddQuery = { step: "list" }) => {
      if (addOpen) {
        navigate({ ...href({ add: target }), replace: true, resetScroll: false })
        return
      }
      const active = document.activeElement
      addOpener.current = active instanceof HTMLElement && active !== document.body && visible(active) && !active.closest("[role='dialog']:not([data-canvas-panel])") ? active : null
      // Opening pushes, so Back closes it; steps inside replace.
      navigate({ ...href({ add: target, resource: null, tab: null, deployment: null, panel: null }), resetScroll: false })
    },
    [addOpen, navigate, href],
  )
  // From the list into a step adds a history entry, so Back returns to the list; moving between steps replaces.
  // Going back to the list from a step that was pushed goes back in history instead of adding the list again.
  const stepPushed = useRef(false)
  useEffect(() => {
    if (addQuery?.step === "list" || !addQuery) stepPushed.current = false
  }, [addQuery])
  const setAddStep = useCallback(
    (target: AddQuery) => {
      const from = addQuery?.step
      if (from === "list" && target.step !== "list") {
        stepPushed.current = true
        navigate({ ...href({ add: target }), resetScroll: false })
      } else if (target.step === "list" && from !== "list" && stepPushed.current) {
        stepPushed.current = false
        router.history.back()
      } else {
        navigate({ ...href({ add: target }), replace: true, resetScroll: false })
      }
    },
    [addQuery, navigate, router, href],
  )
  const closeAdd = useCallback(() => {
    restoreAddOpener()
    navigate({ ...href({ add: null }), replace: true, resetScroll: false })
  }, [restoreAddOpener, navigate, href])
  // Back (or anything else) closed it: focus goes back to the opener instead of falling to the page.
  const wasAdd = useRef(addOpen)
  useLayoutEffect(() => {
    if (wasAdd.current && !addOpen && !resourceSlug) {
      const active = document.activeElement
      if (!active || active === document.body || !active.isConnected) restoreAddOpener()
    }
    wasAdd.current = addOpen
  }, [addOpen, resourceSlug, restoreAddOpener])
  // The panel was left while its flow ran: say how it ended, with a link, instead of moving the view.
  const finishAddAway = useCallback(
    (bound: Bound, result: AwayResult) => {
      const env = environments.find((item) => item.id === bound.environmentId) ?? selected
      const outcome = "outcome" in result ? result.outcome : null
      const link = canvasLink(project.id, {
        environment: env.slug,
        resource: bound.slug,
        tab: outcome && outcome.kind !== "created" ? "deployments" : "overview",
        deployment: outcome?.kind === "deployment" ? outcome.deployment.id : null,
      })
      const action = { label: `Open ${bound.name}`, href: addressOf(link) }
      if (!outcome) notify.error(`${bound.name} was created, but a step failed`, { description: `${result && "error" in result ? result.error : ""} Open it to continue.`, action })
      else if (outcome.kind === "deployment") notify.success(`${bound.name} created, deploy #${outcome.deployment.number} waiting to start`, { description: `In ${env.name}.`, action })
      else if (outcome.kind === "request") notify.success(`${bound.name} created, its deploy is waiting for approval`, { description: `${env.name} is protected.`, action })
      else if (outcome.kind === "refused") notify.warning(`${bound.name} created, not deployed`, { description: outcome.refusal.detail, action })
      else notify.success(`${bound.name} created`, { description: `In ${env.name}.`, action })
    },
    [environments, selected, project.id],
  )
  const finishAdd = useCallback(
    (bound: Bound, outcome: Outcome, options: { tab?: string; hash?: string } = {}) => {
      if (outcome.kind === "refused") return
      addOpener.current = null
      const env = environments.find((item) => item.id === bound.environmentId) ?? selected
      const target = canvasLink(project.id, {
        environment: env.slug,
        view: view === "table" ? "table" : null,
        resource: bound.slug,
        tab: options.tab ?? (outcome.kind === "created" ? "overview" : "deployments"),
        deployment: outcome.kind === "deployment" ? outcome.deployment.id : null,
      })
      if (outcome.kind === "request") notify.success(`Deploy of ${bound.name} requested`, { description: `${env.name} is protected. It starts once approved.` })
      // An SSH repository lands on Settings with focus on Repository access (Generate deploy key), scrolled to it.
      pendingFocus.current =
        options.hash === "repository"
          ? { kind: "selector", selector: "[data-canvas-panel] section[aria-labelledby='repository-title'] button" }
          : { kind: "heading" }
      navigate({ ...target, replace: true, resetScroll: false })
    },
    [environments, selected, project.id, view, navigate],
  )

  const [, setFocusTick] = useState(0)
  const toggleActivity = useCallback(() => {
    if (phone) {
      // Phones have no side panel: the approvals are at the top of the list.
      pendingFocus.current = { kind: "selector", selector: "[data-phone-approvals]" }
      if (resourceSlug) navigate({ ...href({ resource: null, tab: null, deployment: null }), replace: true, resetScroll: false })
      else setFocusTick((value) => value + 1)
      return
    }
    if (activityOpen) {
      closePanel()
      return
    }
    pendingFocus.current = { kind: "selector", selector: "#activity-panel-title" }
    navigate({ ...href({ resource: null, tab: null, deployment: null, panel: "activity", add: null }), resetScroll: false })
  }, [phone, activityOpen, closePanel, resourceSlug, navigate, href])

  const setView = useCallback(
    (next: "canvas" | "table") => {
      if (openId) pendingFocus.current = { kind: "node", id: openId }
      navigate({ ...(href({ view: next === "table" ? "table" : null })), replace: true, resetScroll: false })
    },
    [openId, navigate, href],
  )

  const switchEnvironment = useCallback(
    (slug: string) => {
      navigate({ ...canvasLink(project.id, { ...query, environment: slug, deployment: null }), resetScroll: false })
    },
    [project.id, query, navigate],
  )

  // From inside the add panel a step's environment changes in place: Back still closes the panel.
  const replaceEnvironment = useCallback(
    (slug: string) => {
      navigate({ ...canvasLink(project.id, { ...query, environment: slug, deployment: null }), replace: true, resetScroll: false })
    },
    [project.id, query, navigate],
  )

  usePageApprovals(pending.length, activityOpen, toggleActivity)
  usePageView(view, () => setView(view === "table" ? "canvas" : "table"), !phone)

  // Escape: leaves a text field inside the panel first, then closes the panel and returns to the tile. The add
  // panel handles its own keys (it steps back before it closes); from outside it, Escape closes it.
  useEffect(() => {
    if (!openId && !activityOpen && !addOpen) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return
      const target = event.target as HTMLElement | null
      if (target?.closest("[role='dialog'][aria-modal='true']:not([data-canvas-panel]), [role='menu'], [role='listbox']")) return
      if (addOpen) {
        if (target?.closest("[data-canvas-panel]")) return
        event.preventDefault()
        closeAdd()
        return
      }
      if (target?.closest("input, textarea, select, [contenteditable='true'], .xterm")) {
        if (target.closest("[data-canvas-panel]")) {
          event.preventDefault()
          panelRef.current?.querySelector<HTMLElement>("[data-panel-heading]")?.focus()
        }
        return
      }
      event.preventDefault()
      closePanel()
    }
    document.addEventListener("keydown", onKey)
    return () => document.removeEventListener("keydown", onKey)
  }, [openId, activityOpen, addOpen, closePanel, closeAdd])

  // Crossing the phone breakpoint with something open: keep focus on its counterpart (never on body),
  // and fold an open activity panel into the list's approvals.
  const lastFocus = useRef<{ node?: string; key?: string; inPanel: boolean } | null>(null)
  useEffect(() => {
    const onFocus = (event: FocusEvent) => {
      const target = event.target as HTMLElement | null
      if (!target || target === document.body) return
      const node = target.closest<HTMLElement>("[data-node-id], [data-row-key]")
      lastFocus.current = {
        node: node?.dataset.nodeId ?? node?.dataset.rowKey,
        key: target.closest<HTMLElement>("[data-focus-key]")?.dataset.focusKey,
        inPanel: Boolean(target.closest("[data-canvas-panel]")),
      }
    }
    document.addEventListener("focusin", onFocus)
    return () => document.removeEventListener("focusin", onFocus)
  }, [])
  const wasPhone = useRef(phone)
  useLayoutEffect(() => {
    if (wasPhone.current === phone) return
    wasPhone.current = phone
    if (phone && activityOpen) {
      navigate({ ...href({ panel: null }), replace: true, resetScroll: false })
      pendingFocus.current = { kind: "selector", selector: "[data-phone-approvals], [data-phone-list-heading]" }
      return
    }
    const active = document.activeElement
    const heading = () => panelRef.current?.querySelector<HTMLElement>("[data-panel-heading]") ?? null
    // The panel just became a modal dialog: focus belongs inside it, whatever had it before.
    if (phone && (openId || addOpen) && !(active instanceof Node && panelRef.current?.contains(active))) {
      heading()?.focus({ preventScroll: true })
      return
    }
    if (visible(active) && active !== document.body) return
    const last = lastFocus.current
    let target: HTMLElement | null = null
    if (last?.inPanel) target = panelRef.current?.querySelector<HTMLElement>("[data-panel-heading]") ?? null
    if (!target && last?.node) target = findVisible(`[data-node-id="${CSS.escape(last.node)}"], [data-row-key="${CSS.escape(last.node)}"]`)
    if (!target && last?.key) target = findVisible(`[data-focus-key="${CSS.escape(last.key)}"]`)
    if (!target && (openId || addOpen)) target = panelRef.current?.querySelector<HTMLElement>("[data-panel-heading]") ?? null
    if (!target) target = findVisible("[data-phone-list-heading], [data-canvas-heading]") ?? document.getElementById("main")
    target?.focus({ preventScroll: true })
  }, [phone, activityOpen, openId, addOpen, navigate, href])

  // Panel width, for Fit and for the table's right edge.
  const activePanelKind: PanelKind | null = open ? "resource" : addOpen && addQuery ? "add" : activityOpen && !phone ? "activity" : null
  const [measuredInset, setMeasuredInset] = useState(0)
  useEffect(() => {
    const el = panelRef.current
    if (!el || phone || !activePanelKind) {
      setMeasuredInset(0)
      return
    }
    const observer = new ResizeObserver(() => setMeasuredInset(el.offsetWidth))
    observer.observe(el)
    setMeasuredInset(el.offsetWidth)
    return () => observer.disconnect()
  }, [phone, activePanelKind])
  const resize = usePanelResize({
    kind: activePanelKind,
    enabled: !phone && activePanelKind !== null,
    stageRef: rootRef,
    panelRef,
    measuredWidth: measuredInset,
  })
  const inset = phone || !activePanelKind ? 0 : resize.maximized ? resize.stageWidth : (resize.width ?? measuredInset)
  const toggleMaximize = useCallback(() => resize.setMaximized((current) => !current), [resize])

  // Links from inside the panel stay in the panel.
  const links = useMemo<ResourceLinks>(
    () => ({
      tab: (resourceId, next) => {
        const resource = resources.find((item) => item.id === resourceId)
        return resource ? canvasLink(project.id, { ...query, resource: resource.slug, tab: next ?? "overview", deployment: null, panel: null }) : resourceLink(resourceId, next)
      },
      deployment: (resourceId, id) => {
        const resource = resources.find((item) => item.id === resourceId)
        return resource
          ? canvasLink(project.id, { ...query, resource: resource.slug, tab: "deployments", deployment: id, panel: null })
          : (linkTo({ to: "/resources/$resourceId/deployments/$deploymentId", params: { resourceId, deploymentId: id } }))
      },
      fullPage: (resourceId, next) => resourceLink(resourceId, next && next !== "overview" ? next : undefined),
    }),
    [resources, project.id, query],
  )

  useCanvasCommands({ project, environments, selected, resources, perms, view, phone, keys, openResource, switchEnvironment, setView, toggleActivity, openAdd })

  // N opens the add panel (with single-key shortcuts on); from a step it goes back to the list.
  useShortcut(keys ? "n" : null, () => openAdd({ step: "list" }), { description: "New resource" })

  const canCreate = perms.can("resource:create")
  const modal = phone && (Boolean(openId) || addOpen)

  // On phones the open panel is a modal dialog: the shell around it is inert.
  useEffect(() => {
    if (!modal) return
    const chrome = document.querySelectorAll<HTMLElement>("[data-shell-chrome], [data-modal-inert]")
    chrome.forEach((el) => el.setAttribute("inert", ""))
    return () => {
      chrome.forEach((el) => el.removeAttribute("inert"))
      // Focus waiting for the page behind the dialog (the opener) can land now.
      applyPendingFocus(pendingFocus)
    }
  }, [modal])

  const heading = `${selected.name} resources`
  const [creatingEnv, setCreatingEnv] = useState(false)
  // Dedicated build servers cannot host apps. Keep New resource available for other deployment targets.
  const servers = useApi<Server[]>("/servers")
  const hosts = servers.data?.filter((server) => !server.removed_at)
  const checkRuntime = list.data && resources.length === 0 && hosts && hosts.every(isBuildServer)
  const runtime = useApi<EnvironmentRuntime>(checkRuntime ? `/environments/${selected.id}/runtime` : null)
  const serverAccess = useServerAccess()
  const newResourceButton = (
    <button
      type="button"
      className={`${buttonClass({ variant: "secondary" })} ${styles.newResource}`}
      aria-keyshortcuts={keys ? "N" : undefined}
      aria-expanded={addOpen}
      aria-controls={addOpen ? "add-panel" : undefined}
      onClick={() => openAdd({ step: "list" })}
      data-new-resource=""
    >
      <span>New resource</span>
      {keys ? (
        <kbd aria-hidden="true" data-shortcut-hint="">
          N
        </kbd>
      ) : null}
    </button>
  )
  return (
    <ResourceLinksProvider links={links}>
      <ProjectCrumbs project={project}>
        <EnvironmentSwitcher
          environments={choices}
          current={selected.slug}
          onSelect={switchEnvironment}
          onNew={perms.can("environment:create") ? () => setCreatingEnv(true) : undefined}
        />
      </ProjectCrumbs>
      <NewEnvironmentDialog
        projectId={project.id}
        open={creatingEnv}
        onOpenChange={setCreatingEnv}
        onCreated={async (created) => {
          await invalidate(`/projects/${project.id}`)
          navigate({ ...canvasLink(project.id, { environment: created.slug }), resetScroll: false })
        }}
      />
      <div ref={rootRef} className={styles.root} data-bleed="" data-resizing={resize.resizing ? "" : undefined} style={{ "--panel-w": `${inset}px` } as CSSProperties}>
        <div className={styles.stage} inert={modal || undefined} data-stage="">
          <h1 className="visually-hidden" tabIndex={-1} data-canvas-heading="">
            {project.name}, {selected.name}
          </h1>
          {list.error && !list.data ? (
            <div className={styles.stageNotice}>
              <LoadError error={list.error} onRetry={() => list.reload()} what="resources" />
            </div>
          ) : list.data && resources.length === 0 ? (
            <>
              {addOpen && !phone && ghost ? (
                // The resource being added shows on the empty canvas (the add panel is the call to action now).
                <div className={styles.desktopOnly}>
                  <ProjectCanvas label={`${heading}, canvas`} nodes={[]} edges={[]} openId={null} onOpen={() => undefined} insetRight={inset} resizing={resize.resizing} resetKey={selected.id} ghost={ghost} />
                </div>
              ) : null}
              {!phone ? (
                <div className={styles.desktopOnly} data-empty-header="">
                  <div className={styles.toolbar}>
                    <div className={styles.header}>
                      <span className={styles.headerFacts}>
                        <span>{plural(0, "resource")}</span>
                      </span>
                    </div>
                    {newResourceButton}
                  </div>
                </div>
              ) : null}
              {addOpen && !phone ? null : (
                <div className={styles.stageNotice} data-empty-notice="">
                  {hosts && runtime.data?.mode === "docker" ? (
                    <EmptyState
                      id="resources-empty"
                      title={hosts.length ? "Add a server for apps" : "Add a server first"}
                      action={serverAccess.canManage ? { label: "Add server", link: addServerLink() } : { label: "Add server", unavailableReason: "Ask a Kubeify admin to add one." }}
                    >
                      {hosts.length ? "The servers here only build apps. " : ""}Connect a Linux server to run apps and databases here.
                    </EmptyState>
                  ) : (
                    <EmptyState id="resources-empty" title={`Nothing in ${selected.name} yet`} action={{ label: "New resource", onAction: () => openAdd({ step: "list" }) }}>
                      {canCreate || perms.loading ? "Choose New resource to add a website, app, database or storage." : "Apps, databases, background services and storage will appear here. Your role can’t add them."}
                    </EmptyState>
                  )}
                </div>
              )}
            </>
          ) : !list.data ? (
            <div className={styles.stageNotice}>
              <SkeletonLines lines={5} label="Loading resources…" />
            </div>
          ) : (
            // One layout per breakpoint, so the hidden one never fetches or opens deploy streams.
            phone ? (
              <PhoneList project={project} environment={selected} environments={environments} nodes={nodes} summary={summary} onOpen={(id) => openResource(id, "pointer")} onNew={() => openAdd({ step: "list" })} />
            ) : (
              <div className={styles.desktopOnly}>
                {view === "canvas" ? (
                  <ProjectCanvas label={`${heading}, canvas`} nodes={nodes} edges={edges} openId={openId} onOpen={openResource} insetRight={inset} resizing={resize.resizing} resetKey={selected.id} ghost={addOpen ? ghost : null} />
                ) : (
                  <CanvasTable label={`Resources in ${selected.name}`} nodes={nodes} edges={edges} openId={openId} onOpen={openResource} />
                )}
                <div className={styles.toolbar}>
                  <div className={styles.header}>
                    <Segmented
                      aria-label="View"
                      aria-keyshortcuts={keys ? "V" : undefined}
                      data-focus-key="view"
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
                      <span>{plural(resources.length, "resource")}</span>
                      <span className={styles.headerStatus}>
                        <StatusDot tone={summary.tone} />
                        {summary.status}
                      </span>
                    </span>
                  </div>
                  {newResourceButton}
                </div>
                <div className={styles.hints} aria-hidden="true">
                  <span>
                    <kbd>
                      <ArrowUp />
                    </kbd>
                    <kbd>
                      <ArrowDown />
                    </kbd>
                    {view === "canvas" ? (
                      <>
                        <kbd>
                          <ArrowLeft />
                        </kbd>
                        <kbd>
                          <ArrowRight />
                        </kbd>
                      </>
                    ) : null}{" "}
                    select
                  </span>
                  <span>
                    <kbd>
                      <CornerDownLeft />
                    </kbd>{" "}
                    open
                  </span>
                  {openId || activityOpen || addOpen ? (
                    <span>
                      <kbd>esc</kbd> close
                    </span>
                  ) : null}
                </div>
              </div>
            )
          )}
        </div>
        {open ? (
          <PanelShell ref={panelRef} kind="resource" labelledBy="resource-panel-title" modal={modal} resize={resize}>
            <ResourcePanel
              key={open.id}
              pendingFocus={pendingFocus}
              resourceId={open.id}
              tab={tab}
              deploymentId={deploymentId}
              chrome={{
                headingId: "resource-panel-title",
                onClose: closePanel,
                expandLink: resourceLink(open.id, tab === "overview" ? undefined : tab),
                maximized: resize.maximized,
                onToggleMaximize: toggleMaximize,
                backLabel: `${project.name} / ${selected.name}`,
                tabLink: (next) => href({ tab: next, deployment: null }),
              }}
              onSelectDeployment={(id) => navigate({ ...href({ tab: "deployments", deployment: id }), replace: true, resetScroll: false })}
            />
          </PanelShell>
        ) : addOpen && addQuery ? (
          <PanelShell ref={panelRef} kind="add" labelledBy="add-panel-title" modal={phone} resize={resize}>
            <AddPanel
              query={addQuery}
              project={project}
              environment={selected}
              environments={environments}
              resources={resources}
              perms={perms}
              phone={phone}
              setStep={setAddStep}
              close={closeAdd}
              maximized={resize.maximized}
              onToggleMaximize={toggleMaximize}
              switchEnvironment={replaceEnvironment}
              setGhost={setGhost}
              finish={finishAdd}
              finishAway={finishAddAway}
            />
          </PanelShell>
        ) : activityOpen && !phone ? (
          <PanelShell ref={panelRef} kind="activity" labelledBy="activity-panel-title" modal={false} resize={resize}>
            <div className={styles.activityHead}>
              <h2 id="activity-panel-title" tabIndex={-1} className={styles.activityTitle} data-panel-heading="">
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
                <Hint hint="Close (Esc)" side="bottom" className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Close approvals and activity" onClick={closePanel}>
                  <X aria-hidden="true" />
                </Hint>
              </div>
            </div>
            <div className={styles.activityBody}>
              <ProjectRequests orgId={project.org_id} projectId={project.id} id="panel-approvals" />
              <ActivityPreview project={project} environments={environments} title="Recent" id="panel-activity" />
            </div>
          </PanelShell>
        ) : null}
      </div>
    </ResourceLinksProvider>
  )
}

function useCanvasCommands({
  project,
  environments,
  selected,
  resources,
  perms,
  view,
  phone,
  keys,
  openResource,
  switchEnvironment,
  setView,
  toggleActivity,
  openAdd,
}: {
  project: Project
  environments: readonly Environment[]
  selected: Environment
  resources: readonly Resource[]
  perms: ReturnType<typeof usePermissions>
  view: "canvas" | "table"
  phone: boolean
  keys: boolean
  openResource: (id: string, how?: "pointer" | "keyboard" | "arrow", options?: { tab?: string; focus?: PendingFocus }) => void
  switchEnvironment: (slug: string) => void
  setView: (view: "canvas" | "table") => void
  toggleActivity: () => void
  openAdd: (target?: AddQuery) => void
}) {
  const where = `${project.name} · ${selected.name}`
  const catalogue = useApi<Catalogue>("/databases/catalogue")

  // Every way to add something, shown to everyone; without resource:create they say so instead of running.
  const addGroup = useMemo<PaletteGroup>(() => {
    const allowed = perms.can("resource:create")
    const hint = allowed ? selected.name : "your role can’t add here"
    const add = (id: string, label: string, icon: PaletteCommand["icon"], target: AddQuery, keywords: string[], extra: Partial<PaletteCommand> = {}): PaletteCommand => ({
      kind: "action",
      id,
      label,
      icon,
      hint,
      keywords,
      disabled: !allowed,
      run: () => openAdd(target),
      ...extra,
    }) as PaletteCommand
    const engines = catalogue.data?.engines ?? []
    return {
      id: "canvas-add",
      label: `Add to ${selected.name}`,
      // After the resources and their actions, so "api" finds the api resource before "Deploy a repository".
      order: 5,
      commands: [
        add("new-resource", "New resource…", Plus, { step: "list" }, ["create", "add", "app", "new"], { keys: keys ? ["N"] : undefined }),
        add("new-repository", "Deploy a repository", FolderGit2, { step: "github" }, ["github", "git", "repo", "deploy", "new"]),
        ...engines.map((engine) =>
          add(`new-database:${engine.engine}`, `Add ${engine.label}`, Database, { step: "database", engine: engine.engine }, ["database", "db", engine.engine, "new"], {
            hint: allowed ? (engine.versions.find((version) => version.default)?.version ?? engine.versions[0]?.version ?? "") : hint,
          }),
        ),
        ...(engines.length ? [] : [add("new-database", "Add a database", Database, { step: "database" }, ["postgres", "mysql", "redis", "database", "new"])]),
        add("new-image", sourceLabels.image, Box, { step: "image" }, ["Docker image", "image", "container", "registry", "new"]),
        add("new-compose", sourceLabels.compose, Layers, { step: "compose" }, ["Docker Compose", "compose", "stack", "yaml", "new"]),
        add("new-git", sourceLabels.git, GitBranch, { step: "git" }, ["Git URL", "git", "gitlab", "ssh", "url", "new"]),
        add("new-volume", "Add storage", HardDrive, { step: "volume" }, ["volume", "storage", "disk", "new"]),
      ],
    }
  }, [perms, selected.name, keys, catalogue.data, openAdd])
  useRegisterCommands(addGroup)

  const resourcesGroup = useMemo<PaletteGroup | null>(
    () =>
      resources.length === 0
        ? null
        : {
            id: "canvas-resources",
            label: "Resources",
            order: 3,
            commands: resources.map((resource) => ({
              kind: "action" as const,
              id: `open:${resource.id}`,
              label: resource.name,
              hint: where,
              icon: kindIcon[resource.kind],
              keywords: [resource.slug, resource.kind, "open", "resource"],
              run: () => openResource(resource.id, "keyboard"),
            })),
          },
    [resources, where, openResource],
  )

  const actionsGroup = useMemo<PaletteGroup | null>(() => {
    const live = resources.filter((resource) => resource.kind !== "volume")
    const commands: PaletteCommand[] = []
    for (const resource of live) {
      if (perms.can("deploy:create")) {
        commands.push({
          kind: "action",
          id: `redeploy:${resource.id}`,
          label: `${resource.current_deployment_id ? "Redeploy" : "Deploy"} ${resource.name}…`,
          hint: selected.name,
          icon: RotateCw,
          keywords: ["deploy", "release", resource.slug],
          // Opens the panel on the resource with focus on its deploy button: the dry run is never skipped.
          run: () => openResource(resource.id, "keyboard", { tab: "overview", focus: { kind: "selector", selector: "[data-canvas-panel] [data-resource-action='deploy']" } }),
        })
      }
      if (perms.can("deploy:rollback") && resource.current_deployment_id) {
        commands.push({
          kind: "action",
          id: `rollback:${resource.id}`,
          label: `Roll back ${resource.name}…`,
          hint: selected.name,
          icon: History,
          keywords: ["rollback", "revert", resource.slug],
          run: () => openResource(resource.id, "keyboard", { tab: "deployments", focus: { kind: "selector", selector: "[data-canvas-panel] [data-resource-action='rollback'], [data-canvas-panel] [data-panel-heading]" } }),
        })
      }
      if (perms.can("terminal:open")) {
        commands.push({
          kind: "action",
          id: `terminal:${resource.id}`,
          label: `Open a terminal in ${resource.name}`,
          hint: selected.name,
          icon: SquareTerminal,
          keywords: ["troubleshoot", "shell", "exec", "console", resource.slug],
          run: () => openResource(resource.id, "keyboard", { tab: "terminal" }),
        })
      }
    }
    return commands.length ? { id: "canvas-actions", label: "Actions", order: 4, commands } : null
  }, [resources, perms, selected.name, openResource])

  const gotoGroup = useMemo<PaletteGroup>(() => {
    const tabs: PaletteCommand[] = resources
      .filter((resource) => resource.kind !== "volume")
      .flatMap((resource) => [
        ...(perms.can("log:read")
          ? [{ kind: "action" as const, id: `logs:${resource.id}`, label: `${resource.name} logs`, icon: FileText, keywords: ["logs", "troubleshoot", "tail", resource.slug], run: () => openResource(resource.id, "keyboard", { tab: "logs" }) }]
          : []),
        { kind: "action" as const, id: `deployments:${resource.id}`, label: `${resource.name} deployments`, icon: Rocket, keywords: ["history", "rollback", resource.slug], run: () => openResource(resource.id, "keyboard", { tab: "deployments" }) },
        { kind: "action" as const, id: `variables:${resource.id}`, label: `${resource.name} variables`, keywords: ["env", "environment", "secrets", resource.slug], run: () => openResource(resource.id, "keyboard", { tab: "environment" }) },
      ])
    return {
      id: "canvas-goto",
      label: project.name,
      order: 6,
      commands: [
        { kind: "action", id: "approvals-activity", label: "Approvals and activity", icon: History, keys: keys ? ["A"] : undefined, keywords: ["approve", "reject", "requests", "feed", "history"], run: () => toggleActivity() },
        // Phones show only the list, so there is no view to switch to.
        ...(phone
          ? []
          : [{ kind: "action" as const, id: "toggle-view", label: view === "table" ? "Canvas view" : "Table view", icon: Table2, keys: keys ? ["V"] : undefined, keywords: ["canvas", "table", "list", "view"], run: () => setView(view === "table" ? "canvas" : "table") }]),
        ...environments
          .filter((env) => env.id !== selected.id)
          .map((env) => ({ kind: "action" as const, id: `env:${env.id}`, label: `Switch to ${env.name}`, hint: "Environment", icon: ChevronRight, keywords: ["environment", env.slug], run: () => switchEnvironment(env.slug) })),
        ...tabs,
        { kind: "link", id: "deploy-controls", label: `Deploy controls for ${selected.name}`, link: environmentSettingsLink(project.id, selected.id), icon: ShieldCheck, keywords: ["protection", "approvals", "freeze", "allowed sources", "limits", "quota"] },
        { kind: "link", id: "previews", label: `Pull request previews for ${selected.name}`, link: environmentSettingsLink(project.id, selected.id, "previews"), keywords: ["github", "preview", "pull request"] },
        { kind: "link", id: "project-activity", label: `Activity in ${project.name}`, link: activityLink(project.id), keywords: ["history", "events", "changes", "who"] },
        { kind: "link", id: "project-policy", label: `Safety rules and limits for ${project.name}`, link: projectPolicyLink(project.id), icon: ShieldCheck, keywords: ["policy", "runtime policy", "quota", "limits", "rules"] },
        { kind: "link", id: "project-settings", label: `Settings for ${project.name}`, link: linkTo({ to: "/projects/$projectId/settings", params: { projectId: project.id } }), icon: Settings, keywords: ["environments", "members", "rename", "edit project", "delete"] },
      ],
    }
  }, [resources, perms, project, environments, selected, view, phone, keys, openResource, switchEnvironment, setView, toggleActivity])

  useRegisterCommands(resourcesGroup)
  useRegisterCommands(actionsGroup)
  useRegisterCommands(gotoGroup)
}
