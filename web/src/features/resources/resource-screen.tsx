import { useSelector } from "@tanstack/react-form"
import { ArrowUpRight, ChevronLeft, FileText, Maximize2, Minimize2, Redo2, RotateCw, SquareTerminal, Undo2, X } from "lucide-react"
import { createContext, use, useEffect, useMemo, useState, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { useRegisterCommands, type PaletteGroup } from "@/components/command/registry"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { buttonClass } from "@/components/ui/button-class"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { PageHeader, type TrailItem } from "@/components/ui/page-header"
import { RESOURCE_TABS, ResourceTabs, tabsFrom } from "@/components/ui/resource-tabs"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { Hint } from "@/components/ui/tooltip"
import { notify } from "@/components/ui/toast"
import { shortImage } from "@/features/canvas/model"
import { ReleaseDialog, RollbackDialog as ReleaseRollbackDialog } from "@/features/deploy-controls/trigger"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { DatabaseView, Deployment, DeploymentList, DeployPreview, DomainList, Environment, Project, ProjectDetail, Resource, Server } from "@/lib/api/types"
import { apiKey, invalidate, useApi, usePolling } from "@/lib/data"
import { usePermissions, type Permissions } from "@/lib/workspace"
import { addressOf, linkTo, type AppLink } from "@/lib/links"
import { domainsKey, exposure, exposureLabel, isTailscaleOnly, isWildcard, needsDomainsForExposure, routed, shownDomain, useGenerateDomain } from "./address"
import { accessState, mayStillBePublic } from "./tailscale"
import { ConfigDiff, countChanges } from "./config-diff"
import { canRollBackTo, inFlight, kindLabel, resourceStatus, shortCommit, sourceSummary } from "./model"
import { resourceLink } from "./pages"
import { useResourceLinks } from "./links"
import styles from "./resources.module.css"

export type ResourceTab = "overview" | "deployments" | "logs" | "terminal" | "environment" | "domains" | "security" | "settings"

export interface ResourceContextValue {
  resource: Resource
  project?: Project
  environment?: Environment
  database?: DatabaseView
  perms: Permissions
  servers: Server[]
  deployments: Deployment[]
  deploymentsKnown?: boolean
  preview?: DeployPreview
  reload: () => Promise<void>
}

const ResourceContext = createContext<ResourceContextValue | null>(null)

export function useResource(): ResourceContextValue {
  const value = use(ResourceContext)
  if (!value) throw new Error("useResource needs the resource screen above it.")
  return value
}

export function ResourceProvider({ value, children }: { value: ResourceContextValue; children: ReactNode }) {
  return <ResourceContext value={value}>{children}</ResourceContext>
}

export function resourceTrail(project: Project | undefined, environment: Environment | undefined): TrailItem[] {
  return [
    { label: "Projects", link: linkTo({ to: "/projects" }) },
    ...(project ? [{ label: project.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }) }] : []),
    ...(project && environment
      ? [{ label: environment.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id }, search: { environment: environment.slug } }), locked: environment.protected }]
      : []),
  ]
}

export function serverName(servers: readonly Server[], id: string | null | undefined): string | undefined {
  return id ? servers.find((server) => server.id === id)?.name : undefined
}

// Loads everything the resource's tabs share: the resource, its place in the project, permissions,
// recent deployments (for rollback targets and in-flight deploys) and the dry-run preview.
export function useResourceData(resourceId: string) {
  const key = `/resources/${resourceId}`
  const detail = useApi<Resource>(key)
  const resource = detail.data
  const projectDetail = useApi<ProjectDetail>(resource ? `/projects/${resource.project_id}` : null)
  const perms = usePermissions({ orgId: resource?.org_id, projectId: resource?.project_id, environmentId: resource?.environment_id })
  const servers = useApi<Server[]>("/servers")
  const deploymentsKey = resource && resource.kind !== "volume" ? apiKey(`${key}/deployments`, { limit: 25 }) : null
  const deployments = useApi<DeploymentList>(deploymentsKey)
  const previewKey = resource && resource.kind !== "volume" ? `${key}/deploy/preview` : null
  const previewData = useApi<DeployPreview>(previewKey)
  const database = useApi<DatabaseView>(resource?.kind === "database" ? `/databases/${resourceId}` : null)
  const busy = deployments.data?.items.some((item) => inFlight(item.state)) ?? false
  usePolling(key, busy ? 3000 : 10_000)
  usePolling(deploymentsKey, busy ? 3000 : 30_000)
  // The dry run compares against the release that was current when it ran. Once another release becomes
  // current (the first deploy finishes, a rollback, a deploy from elsewhere), it answers a stale question:
  // hide it (`freshPreview`) and ask again.
  const preview = freshPreview(previewData.data, resource)
  const stale = previewData.data !== undefined && resource !== undefined && preview === undefined
  useEffect(() => {
    if (stale && previewKey) void invalidate(previewKey)
  }, [stale, previewKey])

  const value = useMemo<ResourceContextValue | null>(
    () =>
      resource
        ? {
            resource,
            project: projectDetail.data?.project,
            environment: projectDetail.data?.environments.find((env) => env.id === resource.environment_id),
            database: database.data,
            perms,
            servers: servers.data ?? [],
            deployments: deployments.data?.items ?? [],
            deploymentsKnown: Boolean(deployments.data && !deployments.error),
            preview,
            reload: () => invalidate(key, `/databases/${resourceId}`),
          }
        : null,
    [resource, projectDetail.data, database.data, perms, servers.data, deployments.data, deployments.error, preview, key, resourceId],
  )
  return { detail, value }
}

// A dry run is only an answer about the release that is current now: one made before the first release
// finished (against nothing, so every field "changed") or before a rollback is dropped. Compared with the
// resource's own current release, so it holds however long the deployment history is.
export function freshPreview(preview: DeployPreview | undefined, resource: Pick<Resource, "release"> | undefined): DeployPreview | undefined {
  if (!preview || !resource) return undefined
  return (preview.current_deployment_id ?? null) === (resource.release?.current?.deployment_id ?? null) ? preview : undefined
}

// What the current release runs, when it is a rollback: the release it went back to.
export function rolledBackTo(deployments: readonly Deployment[]): Deployment | undefined {
  const current = deployments.find((item) => item.current)
  if (current?.trigger !== "rollback") return undefined
  return deployments.find((item) => item.id === current.source_deployment_id)
}

export function ResourceScreen({ resourceId, tab, children }: { resourceId: string; tab: ResourceTab; children: ReactNode }) {
  const { detail, value } = useResourceData(resourceId)

  if (!value) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title={detail.error ? (missing ? "Resource not found" : "Resource") : "Loading…"} trail={[{ label: "Projects", link: linkTo({ to: "/projects" }) }]} />
        {missing ? (
          <Notice title="This resource doesn’t exist, or you don’t have access to it." action={<Link to="/projects" className="link">Go to Projects</Link>} />
        ) : detail.error ? (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="this resource" />
        ) : (
          <SkeletonLines lines={6} label="Loading resource…" />
        )}
      </>
    )
  }

  return (
    <ResourceFrame value={value} tab={tab} linked>
      {(current) => (current === tab ? children : null)}
    </ResourceFrame>
  )
}

export interface PanelChrome {
  // The panel heading's id (the panel is labelled by it) and where focus lands when it opens.
  headingId: string
  onClose: () => void
  // The full page of the open tab.
  expandLink: AppLink
  // In-place maximize toggle beside the canvas (desktop only).
  maximized?: boolean
  onToggleMaximize?: () => void
  // Phones: the full-screen panel's way back ("larchwood / production").
  backLabel: string
  tabLink: (tab: string) => AppLink
}

// Header, palette commands and tabs around a resource's data. Tabs are links on the real page; the gallery
// switches them in place. In the project canvas the same frame is the panel beside it (`panel`).
export function ResourceFrame({
  value,
  tab,
  linked = false,
  onTabChange,
  topbarEnd,
  panel,
  children,
}: {
  value: ResourceContextValue
  tab: string
  // The tabs are the resource's pages.
  linked?: boolean
  onTabChange?: (tab: string) => void
  topbarEnd?: ReactNode
  panel?: PanelChrome
  children: (tab: string) => ReactNode
}) {
  // Use the original page URLs for both levels so bookmarks and browser history still work.
  const section = tab === "terminal" ? "logs" : tab === "environment" ? "settings" : tab
  const storage = value.resource.kind === "volume"
  const linksFor = (labels: readonly string[]) =>
    tabsFrom(labels, linked ? (tab) => resourceLink(value.resource.id, tab) : undefined).map((item) => ({
      ...item,
      link: onTabChange ? undefined : panel ? panel.tabLink(item.value) : item.link,
      attentionLink: resourceLink(value.resource.id, item.value === "overview" ? undefined : item.value),
    }))
  const groups: Record<string, ReturnType<typeof linksFor>> = storage
    ? {}
    : { logs: linksFor(["Logs", "Terminal"]), settings: linksFor(["General", "Variables"]) }
  const tabs = linksFor(RESOURCE_TABS)
    // Keep the explanation on old storage links, but don't offer actions storage can't perform.
    .filter((item) => !storage || item.value === "overview" || item.value === "settings" || item.value === section)
    .map((item) => ({
      ...item,
      also: groups[item.value]?.slice(1).map((child) => child.attentionLink),
    }))
  const subtabs = groups[section]
  return (
    <ResourceProvider value={value}>
      <ResourceHeader topbarEnd={topbarEnd} panel={panel} />
      {/* In the canvas, the canvas registers most of every resource's tabs; the panel adds the rest and its deploy actions. */}
      <ResourceCommands tabLink={panel?.tabLink} links={!panel} />
      <ResourceTabs label={panel ? `${value.resource.name} sections` : value.resource.name} tabs={tabs} wrapOnNarrow={!storage} value={section} onValueChange={onTabChange} variant={panel ? "panel" : "page"}>
        {(current) => current !== section ? null : subtabs ? (
          <ResourceTabs label={section === "logs" ? "Troubleshooting tools" : "Resource settings"} tabs={subtabs} value={tab} onValueChange={onTabChange} variant="subsection">
            {children}
          </ResourceTabs>
        ) : children(tab)}
      </ResourceTabs>
    </ResourceProvider>
  )
}

type HeaderDialog = "deploy" | "apply" | "rollback" | "scale" | "stop" | null

export function previousRelease(deployments: readonly Deployment[]): Deployment | undefined {
  return deployments.find(canRollBackTo)
}

function ResourceHeader({ topbarEnd, panel }: { topbarEnd?: ReactNode; panel?: PanelChrome }) {
  const { resource, project, environment, database, perms, servers, deployments, preview, reload } = useResource()
  const [dialog, setDialog] = useState<HeaderDialog>(null)
  const status = resourceStatus(resource)
  const current = deployments.find((item) => item.current)
  const target = previousRelease(deployments)
  const back = rolledBackTo(deployments)
  const changes = current && preview?.changed ? countChanges(preview.diff) : 0
  // After a rollback the saved configuration differs from what runs on purpose: the primary keeps running the
  // rollback (Redeploy) and applying the saved changes is a quiet, explicit choice.
  const drift = back ? changes : 0
  const pending = back ? 0 : changes
  const forward = target ? isForward(target, deployments) : false
  const canDeploy = perms.can("deploy:create") && resource.kind !== "volume"
  const canOperate = perms.can("resource:operate") && resource.kind !== "volume"
  const server = serverName(servers, resource.server_id)
  const compose = resource.spec.source?.type === "compose"
  const address = usePublicAddress(resource, perms.can("domain:manage"))

  const links = useResourceLinks()
  const operate = async (action: "restart" | "start" | "stop") => {
    try {
      const deployment = await api.post<Deployment>(`/resources/${resource.id}/${action}`, {})
      notify.success(`${action === "restart" ? "Restarting" : action === "start" ? "Starting" : "Stopping"} ${resource.name}`, {
        action: { label: `View deploy #${deployment.number}`, href: addressOf(links.deployment(resource.id, deployment.id)) },
      })
      await Promise.all([reload(), invalidate(`/resources/${resource.id}/deployments`)])
    } catch (caught) {
      notify.error(`Couldn’t ${action} ${resource.name}`, { description: errorMessage(caught) })
    }
  }

  const menu = canOperate
    ? [
        { id: "restart", label: "Restart", onSelect: () => void operate("restart") },
        resource.desired_state === "stopped"
          ? { id: "start", label: "Start", onSelect: () => void operate("start") }
          : { id: "stop", label: "Stop…", onSelect: () => setDialog("stop") },
        ...(compose ? [] : [{ id: "scale", label: "Scale…", onSelect: () => setDialog("scale") }]),
      ]
    : []

  const actions =
    canDeploy || canOperate ? (
      <>
        {menu.length > 0 ? <ActionMenu label={`More actions for ${resource.name}`} items={menu} /> : null}
        {perms.can("deploy:rollback") && target ? (
          <Button onClick={() => setDialog("rollback")} data-resource-action="rollback">
            {forward ? "Return" : "Roll back"} to #{target.number}
          </Button>
        ) : null}
        {canDeploy ? (
          <Button variant="primary" onClick={() => setDialog("deploy")} data-resource-action="deploy">
            {!current ? "Deploy" : pending > 0 ? "Deploy changes" : "Redeploy"}
          </Button>
        ) : null}
      </>
    ) : null
  const changeNote =
    pending > 0 ? (
      <span className={styles.warning}>{pending === 1 ? "1 change not deployed" : `${pending} changes not deployed`}</span>
    ) : drift > 0 && back ? (
      <span>
        Rolled back to #{back.number},{" "}
        {canDeploy ? (
          <button type="button" className={`${styles.linkButton} ${styles.driftButton}`} onClick={() => setDialog("apply")}>
            {drift === 1 ? "1 saved change not deployed" : `${drift} saved changes not deployed`}
          </button>
        ) : (
          <span className={styles.warning}>{drift === 1 ? "1 saved change not deployed" : `${drift} saved changes not deployed`}</span>
        )}
      </span>
    ) : back ? (
      <span>Rolled back to #{back.number}</span>
    ) : null
  const kind = database ? `${database.engine} ${database.version}` : kindLabel[resource.kind]
  const image = current?.image ?? resource.release?.current?.image ?? (resource.kind !== "volume" && resource.kind !== "database" ? sourceSummary(resource.spec) : undefined)

  return (
    <>
      {panel ? (
        <div className={styles.panelHead}>
          <button type="button" className={styles.panelBack} onClick={panel.onClose}>
            <ChevronLeft aria-hidden="true" />
            <span translate="no">{panel.backLabel}</span>
          </button>
          <div className={styles.panelRow}>
            <h2 id={panel.headingId} tabIndex={-1} className={styles.panelTitle} data-panel-heading="">
              <span translate="no">{resource.name}</span>
            </h2>
            {actions ? <div className={styles.panelActions}>{actions}</div> : null}
            <div className={styles.panelWindow}>
              {panel.onToggleMaximize ? (
                <Hint
                  hint={panel.maximized ? "Restore panel size" : "Maximize panel"}
                  side="bottom"
                  className={buttonClass({ variant: "ghost", iconOnly: true })}
                  aria-label={panel.maximized ? "Restore panel" : "Maximize panel"}
                  aria-pressed={panel.maximized}
                  onClick={panel.onToggleMaximize}
                  data-panel-maximize=""
                >
                  {panel.maximized ? <Minimize2 aria-hidden="true" /> : <Maximize2 aria-hidden="true" />}
                </Hint>
              ) : null}
              <Hint
                hint="Open as a page"
                side="bottom"
                render={<Link {...panel.expandLink} />}
                className={buttonClass({ variant: "ghost", iconOnly: true })}
                aria-label={`Open ${resource.name} as a page`}
              >
                <ArrowUpRight aria-hidden="true" />
              </Hint>
              <Hint
                hint="Close (Esc)"
                side="bottom"
                className={buttonClass({ variant: "ghost", iconOnly: true })}
                aria-label="Close panel"
                aria-keyshortcuts="Escape"
                onClick={panel.onClose}
              >
                <X aria-hidden="true" />
              </Hint>
            </div>
          </div>
          <div className={styles.panelMeta}>
            <Status tone={status.tone} label={status.label} />
            <span>{kind}</span>
            {address}
            {image ? (
              <span className={styles.panelImage}>
                <Copyable value={image} label="image" display={shortImage(image)} />
              </span>
            ) : null}
            {server ? <span className={styles.panelOptional}>on {server}</span> : null}
            {changeNote}
          </div>
        </div>
      ) : (
        <PageHeader
          title={resource.name}
          trail={resourceTrail(project, environment)}
          topbarEnd={topbarEnd}
          status={<Status tone={status.tone} label={status.label} />}
          meta={
            <>
              <span>{kind}</span>
              {address}
              {resource.kind !== "volume" && resource.kind !== "database" ? <span className="mono hide-narrow">{sourceSummary(resource.spec)}</span> : null}
              {server ? <span className="hide-narrow">on {server}</span> : null}
              {changeNote}
            </>
          }
          actions={actions ?? undefined}
        />
      )}
      <DeployDialog open={dialog === "deploy"} onOpenChange={(open) => setDialog(open ? "deploy" : null)} />
      <DeployDialog apply open={dialog === "apply"} onOpenChange={(open) => setDialog(open ? "apply" : null)} />
      {target ? <RollbackDialog target={target} open={dialog === "rollback"} onOpenChange={(open) => setDialog(open ? "rollback" : null)} /> : null}
      <ScaleDialog open={dialog === "scale"} onOpenChange={(open) => setDialog(open ? "scale" : null)} />
      <ConfirmDialog
        open={dialog === "stop"}
        onOpenChange={(open) => setDialog(open ? "stop" : null)}
        title={`Stop ${resource.name}?`}
        description="It stops running and stops serving traffic until you start it again. Storage and settings are kept."
        confirmLabel="Stop"
        tone="danger"
        onConfirm={() => operate("stop")}
      />
    </>
  )
}

// Deploy (or redeploy) with the dry run first: what changes against the running release (spec §10).
// The deploy controls answer inside the dialog: a request in a protected environment, or the refusal's rule.
// After a rollback, Deploy (the header's primary and the palette) redeploys the rolled-back release; `apply`
// deploys the saved configuration instead (the header's "N saved changes not deployed").
export function DeployDialog({ open, onOpenChange, apply = false }: { open: boolean; onOpenChange: (open: boolean) => void; apply?: boolean }) {
  const { resource, environment, perms, deployments, preview } = useResource()
  const current = deployments.find((item) => item.current)
  const back = rolledBackTo(deployments)
  const changed = !current || (Boolean(preview?.changed) && (!back || apply))
  const commit = preview?.diff && typeof preview.diff === "object" ? (preview.diff as Record<string, { before?: unknown; after?: unknown }>).commit : undefined
  const saved = preview?.changed ? countChanges(preview.diff) : 0

  return (
    <ReleaseDialog
      open={open}
      onOpenChange={onOpenChange}
      resource={resource}
      environment={environment}
      perms={perms}
      title={!current ? `Deploy ${resource.name}` : changed ? `Deploy changes to ${resource.name}` : `Redeploy ${resource.name}`}
      description={
        !current
          ? "Starts the first version with these settings."
          : changed && back
            ? `Replaces the rollback to #${back.number} with your saved settings. The running version keeps serving until the new one is healthy.`
            : changed
              ? "These changes go live with this deploy. The running version keeps serving until the new one is healthy."
              : back
                ? `Runs #${back.number}’s image and settings again, as the rollback did.${saved > 0 ? ` Your saved settings aren’t applied (${saved === 1 ? "1 change" : `${saved} changes`}).` : ""}`
                : `Nothing changed since #${current.number}. Redeploying starts it again from the same image.`
      }
      submitLabel={!current ? "Deploy" : changed ? "Deploy changes" : "Redeploy"}
      action={{ path: changed ? "deploy" : "redeploy" }}
      started={(deployment) => `Deploy #${deployment.number} started`}
    >
      {commit && typeof commit === "object" ? (
        <p className="mono">
          {shortCommit(String(commit.before ?? "")) ?? "—"} → {shortCommit(String(commit.after ?? "")) ?? "—"}
        </p>
      ) : null}
      {preview?.commit_error ? <Notice tone="warning" title="Couldn’t check the latest commit">{preview.commit_error}</Notice> : null}
      {current && changed && preview ? <ConfigDiff diff={preview.diff} label={`Changes since #${current.number}`} /> : null}
    </ReleaseDialog>
  )
}

function RollbackDialog({ target, open, onOpenChange }: { target: Deployment; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { resource, environment, perms, deployments } = useResource()
  return (
    <ReleaseRollbackDialog
      target={target}
      forward={isForward(target, deployments)}
      open={open}
      onOpenChange={onOpenChange}
      resource={resource}
      environment={environment}
      perms={perms}
    />
  )
}

// Whether going to `target` moves forward: after rolling back to #1, the release before the rollback (#2) is newer
// than what runs.
export function isForward(target: Deployment, deployments: readonly Deployment[]): boolean {
  const running = rolledBackTo(deployments) ?? deployments.find((item) => item.current)
  return running !== undefined && target.number > running.number
}

function ScaleDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { resource, reload } = useResource()
  const current = resource.spec.replicas ?? 1
  const form = useAppForm({
    defaultValues: { replicas: current as number | null },
    onSubmit: async ({ value }) => {
      await api.post(`/resources/${resource.id}/scale`, { replicas: value.replicas ?? 1, idempotency_key: crypto.randomUUID() })
      notify.success(`Scaling ${resource.name} to ${value.replicas}`)
      await Promise.all([reload(), invalidate(`/resources/${resource.id}/deployments`)])
    },
  })
  const replicas = useSelector(form.store, (state) => state.values.replicas)
  return (
    <TaskDialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Scale ${resource.name}`}
      description="All copies run on this resource’s server. Scaling to 0 stops it without removing anything."
      submitLabel="Scale"
      submitDisabled={replicas === null || replicas === current}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="replicas">{(field) => <field.Number label="Copies" min={0} max={50} />}</form.AppField>
    </TaskDialog>
  )
}

function ResourceCommands({ tabLink, links = true }: { tabLink?: (tab: string) => AppLink; links?: boolean }) {
  const { resource, perms } = useResource()
  const linkFor = (tab?: string) => (tabLink ? tabLink(tab ?? "overview") : resourceLink(resource.id, tab))
  const group = useMemo<PaletteGroup>(
    () => ({
      id: "resource",
      label: resource.name,
      order: 5,
      commands: [
        { kind: "link", id: "resource:overview", label: `Open ${resource.name}`, link: linkFor(), keywords: ["overview", resource.slug] },
        { kind: "link", id: "resource:deployments", label: `${resource.name} deployments`, link: linkFor("deployments"), keywords: ["deploy", "history", "rollback"] },
        ...(perms.can("log:read") ? [{ kind: "link" as const, id: "resource:logs", label: `${resource.name} logs`, link: linkFor("logs"), icon: FileText, keywords: ["troubleshoot", "tail", "output"] }] : []),
        ...(perms.can("terminal:open")
          ? [{ kind: "link" as const, id: "resource:terminal", label: `Open a terminal in ${resource.name}`, link: linkFor("terminal"), icon: SquareTerminal, keywords: ["troubleshoot", "shell", "exec", "console"] }]
          : []),
        { kind: "link", id: "resource:environment", label: `${resource.name} variables`, link: linkFor("environment"), keywords: ["env", "secrets", "variables"] },
        ...(resource.kind !== "volume"
          ? [{ kind: "link" as const, id: "resource:security", label: `${resource.name} vulnerabilities`, link: linkFor("security"), keywords: ["security", "cve", "scan", "patch"] }]
          : []),
        { kind: "link", id: "resource:settings", label: `${resource.name} settings`, link: linkFor("settings") },
      ],
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `linkFor` follows tabLink, which changes with the URL
    [resource.id, resource.kind, resource.name, resource.slug, perms, tabLink],
  )
  // In the canvas the canvas registers every resource's logs, deployments, variables and terminal; the panel
  // keeps Overview and Settings. Those are also the only destinations for storage.
  const panelGroup = useMemo<PaletteGroup>(
    () => ({ ...group, commands: group.commands.filter((command) => command.id === "resource:overview" || command.id === "resource:settings") }),
    [group],
  )
  useRegisterCommands(links && resource.kind !== "volume" ? group : panelGroup)
  return <DeployCommands />
}

// Deploy and roll back from the palette open the same dialogs as the header, so the dry run is never skipped.
function DeployCommands() {
  const { resource, perms, deployments } = useResource()
  const [dialog, setDialog] = useState<"deploy" | "rollback" | null>(null)
  const target = previousRelease(deployments)
  const forward = target ? isForward(target, deployments) : false
  const group = useMemo<PaletteGroup | null>(
    () =>
      resource.kind === "volume"
        ? null
        : {
            id: "resource-actions",
            label: "Deploy",
            order: 4,
            commands: [
              ...(perms.can("deploy:create")
                ? [{ kind: "action" as const, id: "resource:deploy", label: `Deploy or redeploy ${resource.name}…`, icon: RotateCw, keywords: ["redeploy", "release"], run: () => setDialog("deploy") }]
                : []),
              ...(perms.can("deploy:rollback") && target
                ? [
                    {
                      kind: "action" as const,
                      id: "resource:rollback",
                      label: `${forward ? "Return" : "Roll back"} ${resource.name} to #${target.number}…`,
                      icon: forward ? Redo2 : Undo2,
                      keywords: ["rollback", "revert"],
                      run: () => setDialog("rollback"),
                    },
                  ]
                : []),
            ],
          },
    [resource.kind, resource.name, perms, target, forward],
  )
  useRegisterCommands(group)
  return (
    <>
      <DeployDialog open={dialog === "deploy"} onOpenChange={(open) => setDialog(open ? "deploy" : null)} />
      {target ? <RollbackDialog target={target} open={dialog === "rollback"} onOpenChange={(open) => setDialog(open ? "rollback" : null)} /> : null}
    </>
  )
}

// Where the app answers: its first own domain, else its generated name (opens in a new tab). Without one it is
// private (decision n56), and publishing it is one click away for people who manage domains; a published port or
// the host's network makes it public at the server's address, which the header says instead. A name only the tailnet
// opens says so, and when nobody can open it now; the Domains tab says what to do about it.
function usePublicAddress(resource: Resource, canManage: boolean): ReactNode {
  const placed = routed(resource) && Boolean(resource.server_id)
  // The domain list is only needed for "Generate domain" (whether a name can be made) and, from an older control
  // plane, to resolve the exposure here.
  const fallback = needsDomainsForExposure(resource)
  // A custom name also needs the list: one whose Cloudflare record isn't Kubeify's (yet) isn't shown as the address.
  const ownName = resource.exposure?.kind === "public-domain" && resource.exposure.domain?.kind === "custom"
  const tailnet = resource.exposure?.kind === "tailscale-domain"
  const list = useApi<DomainList>(placed && (fallback || ownName || tailnet || (canManage && resource.exposure?.kind === "private")) ? domainsKey(resource.id) : null)
  usePolling(tailnet && mayStillBePublic(list.data?.domains ?? []) ? domainsKey(resource.id) : null, 10_000)
  const { generate, generating } = useGenerateDomain(resource)
  if (!routed(resource) || (placed && fallback && !list.data)) return null
  const reach = exposure(resource, list.data)
  if (!("domain" in reach)) {
    return (
      <span className={styles.address}>
        {exposureLabel(reach)}
        {reach.kind === "private" && canManage && list.data?.generated_available ? (
          <>
            {" · "}
            <button type="button" className={`link ${styles.linkButton}`} onClick={() => void generate()} disabled={generating}>
              Generate domain
            </button>
          </>
        ) : null}
      </span>
    )
  }
  const { domain, answers } = shownDomain(reach.domain, list.data)
  const tailscaleOnly = reach.kind === "tailscale-domain"
  const problem = tailscaleOnly ? list.data?.domains.find((item) => item.id === domain.id && isTailscaleOnly(item))?.access_problem : null
  const state = problem ? accessState(problem) : null
  const who = tailscaleOnly ? (
    <>
      {" "}
      · Tailscale only{state ? (state.mayBePublic ? <strong>, may still be open to the internet</strong> : ", can’t be reached now") : ""}
    </>
  ) : null
  if (!answers) {
    return (
      <span className={styles.address}>
        <span className="mono" translate="no">
          {domain.hostname}
        </span>{" "}
        (not live yet){who}
      </span>
    )
  }
  if (isWildcard(domain)) {
    return (
      <span className={styles.address}>
        {tailscaleOnly ? null : "Public on "}
        <span className="mono" translate="no">
          {domain.hostname}
        </span>
        {who}
      </span>
    )
  }
  return (
    <span className={styles.address}>
      <a className="link mono" href={domain.url} target="_blank" rel="noreferrer" translate="no">
        {domain.hostname}
        {domain.path_prefix === "/" ? "" : domain.path_prefix}
        <span className="visually-hidden"> (opens in a new tab)</span>
      </a>
      {who}
    </span>
  )
}
