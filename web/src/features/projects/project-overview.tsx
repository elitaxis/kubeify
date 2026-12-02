"use client"

import { Database, Plus } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useEffect, useMemo, useState, type ReactNode } from "react"
import { useRegisterCommands, type PaletteGroup } from "@/components/command/registry"
import { ActivityFeed, type ActivityDay, type ActivityEntry } from "@/components/ui/activity"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { EmptyState } from "@/components/ui/empty-state"
import { EnvironmentBand, type EnvironmentSummary } from "@/components/ui/environment-band"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { kindLabel, resourceHref, resourceStatus, sourceSummary } from "@/features/resources/model"
import { LoadError } from "@/features/shared/load-error"
import { api, apiFetch } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { AuditEvent, AuditPage, Environment, ItemList, Project, Resource } from "@/lib/api/types"
import { apiKey, invalidate, useApi, useNow, usePolling } from "@/lib/data"
import { formatRelative, plural } from "@/lib/format"
import { usePermissions } from "@/lib/workspace"
import styles from "@/features/resources/resources.module.css"

export function newResourceHref(projectId: string, environment: Environment, kind?: string): Route {
  return `/projects/${projectId}/new?environment=${encodeURIComponent(environment.slug)}${kind ? `&kind=${kind}` : ""}` as Route
}

function environmentHref(projectId: string, environment: Environment): Route {
  return `/projects/${projectId}?environment=${encodeURIComponent(environment.slug)}` as Route
}

// One summary per environment: the worst state among its resources leads.
function summarize(resources: readonly Resource[] | undefined): Pick<EnvironmentSummary, "tone" | "status" | "detail"> {
  if (!resources) return { tone: "idle", status: "Loading…" }
  const live = resources.filter((item) => item.kind !== "volume")
  if (live.length === 0) return { tone: "idle", status: resources.length ? "Volumes only" : "No resources", detail: resources.length ? plural(resources.length, "resource") : undefined }
  const states = live.map((item) => item.status?.state)
  const count = (state: string) => states.filter((value) => value === state).length
  const detail = plural(resources.length, "resource")
  if (count("failed")) return { tone: "danger", status: `${count("failed")} failing`, detail }
  if (count("degraded")) return { tone: "warning", status: `${count("degraded")} degraded`, detail }
  if (count("running") === live.length) return { tone: "success", status: "All running", detail }
  const notDeployed = live.filter((item) => !item.current_deployment_id).length
  if (notDeployed === live.length) return { tone: "idle", status: "Not deployed yet", detail }
  return { tone: "idle", status: `${count("running")} of ${live.length} running`, detail }
}

// Every environment's resource list, refreshed together for the band.
function useAllResources(environments: readonly Environment[]) {
  const [byEnv, setByEnv] = useState<Record<string, Resource[]>>({})
  const ids = environments.map((env) => env.id).join(",")
  useEffect(() => {
    if (!ids) return
    let cancelled = false
    const load = async () => {
      const entries = await Promise.all(
        ids.split(",").map(async (id) => {
          try {
            return [id, (await apiFetch<ItemList<Resource>>(`/environments/${id}/resources`)).items] as const
          } catch {
            return [id, undefined] as const
          }
        }),
      )
      if (!cancelled) setByEnv(Object.fromEntries(entries.filter((entry): entry is readonly [string, Resource[]] => entry[1] !== undefined)))
    }
    const first = window.setTimeout(load, 0)
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void load()
    }, 30_000)
    return () => {
      cancelled = true
      window.clearTimeout(first)
      window.clearInterval(timer)
    }
  }, [ids])
  return byEnv
}

export function ProjectOverview({ project, environments, selected, actions }: { project: Project; environments: Environment[]; selected: Environment; actions?: ReactNode }) {
  const perms = usePermissions({ orgId: project.org_id, projectId: project.id, environmentId: selected.id })
  const orgPerms = usePermissions({ orgId: project.org_id })
  const router = useRouter()
  const key = `/environments/${selected.id}/resources`
  const resources = useApi<ItemList<Resource>>(key)
  usePolling(key, 15_000)
  const all = useAllResources(environments)
  const canCreate = perms.can("resource:create")
  const deletedKey = perms.can("resource:delete") ? apiKey(key, { deleted: true }) : null
  const deleted = useApi<ItemList<Resource>>(deletedKey)
  const removed = (deleted.data?.items ?? []).filter((item) => item.deleted_at)
  const rows = useMemo(() => resources.data?.items ?? [], [resources.data])

  const band = environments.map<EnvironmentSummary>((env) => ({
    name: env.name,
    href: environmentHref(project.id, env),
    protectedEnv: env.protected,
    ...summarize(env.id === selected.id ? resources.data?.items : all[env.id]),
  }))

  const commands = useMemo<PaletteGroup>(
    () => ({
      id: "project-resources",
      label: `${project.name} · ${selected.name}`,
      order: 6,
      commands: [
        ...rows.map((resource) => ({
          kind: "link" as const,
          id: `resource:${resource.id}`,
          label: resource.name,
          href: resourceHref(resource.id),
          keywords: [resource.slug, kindLabel[resource.kind], "resource", "app"],
        })),
        ...rows
          .filter((resource) => resource.kind !== "volume")
          .map((resource) => ({ kind: "link" as const, id: `logs:${resource.id}`, label: `${resource.name} logs`, href: resourceHref(resource.id, "logs"), keywords: ["logs", resource.slug] })),
        ...(canCreate ? [{ kind: "link" as const, id: "new-resource", label: `New resource in ${selected.name}`, href: newResourceHref(project.id, selected), icon: Plus, keywords: ["create", "app", "add"] }] : []),
        ...(canCreate ? [{ kind: "link" as const, id: "new-database", label: `New database in ${selected.name}`, href: newResourceHref(project.id, selected, "database"), icon: Database, keywords: ["postgres", "mysql", "redis"] }] : []),
      ],
    }),
    [rows, project.id, project.name, selected, canCreate],
  )
  useRegisterCommands(commands)

  const columns: Column<Resource>[] = [
    {
      key: "name",
      header: "Name",
      cell: (row) => (
        <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.kind === "volume" || row.kind === "database" ? undefined : sourceSummary(row.spec)} mono hideSecondaryOnNarrow />
      ),
      sortValue: (row) => row.name,
    },
    { key: "kind", header: "Type", cell: (row) => kindLabel[row.kind], muted: true, hideOnNarrow: true, sortValue: (row) => row.kind },
    {
      key: "status",
      header: "Status",
      cell: (row) => {
        const status = resourceStatus(row)
        return <Status tone={status.tone} label={status.label} />
      },
    },
    { key: "deployed", header: "Updated", cell: (row) => formatRelative(row.status_at ?? row.updated_at), muted: true, align: "end", hideOnNarrow: true, sortValue: (row) => row.status_at ?? row.updated_at },
  ]

  return (
    <>
      <EnvironmentBand current={selected.name} environments={band} />
      <div className={styles.split}>
        <div className={styles.stack}>
          <Section
            id="resources"
            title={`Resources in ${selected.name}`}
            description={resources.data ? String(rows.length) : undefined}
            actions={
              canCreate && rows.length > 0 ? (
                <Link href={newResourceHref(project.id, selected, "database")} className="link muted">
                  New database
                </Link>
              ) : undefined
            }
          >
            {resources.error ? (
              <LoadError error={resources.error} onRetry={() => resources.reload()} what="resources" />
            ) : resources.data && rows.length === 0 ? (
              <EmptyState
                id="resources-empty"
                title={`Nothing in ${selected.name} yet`}
                action={canCreate ? { label: "New resource", onAction: () => router.push(newResourceHref(project.id, selected)) } : { label: "New resource", unavailableReason: "You can’t add resources to this environment." }}
              >
                Apps, databases, services and volumes live here.
              </EmptyState>
            ) : (
              <DataTable label={`Resources in ${selected.name}`} columns={columns} rows={rows} rowKey={(row) => row.id} rowHref={(row) => resourceHref(row.id)} loading={!resources.data} defaultSort={{ key: "name", direction: "ascending" }} />
            )}
          </Section>
          {removed.length > 0 ? (
            <Section id="deleted-resources" title="Recently deleted resources" description={String(removed.length)}>
              <DataTable
                label="Recently deleted resources"
                dense
                rows={removed}
                rowKey={(row) => row.id}
                columns={[
                  { key: "name", header: "Name", cell: (row) => <span translate="no">{row.name}</span> },
                  { key: "deleted", header: "Deleted", cell: (row) => formatRelative(row.deleted_at), muted: true, hideOnNarrow: true },
                  {
                    key: "restore",
                    header: "",
                    align: "end",
                    cell: (row) => (
                      <Button
                        size="sm"
                        onClick={async () => {
                          try {
                            await api.post(`/resources/${row.id}/restore`)
                            notify.success(`Restored ${row.name}`)
                            await invalidate(key)
                          } catch (caught) {
                            notify.error(`Couldn’t restore ${row.name}`, { description: errorMessage(caught) })
                          }
                        }}
                      >
                        Restore
                      </Button>
                    ),
                  },
                ]}
              />
            </Section>
          ) : null}
          {actions}
        </div>
        <ProjectActivity project={project} canRead={orgPerms.can("audit:read")} environments={environments} />
      </div>
    </>
  )
}

const verbs: Record<string, string> = {
  "deployment.deploy": "deployed",
  "deployment.redeploy": "redeployed",
  "deployment.rollback": "rolled back",
  "deployment.restart": "restarted",
  "deployment.stop": "stopped",
  "deployment.start": "started",
  "deployment.scale": "scaled",
  "deployment.cancel": "cancelled a deploy of",
  "resource.create": "created",
  "resource.update": "changed the settings of",
  "resource.delete": "deleted",
  "resource.restore": "restored",
  "resource.scale": "scaled",
  "resource.variable_groups": "changed the shared groups of",
  "variable.create": "added the variable",
  "variable.update": "changed the variable",
  "variable.delete": "deleted the variable",
  "variable.import": "imported variables into",
  "variable.reveal": "revealed the secret",
  "database.create": "created the database",
  "database.expose": "made public:",
  "database.unexpose": "made private:",
  "environment.create": "created the environment",
  "environment.update": "changed the environment",
  "environment.delete": "deleted the environment",
  "environment.restore": "restored the environment",
  "project.create": "created the project",
  "project.update": "changed the project",
  "cron_job.create": "added the scheduled job",
  "cron_job.update": "changed the scheduled job",
  "cron_job.delete": "deleted the scheduled job",
  "cron_job.run": "ran the scheduled job",
  "terminal.open": "opened a terminal in",
  "secret.read": "revealed the connection details of",
}

const tones: Record<string, Tone> = { "database.expose": "warning", "deployment.cancel": "warning", "resource.delete": "warning" }

const dayFormat = new Intl.DateTimeFormat("en-US", { weekday: "long", month: "short", day: "numeric" })
const timeFormat = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false })

function dayLabel(date: Date, now: number): string {
  const today = new Date(now)
  const start = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime()
  if (date.getTime() >= start) return "Today"
  if (date.getTime() >= start - 86_400_000) return "Yesterday"
  return dayFormat.format(date)
}

export function activityDays(events: readonly AuditEvent[], now: number, environments: readonly Environment[]): ActivityDay[] {
  const days: ActivityDay[] = []
  for (const event of events) {
    const at = new Date(event.occurred_at)
    const label = dayLabel(at, now)
    let day = days.at(-1)
    if (!day || day.label !== label) {
      day = { label, entries: [] }
      days.push(day)
    }
    const env = environments.find((item) => item.id === event.environment_id)
    const number = typeof event.metadata === "object" && event.metadata && "number" in event.metadata ? (event.metadata as { number?: number }).number : undefined
    const entry: ActivityEntry = {
      id: event.id,
      tone: tones[event.action],
      actor: event.actor.type === "system" ? "Kubeify" : event.actor.label.split("@")[0] || event.actor.label,
      action: (
        <>
          {verbs[event.action] ?? <span className="mono">{event.action}</span>} <b>{event.target.label}</b>
          {number ? ` (#${number})` : ""}
          {env && !event.action.startsWith("environment.") ? ` in ${env.name}` : ""}
        </>
      ),
      time: event.occurred_at,
      timeLabel: timeFormat.format(at),
      detail:
        event.target.type === "resource" && event.target.id && event.action.startsWith("deployment.") ? (
          <Link href={resourceHref(event.target.id, "deployments")} className="link">
            Deployments
          </Link>
        ) : undefined,
    }
    ;(day.entries as ActivityEntry[]).push(entry)
  }
  return days
}

function ProjectActivity({ project, canRead, environments }: { project: Project; canRead: boolean; environments: readonly Environment[] }) {
  const key = canRead ? apiKey(`/orgs/${project.org_id}/audit`, { project_id: project.id, limit: 40 }) : null
  const page = useApi<AuditPage>(key)
  usePolling(key, 30_000)
  const now = useNow(60_000)
  const days = useMemo(() => activityDays(page.data?.items ?? [], now || Date.parse(page.data?.items[0]?.occurred_at ?? "1970-01-01"), environments), [page.data, now, environments])
  return (
    <Section
      id="activity"
      title="Activity"
      actions={
        canRead ? (
          <Link href={"/settings/audit" as Route} className="link muted">
            Audit log
          </Link>
        ) : undefined
      }
    >
      {!canRead ? (
        <p className={styles.muted}>The activity feed is read from the audit log, which your role can’t see.</p>
      ) : page.error ? (
        <LoadError error={page.error} onRetry={() => page.reload()} what="activity" />
      ) : !page.data ? (
        <SkeletonLines lines={5} label="Loading activity…" />
      ) : days.length === 0 ? (
        <p className={styles.muted}>Nothing has happened here yet.</p>
      ) : (
        <ActivityFeed days={days} />
      )}
    </Section>
  )
}
