import { useNavigate } from "@tanstack/react-router"
import { useEffect, useMemo, useState } from "react"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { EmptyState } from "@/components/ui/empty-state"
import { SearchInput, Segmented } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { useServerAccess } from "@/features/servers/access"
import { addServerLink } from "@/features/servers/add-intent"
import { LoadError } from "@/features/shared/load-error"
import { repeatsName } from "@/features/shared/short-name"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ItemList, Project, Server } from "@/lib/api/types"
import { apiKey, invalidate, useApi } from "@/lib/data"
import { formatDate, formatRelative, plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import { NewProjectDialog } from "./new-project-dialog"

type ProjectSummary = NonNullable<Project["summary"]>

interface ProjectStatus {
  tone: Tone
  label: string
  // Worst first, for sorting: failing, degraded, deploying, then the rest.
  rank: number
}

// One sentence for a project, from the API's summary of the resources you can read: the worst state leads, and it
// names where it is when that's one place ("1 partly working in production", "Deploying web to staging").
export function projectStatus(summary: ProjectSummary | null | undefined): ProjectStatus | null {
  if (!summary) return null
  const { attention } = summary
  const workloads = summary.running + summary.degraded + summary.failed + summary.deploying + summary.stopped + summary.not_deployed + summary.unknown
  if (summary.resources === 0) return { tone: "idle", label: "No apps yet", rank: 0 }
  if (workloads === 0) return { tone: "idle", label: "No apps or databases", rank: 0 }
  const where = (count: number, state: string) => (count === 1 && attention?.state === state ? ` in ${attention.environment_name}` : "")
  if (summary.failed) return { tone: "danger", label: `${summary.failed} failing${where(summary.failed, "failed")}`, rank: 4 }
  if (summary.degraded) return { tone: "warning", label: `${summary.degraded} partly working${where(summary.degraded, "degraded")}`, rank: 3 }
  if (summary.deploying) {
    const label =
      summary.deploying === 1 && attention?.state === "deploying"
        ? `Deploying ${attention.resource_name} to ${attention.environment_name}`
        : `Deploying ${plural(summary.deploying, "resource")}`
    return { tone: "progress", label, rank: 2 }
  }
  if (summary.running === workloads) return { tone: "success", label: "All running", rank: 1 }
  if (summary.not_deployed === workloads) return { tone: "idle", label: "Not deployed yet", rank: 0 }
  if (summary.stopped === workloads) return { tone: "idle", label: "Stopped", rank: 0 }
  if (summary.running === 0 && summary.unknown > 0) return { tone: "pending", label: "Waiting for status", rank: 0 }
  return { tone: "idle", label: `${summary.running} of ${workloads} running`, rank: 0 }
}

const columns: Column<Project>[] = [
  {
    key: "name",
    header: "Name",
    cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.description || (repeatsName(row.name, row.slug) ? undefined : row.slug)} mono={!row.description} />,
    sortValue: (row) => row.name,
  },
  {
    key: "status",
    header: "Status",
    cell: (row) => {
      const status = projectStatus(row.summary)
      return status ? <Status tone={status.tone} label={status.label} /> : null
    },
    sortValue: (row) => projectStatus(row.summary)?.rank ?? -1,
  },
  {
    key: "deployed",
    header: "Last deploy",
    cell: (row) => (row.summary?.last_deployed_at ? formatRelative(row.summary.last_deployed_at) : null),
    sortValue: (row) => row.summary?.last_deployed_at ?? "",
    muted: true,
    hideOnNarrow: true,
  },
  { key: "created", header: "Created", cell: (row) => formatRelative(row.created_at), sortValue: (row) => row.created_at, align: "end", muted: true, hideOnNarrow: true },
]

export function ProjectsScreen() {
  const navigate = useNavigate()
  const { org, orgsLoading, orgsError, permissions, projects, projectsLoading, projectsError } = useWorkspace()
  const [query, setQuery] = useState("")
  const [view, setView] = useState<"active" | "deleted">("active")
  const [creating, setCreating] = useState(false)
  const canCreate = permissions.can("project:create")
  const canRestore = permissions.can("project:delete")
  const loading = orgsLoading || projectsLoading
  // With no active projects, the recently deleted ones decide whether there's anything to switch to.
  const needDeleted = view === "deleted" || (canRestore && !loading && projects.length === 0)
  const deleted = useApi<ItemList<Project>>(org && needDeleted ? apiKey(`/orgs/${org.id}/projects`, { deleted: true }) : null)
  const deletedCount = (deleted.data?.items ?? []).filter((item) => item.deleted_at).length
  const orgId = org?.id

  // The list carries each project's status: fetch it fresh on arrival (the workspace may hold an older copy), then
  // every 30 seconds while the tab is visible.
  useEffect(() => {
    if (!orgId) return
    const refresh = () => void invalidate(`/orgs/${orgId}/projects`)
    refresh()
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") refresh()
    }, 30_000)
    return () => window.clearInterval(timer)
  }, [orgId])

  const rows = useMemo(() => {
    const source = view === "deleted" ? (deleted.data?.items ?? []).filter((item) => item.deleted_at) : projects
    const needle = query.trim().toLowerCase()
    return needle ? source.filter((project) => `${project.name} ${project.slug} ${project.description}`.toLowerCase().includes(needle)) : source
  }, [projects, deleted.data, view, query])

  const deletedColumns = useMemo<Column<Project>[]>(
    () => [
      columns[0]!,
      { key: "deleted", header: "Deleted", cell: (row) => formatRelative(row.deleted_at), sortValue: (row) => row.deleted_at ?? "", muted: true, hideOnNarrow: true },
      { key: "purge", header: "Removed for good", cell: (row) => formatDate(row.purge_after), muted: true },
      {
        key: "restore",
        header: "",
        align: "end",
        cell: (row) => (
          <Button
            size="sm"
            onClick={async () => {
              try {
                await api.post(`/projects/${row.id}/restore`)
                announce(`Restored ${row.name}`)
                await invalidate(`/orgs/${row.org_id}/projects`)
              } catch (caught) {
                notify.error(`Couldn’t restore ${row.name}`, { description: errorMessage(caught) })
              }
            }}
          >
            Restore
          </Button>
        ),
      },
    ],
    [],
  )

  // Nothing deploys before a server joins, so with none in the pool the empty list says so first.
  const servers = useApi<Server[]>(org ? "/servers" : null)
  const serverAccess = useServerAccess()
  const emptyBody =
    servers.data?.length === 0 ? (
      serverAccess.canManage ? (
        <>
          Apps need a server to run on, and none has been added.{" "}
          <Link className="link" {...addServerLink()}>
            Add a server
          </Link>{" "}
          first, or start a project now.
        </>
      ) : (
        "Apps need a server to run on, and none has been added. Ask a Kubeify admin to add one."
      )
    ) : (
      "A project groups the apps and databases that belong together."
    )

  const newProject = canCreate ? (
    <Button variant="primary" onClick={() => setCreating(true)}>
      New project
    </Button>
  ) : null

  if (!orgsLoading && !org) {
    return (
      <>
        <PageHeader title="Projects" />
        {orgsError ? (
          <LoadError error={orgsError} onRetry={() => invalidate("/orgs")} what="your organizations" />
        ) : (
          <EmptyState id="no-org" title="You’re not in an organization yet" action={{ label: "New project", unavailableReason: "Ask a Kubeify admin to invite you to an organization." }} />
        )}
      </>
    )
  }

  const showEmpty = !loading && !projectsError && projects.length === 0 && view === "active"
  // Filter and Active / Recently deleted only once there's a project to filter or one to bring back.
  const toolbar = projects.length > 0 || deletedCount > 0 || view === "deleted"

  return (
    <>
      <PageHeader
        title="Projects"
        meta={!loading && projects.length > 0 ? <span>{plural(projects.length, "project")}</span> : undefined}
        actions={showEmpty ? undefined : newProject}
      />
      {projectsError ? (
        <LoadError error={projectsError} onRetry={() => invalidate(`/orgs/${org?.id}/projects`)} what="projects" />
      ) : showEmpty && !toolbar ? (
        <EmptyState
          id="projects-empty"
          title="No projects yet"
          action={
            canCreate
              ? { label: "New project", onAction: () => setCreating(true) }
              : { label: "New project", unavailableReason: "Only organization admins can create projects." }
          }
        >
          {emptyBody}
        </EmptyState>
      ) : (
        <div>
          <div className={styles.toolbar}>
            {showEmpty ? null : (
              <SearchInput className={styles.filter} aria-label="Filter projects" placeholder="Filter projects" value={query} onValueChange={(value: string) => setQuery(value)} name="filter" />
            )}
            {canRestore ? (
              <Segmented
                aria-label="Show"
                value={view}
                onValueChange={(value) => setView(value === "deleted" ? "deleted" : "active")}
                options={[
                  { value: "active", label: "Active" },
                  { value: "deleted", label: "Recently deleted" },
                ]}
              />
            ) : null}
          </div>
          {showEmpty ? (
            <EmptyState
              id="projects-empty"
              title="No projects yet"
              action={canCreate ? { label: "New project", onAction: () => setCreating(true) } : { label: "New project", unavailableReason: "Only organization admins can create projects." }}
            >
              {emptyBody}
            </EmptyState>
          ) : view === "deleted" ? (
            deleted.error ? (
              <LoadError error={deleted.error} onRetry={() => deleted.reload()} what="deleted projects" />
            ) : (
              <DataTable
                label="Recently deleted projects"
                columns={deletedColumns}
                rows={rows}
                rowKey={(row) => row.id}
                loading={deleted.loading && !deleted.data}
                empty={query ? "No deleted projects match this filter." : "Nothing deleted recently."}
              />
            )
          ) : (
            <DataTable
              label="Projects"
              columns={columns}
              rows={rows}
              rowKey={(row) => row.id}
              loading={loading}
              rowLink={(row) => linkTo({ to: "/projects/$projectId", params: { projectId: row.id } })}
              defaultSort={{ key: "name", direction: "ascending" }}
              empty="No projects match this filter."
            />
          )}
        </div>
      )}
      {org ? (
        <NewProjectDialog
          orgId={org.id}
          open={creating}
          onOpenChange={setCreating}
          onCreated={(project) => navigate({ to: "/projects/$projectId", params: { projectId: project.id } })}
        />
      ) : null}
    </>
  )
}
