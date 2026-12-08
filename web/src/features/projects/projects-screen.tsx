"use client"

import { Plus } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { EmptyState } from "@/components/ui/empty-state"
import { SearchInput, Segmented } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { notify } from "@/components/ui/toast"
import { useServerAccess } from "@/features/servers/access"
import { addServerHref } from "@/features/servers/add-intent"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ItemList, Project, Server } from "@/lib/api/types"
import { apiKey, invalidate, useApi } from "@/lib/data"
import { formatDate, formatRelative, plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { NewProjectDialog } from "./new-project-dialog"

const columns: Column<Project>[] = [
  {
    key: "name",
    header: "Name",
    cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.description || row.slug} mono={!row.description} />,
    sortValue: (row) => row.name,
  },
  // No status column: the API has no per-project resource summary, and one request per environment of every
  // project isn't worth a list. The canvas shows each resource's state.
  { key: "created", header: "Created", cell: (row) => formatRelative(row.created_at), sortValue: (row) => row.created_at, align: "end", muted: true, hideOnNarrow: true },
]

export function ProjectsScreen() {
  const router = useRouter()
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
                notify.success(`Restored ${row.name}`)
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
          Apps run on your own servers, and none has joined yet.{" "}
          <Link className="link" href={addServerHref()}>
            Add a server
          </Link>{" "}
          first, or start a project now.
        </>
      ) : (
        "Apps run on your own servers, and none has joined yet. Ask an instance admin to add one."
      )
    ) : (
      "A project holds the environments, apps and databases for one product."
    )

  const newProject = canCreate ? (
    <Button variant="primary" onClick={() => setCreating(true)}>
      <Plus aria-hidden="true" />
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
          <EmptyState id="no-org" title="You’re not in an organization yet" action={{ label: "New project", unavailableReason: "Ask an admin to invite you to an organization." }} />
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
              : { label: "New project", unavailableReason: "Only org admins can create projects." }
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
              action={canCreate ? { label: "New project", onAction: () => setCreating(true) } : { label: "New project", unavailableReason: "Only org admins can create projects." }}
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
              rowHref={(row) => `/projects/${row.id}` as Route}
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
          onCreated={(project) => router.push(`/projects/${project.id}` as Route)}
        />
      ) : null}
    </>
  )
}
