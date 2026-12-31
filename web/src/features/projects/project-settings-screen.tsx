import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { saveForm, submitDialog, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Link } from "@/components/ui/link"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/tag"
import { EmptyState } from "@/components/ui/empty-state"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { environmentSettingsLink, projectPolicyLink } from "@/features/deploy-controls/model"
import { isPreviewEnvironment } from "@/features/github/previews"
import { projectNotificationsLink } from "@/features/notifications/model"
import { InviteDialog, MembershipTable } from "@/features/settings/members-screen"
import { LoadError } from "@/features/shared/load-error"
import { repeatsName } from "@/features/shared/short-name"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Environment, ItemList, Membership, Project, ProjectDetail, Resource, Role } from "@/lib/api/types"
import { apiKey, invalidate, removeCached, useApi } from "@/lib/data"
import { formatDate, formatRelative, plural } from "@/lib/format"
import { usePermissions } from "@/lib/workspace"
import { restoreResource } from "@/features/resources/restore"
import { linkTo } from "@/lib/links"
import { ProjectAccess } from "./project-access"
import { environmentErrors, NewEnvironmentDialog } from "./new-environment"
import { projectErrors } from "./new-project-dialog"
import styles from "@/features/shared/screens.module.css"

type EnvAction = { kind: "rename" | "delete"; env: Environment } | { kind: "create" } | null

// Everything about a project that isn't its resources: environments, policy, notifications, members, details.
// The project page itself is the canvas (features/canvas).
export function ProjectSettingsScreen({ projectId }: { projectId: string }) {
  const navigate = useNavigate()
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const perms = usePermissions({ orgId: project?.org_id, projectId })
  const deletedEnvs = useApi<ItemList<Environment>>(
    project && perms.can("environment:delete") ? apiKey(`/projects/${projectId}/environments`, { deleted: true }) : null,
  )
  const [action, setAction] = useState<EnvAction>(null)

  const refresh = () => invalidate(`/projects/${projectId}`, (key) => key.startsWith(`/orgs/${project?.org_id}/projects`))

  const environments = detail.data?.environments ?? []
  const recentlyDeleted = (deletedEnvs.data?.items ?? []).filter((env) => env.deleted_at)

  // A short name column only earns its place when some environment's differs from its name.
  const showShortName = environments.some((env) => !repeatsName(env.name, env.slug))
  const columns = useMemo<Column<Environment>[]>(
    () => [
      {
        key: "name",
        header: "Name",
        cell: (env) => (
          <span className={styles.inlineName}>
            <span translate="no">{env.name}</span>
            {env.protected ? (
              <Tag>Protected</Tag>
            ) : null}
          </span>
        ),
        sortValue: (env) => env.name,
      },
      ...(showShortName ? [{ key: "slug", header: "Short name", cell: (env: Environment) => (repeatsName(env.name, env.slug) ? "" : env.slug), mono: true, muted: true, hideOnNarrow: true }] : []),
      { key: "created", header: "Created", cell: (env) => formatRelative(env.created_at), align: "end", muted: true, hideOnNarrow: true, sortValue: (env) => env.created_at },
      {
        key: "actions",
        header: "",
        align: "end",
        width: "3rem",
        cell: (env) => (
          <ActionMenu
            label={`Actions for ${env.name}`}
            items={[
              ...(perms.can("environment:update") ? [{ id: "rename", label: "Rename", onSelect: () => setAction({ kind: "rename", env }) }] : []),
              ...(perms.can("settings:manage") ? [{ id: "controls", label: "Deploy controls…", onSelect: () => navigate(environmentSettingsLink(projectId, env.id)) }] : []),
              ...(perms.can("environment:update") && !isPreviewEnvironment(env)
                ? [{ id: "previews", label: "Pull request previews…", onSelect: () => navigate(environmentSettingsLink(projectId, env.id, "previews")) }]
                : []),
              ...(perms.can("environment:delete") ? [{ id: "delete", label: "Delete", danger: true, separated: true, onSelect: () => setAction({ kind: "delete", env }) }] : []),
            ]}
          />
        ),
      },
    ],
    [perms, navigate, projectId, showShortName],
  )

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "Project not found" : "Project settings"} trail={[{ label: "Projects", link: linkTo({ to: "/projects" }) }]} />
        {missing ? (
          <Notice tone="idle" title="This project doesn’t exist, or you don’t have access to it." action={<Link to="/projects" className="link">Go to Projects</Link>} />
        ) : (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="this project" />
        )}
      </>
    )
  }

  if (!project) {
    return (
      <>
        <PageHeader title="Project settings" trail={[{ label: "Projects", link: linkTo({ to: "/projects" }) }]} />
        <SkeletonLines lines={5} label="Loading project…" />
      </>
    )
  }

  const canCreateEnv = perms.can("environment:create")
  const longLived = environments.filter((env) => !isPreviewEnvironment(env))
  const previews = environments.filter(isPreviewEnvironment)

  return (
    <>
      <PageHeader
        title="Project settings"
        crumb="Settings"
        trail={[
          { label: "Projects", link: linkTo({ to: "/projects" }) },
          { label: project.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }) },
        ]}
        meta={
          <>
            <span>{plural(environments.length, "environment")}</span>
            <span className="hide-narrow">Created {formatDate(project.created_at)}</span>
          </>
        }
      />
      <div>
        <KeepDraft version={project.updated_at}><ProjectDetails project={project} canUpdate={perms.can("project:update")} /></KeepDraft>
        {perms.can("project:delete") ? <DeleteProject project={project} environmentCount={environments.length} onDeleted={() => navigate({ to: "/projects" })} /> : null}
      </div>
      <Section
        id="environments"
        title="Environments"
        actions={
          canCreateEnv && environments.length > 0 ? (
            <Button size="sm" onClick={() => setAction({ kind: "create" })}>
              New environment
            </Button>
          ) : undefined
        }
      >
        {environments.length === 0 ? (
          <EmptyState
            id="environments-empty"
            label="No environments yet"
            action={canCreateEnv ? { label: "New environment", onAction: () => setAction({ kind: "create" }) } : { label: "New environment", unavailableReason: "You can’t add environments to this project." }}
          >
            Environments like production and staging keep the apps and settings of each stage separate.
          </EmptyState>
        ) : (
          <DataTable label="Environments" columns={columns} rows={longLived} rowKey={(env) => env.id} defaultSort={{ key: "created", direction: "ascending" }} />
        )}
      </Section>
      {previews.length > 0 ? (
        <Section id="preview-environments" title="Previews">
          <DataTable label="Preview environments" columns={columns} rows={previews} rowKey={(env) => env.id} dense defaultSort={{ key: "created", direction: "descending" }} />
        </Section>
      ) : null}
      <ProjectAccess project={project} environments={environments} canUpdate={perms.can("project:update") && perms.can("domain:manage")} />
      <Section
        id="project-policy"
        title="Safety rules and limits"
        layout="aside"
        description="What every app in this project must follow, and how much it may use."
      >
        <div>
          <Link {...projectPolicyLink(project.id)} className="link">
            {perms.can("settings:manage") ? "Edit rules and limits" : "View rules and limits"}
          </Link>
        </div>
      </Section>
      <Section id="project-notifications" title="Notifications" layout="aside" description="Which of this project’s events go to the organization’s channels.">
        <div>
          <Link {...projectNotificationsLink(project.id)} className="link">
            {perms.can("project:update") || perms.can("notification:manage") ? "Edit notifications" : "View notifications"}
          </Link>
        </div>
      </Section>
      {recentlyDeleted.length > 0 ? (
        <Section id="deleted-environments" title="Recently deleted">
          <DataTable
            label="Recently deleted environments"
            dense
            rows={recentlyDeleted}
            rowKey={(env) => env.id}
            columns={[
              { key: "name", header: "Name", cell: (env) => <span translate="no">{env.name}</span> },
              { key: "deleted", header: "Deleted", cell: (env) => formatRelative(env.deleted_at), muted: true, hideOnNarrow: true },
              { key: "purge", header: "Removed for good", cell: (env) => formatDate(env.purge_after), muted: true },
              {
                key: "restore",
                header: "",
                align: "end",
                cell: (env) => (
                  <Button
                    size="sm"
                    onClick={async () => {
                      try {
                        await api.post(`/environments/${env.id}/restore`)
                        announce(`Restored ${env.name}`)
                        await Promise.all([refresh(), deletedEnvs.reload()])
                      } catch (caught) {
                        notify.error(`Couldn’t restore ${env.name}`, { description: errorMessage(caught) })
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
      <DeletedResources project={project} environments={environments} />
      <ProjectMembers project={project} />
      <EnvironmentDialogs
        key={action ? (action.kind === "create" ? "create" : `${action.kind}-${action.env.id}`) : "none"}
        projectId={projectId}
        action={action}
        onClose={() => setAction(null)}
        onChanged={async () => {
          await Promise.all([refresh(), deletedEnvs.data ? deletedEnvs.reload() : undefined])
        }}
      />
    </>
  )
}

// Roles given on this project or one of its environments. Organization-wide roles live in Settings → Members,
// which project-scoped admins can't open, so this is where they manage their people.
function ProjectMembers({ project }: { project: Project }) {
  const perms = usePermissions({ orgId: project.org_id, projectId: project.id })
  const orgPerms = usePermissions({ orgId: project.org_id })
  const members = useApi<ItemList<Membership>>(`/orgs/${project.org_id}/members`)
  const roles = useApi<ItemList<Role>>(`/orgs/${project.org_id}/roles`)
  const [inviting, setInviting] = useState(false)
  const rows = useMemo(
    () => members.data?.items.filter((item) => item.scope.type !== "org" && item.scope.project_id === project.id),
    [members.data, project.id],
  )
  const canManage = perms.can("member:manage")
  if (!perms.can("member:read") && !rows?.length) return null

  return (
    <Section
      id="project-members"
      title="Members"
      actions={
        canManage ? (
          <Button size="sm" onClick={() => setInviting(true)}>
            Invite to project
          </Button>
        ) : undefined
      }
    >
      {members.error ? (
        <LoadError error={members.error} onRetry={() => members.reload()} what="members" />
      ) : (
        <MembershipTable
          label="Project members"
          orgId={project.org_id}
          memberships={rows}
          roles={roles.data?.items ?? []}
          empty="Nobody has a role on just this project. Organization-wide roles apply here too."
        />
      )}
      {canManage ? (
        <InviteDialog
          orgId={project.org_id}
          roles={roles.data?.items ?? []}
          canGrantOwner={orgPerms.can("owner:manage")}
          open={inviting}
          onOpenChange={setInviting}
          onCreated={() => undefined}
          project={{ id: project.id, name: project.name }}
        />
      ) : null}
    </Section>
  )
}

function ProjectDetails({ project, canUpdate }: { project: Project; canUpdate: boolean }) {
  const form = useAppForm({
    defaultValues: { name: project.name, slug: project.slug, description: project.description },
    onSubmit: async ({ value }) => {
      await api.patch(`/projects/${project.id}`, { name: value.name.trim(), slug: value.slug.trim(), description: value.description.trim() })
      await invalidate((key) => key === `/projects/${project.id}`, `/orgs/${project.org_id}/projects`)
    },
  })
  const { name, slug, description } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)

  const dirty = name !== project.name || slug !== project.slug || description !== project.description

  return (
    <Section id="project-details" title="Project details" description={canUpdate ? undefined : "Ask a project maintainer or an organization admin to change these."} layout="aside">
      <form className={styles.form} onSubmit={saveForm(form, { errorsFor: projectErrors })}>
        <form.AppField name="name">{(field) => <field.Text label="Name" name="name" required disabled={!canUpdate} />}</form.AppField>
        <form.AppField name="slug">
          {(field) => (
            <field.Text
              label="Short name"
              description="Used in web addresses and commands. Changing it changes those addresses."
              name="slug"
              mono
              spellCheck={false}
              autoCapitalize="off"
              required
              disabled={!canUpdate}
            />
          )}
        </form.AppField>
        <form.AppField name="description">{(field) => <field.Text label="Description" name="description" disabled={!canUpdate} />}</form.AppField>
        <SaveBar canEdit={canUpdate} dirty={dirty} pending={saving} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

function DeleteProject({ project, environmentCount, onDeleted }: { project: Project; environmentCount: number; onDeleted: () => void }) {
  return (
    <Section id="delete-project" title="Delete project" description="You can restore it from Projects until it’s removed for good." layout="aside">
      <div>
        <DestructiveConfirm
          resourceName={project.slug}
          resourceKind="project"
          actionLabel="Delete project"
          title={<>Delete project <span translate="no">{project.name}</span>?</>}
          confirmLabel="Type the project’s short name to confirm"
          description="You can restore it during the recovery period. After that it’s removed for good."
          consequences={[
            `The project and its ${plural(environmentCount, "environment")} disappear from Projects right away.`,
            "Members with access only to this project lose it.",
          ]}
          onConfirm={async () => {
            await api.delete(`/projects/${project.id}`, { confirm: project.slug })
            // Back must load the project again instead of showing the deleted project's settings or canvas.
            removeCached(`/projects/${project.id}`)
            notify.success(`Deleted ${project.name}`, {
              action: {
                label: "Undo",
                onAction: async () => {
                  try {
                    await api.post(`/projects/${project.id}/restore`)
                    await invalidate(`/projects/${project.id}`, `/orgs/${project.org_id}/projects`)
                    // Said where Undo was: the person may have gone to another page since.
                    notify.success(`Restored ${project.name}`)
                  } catch (caught) {
                    notify.error(`Couldn’t restore ${project.name}`, { description: errorMessage(caught) })
                  }
                },
              },
            })
            await invalidate(`/orgs/${project.org_id}/projects`)
            onDeleted()
          }}
        />
      </div>
    </Section>
  )
}

function EnvironmentDialogs({
  projectId,
  action,
  onClose,
  onChanged,
}: {
  projectId: string
  action: EnvAction
  onClose: () => void
  onChanged: () => Promise<void>
}) {
  const form = useAppForm({
    defaultValues: action?.kind === "rename" ? { name: action.env.name, slug: action.env.slug } : { name: "", slug: "" },
    onSubmit: async ({ value }) => {
      if (action?.kind !== "rename") return
      await api.patch(`/environments/${action.env.id}`, { name: value.name.trim(), slug: value.slug.trim() })
      announce("Environment renamed")
      await onChanged()
    },
  })

  return (
    <>
      <NewEnvironmentDialog projectId={projectId} open={action?.kind === "create"} onOpenChange={(open) => (open ? undefined : onClose())} onCreated={onChanged} />
      <TaskDialog
        open={action?.kind === "rename"}
        onOpenChange={(open) => (open ? undefined : onClose())}
        title={action?.kind === "rename" ? `Rename ${action.env.name}` : "Rename environment"}
        submitLabel="Save"
        onSubmit={() => submitDialog(form, { errorsFor: environmentErrors })}
      >
        <form.AppField name="name">{(field) => <field.Text label="Name" name="environment-name" required autoFocus />}</form.AppField>
        <form.AppField name="slug">
          {(field) => <field.Text label="Short name" name="environment-slug" mono spellCheck={false} autoCapitalize="off" required />}
        </form.AppField>
      </TaskDialog>
      {action?.kind === "delete" ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : onClose())}
          resourceName={action.env.slug}
          resourceKind="environment"
          actionLabel="Delete environment"
          description="You can restore it during the recovery period. After that it’s removed for good."
          consequences={["The environment disappears from this project right away.", "Members with access only to this environment lose it."]}
          onConfirm={async () => {
            await api.delete(`/environments/${action.env.id}`, { confirm: action.env.slug })
            announce(`Deleted ${action.env.name}`)
            await onChanged()
          }}
        />
      ) : null}
    </>
  )
}

// Resources deleted in any environment, restorable until they're removed for good.
// Each environment asks for its own permission: someone may hold resource:delete in staging only.
function DeletedResources({ project, environments }: { project: Project; environments: readonly Environment[] }) {
  if (environments.length === 0) return null
  return (
    <>
      {environments.map((env) => (
        <DeletedInEnvironment key={env.id} project={project} environment={env} />
      ))}
    </>
  )
}

function DeletedInEnvironment({ project, environment }: { project: Project; environment: Environment }) {
  const perms = usePermissions({ orgId: project.org_id, projectId: project.id, environmentId: environment.id })
  const key = perms.can("resource:delete") ? apiKey(`/environments/${environment.id}/resources`, { deleted: true }) : null
  const deleted = useApi<ItemList<Resource>>(key)
  const removed = (deleted.data?.items ?? []).filter((item) => item.deleted_at)
  if (removed.length === 0) return null
  return (
    <Section id={`deleted-resources-${environment.slug}`} title={`Recently deleted in ${environment.name}`}>
      <DataTable
        label={`Recently deleted resources in ${environment.name}`}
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
              <Button size="sm" onClick={() => void restoreResource(row)}>
                Restore
              </Button>
            ),
          },
        ]}
      />
    </Section>
  )
}
