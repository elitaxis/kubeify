"use client"

import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/tag"
import { EmptyState } from "@/components/ui/empty-state"
import { FieldRow, FormField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SettingsColumn } from "@/components/ui/settings-column"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { saveFailed, saved } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { environmentSettingsHref, projectPolicyHref } from "@/features/deploy-controls/model"
import { isPreviewEnvironment } from "@/features/github/previews"
import { projectNotificationsHref } from "@/features/notifications/model"
import { InviteDialog, MembershipTable } from "@/features/settings/members-screen"
import { LoadError } from "@/features/shared/load-error"
import { repeatsName } from "@/features/shared/short-name"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Environment, ItemList, Membership, Project, ProjectDetail, Resource, Role } from "@/lib/api/types"
import { apiKey, invalidate, useApi } from "@/lib/data"
import { formatDate, formatRelative, plural } from "@/lib/format"
import { usePermissions } from "@/lib/workspace"
import { NewEnvironmentDialog } from "./new-environment"
import styles from "@/features/shared/screens.module.css"

type EnvAction = { kind: "rename" | "delete"; env: Environment } | { kind: "create" } | null

// Everything about a project that isn't its resources: environments, policy, notifications, members, details.
// The project page itself is the canvas (features/canvas).
export function ProjectSettingsScreen({ projectId }: { projectId: string }) {
  const router = useRouter()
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
              ...(perms.can("settings:manage") ? [{ id: "controls", label: "Deploy controls…", onSelect: () => router.push(environmentSettingsHref(projectId, env.id)) }] : []),
              ...(perms.can("environment:update") && !isPreviewEnvironment(env)
                ? [{ id: "previews", label: "Pull request previews…", onSelect: () => router.push(environmentSettingsHref(projectId, env.id, "previews")) }]
                : []),
              ...(perms.can("environment:delete") ? [{ id: "delete", label: "Delete", danger: true, separated: true, onSelect: () => setAction({ kind: "delete", env }) }] : []),
            ]}
          />
        ),
      },
    ],
    [perms, router, projectId, showShortName],
  )

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "Project not found" : "Project settings"} trail={[{ label: "Projects", href: "/projects" }]} />
        {missing ? (
          <Notice tone="idle" title="This project doesn’t exist, or you don’t have access to it." action={<Link href="/projects" className="link">Go to Projects</Link>} />
        ) : (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="this project" />
        )}
      </>
    )
  }

  if (!project) {
    return (
      <>
        <PageHeader title="Project settings" trail={[{ label: "Projects", href: "/projects" }]} />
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
          { label: "Projects", href: "/projects" },
          { label: project.name, href: `/projects/${project.id}` as Route },
        ]}
        meta={
          <>
            <span>{plural(environments.length, "environment")}</span>
            <span className="hide-narrow">Created {formatDate(project.created_at)}</span>
          </>
        }
        description={project.description || undefined}
      />
      <SettingsColumn>
      <ProjectDetails key={project.updated_at} project={project} canUpdate={perms.can("project:update")} />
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
      <Section
        id="project-policy"
        title="Safety rules and limits"
        layout="aside"
        description="What every app in this project must follow, and how much it may use."
        actions={
          <Link href={projectPolicyHref(project.id)} className="link">
            {perms.can("settings:manage") ? "Edit rules and limits" : "View rules and limits"}
          </Link>
        }
      />
      <Section
        id="project-notifications"
        title="Notifications"
        layout="aside"
        description="Which of this project’s events go to the organization’s channels."
        actions={
          <Link href={projectNotificationsHref(project.id)} className="link">
            {perms.can("project:update") || perms.can("notification:manage") ? "Edit notifications" : "View notifications"}
          </Link>
        }
      />
      {perms.can("project:delete") ? <DeleteProject project={project} environmentCount={environments.length} onDeleted={() => router.push("/projects" as Route)} /> : null}
      </SettingsColumn>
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
  const [saving, setSaving] = useState(false)
  const [name, setName] = useState(project.name)
  const [slug, setSlug] = useState(project.slug)
  const [description, setDescription] = useState(project.description)
  const [errors, setErrors] = useState<Record<string, string>>({})

  const dirty = name !== project.name || slug !== project.slug || description !== project.description

  return (
    <Section id="project-details" title="Project details" description={canUpdate ? undefined : "Ask a project maintainer or an organization admin to change these."} layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setErrors({})
          setSaving(true)
          try {
            await api.patch(`/projects/${project.id}`, { name: name.trim(), slug: slug.trim(), description: description.trim() })
            saved()
            await invalidate(`/projects/${project.id}`, (key) => key.startsWith(`/orgs/${project.org_id}/projects`))
          } catch (caught) {
            const byField = fieldErrors(caught)
            setErrors(byField)
            if (Object.keys(byField).length === 0) saveFailed(errorMessage(caught))
          } finally {
            setSaving(false)
          }
        }}
      >
        <FieldRow>
          <FormField label="Name" width="md" error={errors.name} disabled={!canUpdate}>
            <TextInput name="name" required value={name} onValueChange={(value: string) => setName(value)} disabled={!canUpdate} />
          </FormField>
          <FormField label="Short name" width="md" description="Used in web addresses and commands. Changing it changes those addresses." error={errors.slug} disabled={!canUpdate}>
            <TextInput name="slug" mono spellCheck={false} autoCapitalize="off" required value={slug} onValueChange={(value: string) => setSlug(value)} disabled={!canUpdate} />
          </FormField>
        </FieldRow>
        <FormField label="Description" optional error={errors.description} disabled={!canUpdate}>
          <TextInput name="description" value={description} onValueChange={(value: string) => setDescription(value)} disabled={!canUpdate} />
        </FormField>
        <SaveBar canEdit={canUpdate} dirty={dirty} pending={saving} />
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
          description="You can restore it during the recovery period (7 days by default). After that it’s removed for good."
          consequences={[
            `The project and its ${plural(environmentCount, "environment")} disappear from Projects right away.`,
            "Members with access only to this project lose it.",
          ]}
          onConfirm={async () => {
            await api.delete(`/projects/${project.id}`, { confirm: project.slug })
            notify.success(`Deleted ${project.name}`, {
              action: {
                label: "Undo",
                onAction: async () => {
                  try {
                    await api.post(`/projects/${project.id}/restore`)
                    await invalidate((key) => key.startsWith(`/orgs/${project.org_id}/projects`))
                    announce(`Restored ${project.name}`)
                  } catch (caught) {
                    notify.error(`Couldn’t restore ${project.name}`, { description: errorMessage(caught) })
                  }
                },
              },
            })
            await invalidate((key) => key.startsWith(`/orgs/${project.org_id}/projects`))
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
  const [name, setName] = useState(action?.kind === "rename" ? action.env.name : "")
  const [slug, setSlug] = useState(action?.kind === "rename" ? action.env.slug : "")
  const [errors, setErrors] = useState<Record<string, string>>({})

  const handle = async (request: () => Promise<unknown>, success: string) => {
    setErrors({})
    try {
      await request()
      announce(success)
      await onChanged()
    } catch (caught) {
      const byField = fieldErrors(caught)
      if (caught instanceof ApiError && caught.code === "already_exists") byField.slug ??= "An environment with this short name already exists in this project."
      setErrors(byField)
      if (Object.keys(byField).length > 0) return false
      throw caught
    }
  }

  return (
    <>
      <NewEnvironmentDialog projectId={projectId} open={action?.kind === "create"} onOpenChange={(open) => (open ? undefined : onClose())} onCreated={onChanged} />
      <TaskDialog
        open={action?.kind === "rename"}
        onOpenChange={(open) => (open ? undefined : onClose())}
        title={action?.kind === "rename" ? `Rename ${action.env.name}` : "Rename environment"}
        submitLabel="Save"
        onSubmit={() =>
          action?.kind === "rename" ? handle(() => api.patch(`/environments/${action.env.id}`, { name: name.trim(), slug: slug.trim() }), "Environment renamed") : undefined
        }
      >
        <FormField label="Name" error={errors.name}>
          <TextInput name="environment-name" required value={name} onValueChange={(value: string) => setName(value)} autoFocus />
        </FormField>
        <FormField label="Short name" error={errors.slug}>
          <TextInput name="environment-slug" mono spellCheck={false} autoCapitalize="off" required value={slug} onValueChange={(value: string) => setSlug(value)} />
        </FormField>
      </TaskDialog>
      {action?.kind === "delete" ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : onClose())}
          resourceName={action.env.slug}
          resourceKind="environment"
          actionLabel="Delete environment"
          description="You can restore it during the recovery period (7 days by default). After that it’s removed for good."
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
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    await api.post(`/resources/${row.id}/restore`)
                    announce(`Restored ${row.name}`)
                    await invalidate(`/environments/${environment.id}/resources`)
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
  )
}
