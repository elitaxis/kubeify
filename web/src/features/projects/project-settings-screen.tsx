"use client"

import { Lock, Plus, UserPlus } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/environment-band"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { environmentSettingsHref, projectPolicyHref } from "@/features/deploy-controls/model"
import { isPreviewEnvironment } from "@/features/github/previews"
import { projectNotificationsHref } from "@/features/notifications/model"
import { InviteDialog, MembershipTable } from "@/features/settings/members-screen"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Environment, ItemList, Membership, Project, ProjectDetail, Resource, Role } from "@/lib/api/types"
import { apiKey, invalidate, useApi } from "@/lib/data"
import { formatDate, formatRelative, plural, slugify } from "@/lib/format"
import { usePermissions } from "@/lib/workspace"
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

  const columns = useMemo<Column<Environment>[]>(
    () => [
      {
        key: "name",
        header: "Name",
        cell: (env) => (
          <span className={styles.inlineName}>
            <span translate="no">{env.name}</span>
            {env.protected ? (
              <>
                <Lock aria-hidden="true" className={styles.lock} />
                <Tag>Protected</Tag>
              </>
            ) : null}
          </span>
        ),
        sortValue: (env) => env.name,
      },
      { key: "slug", header: "Slug", cell: (env) => env.slug, mono: true, muted: true, hideOnNarrow: true },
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
    [perms, router, projectId],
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
            <span className="mono">{project.slug}</span>
            <span className="hide-narrow">Created {formatDate(project.created_at)}</span>
          </>
        }
        description={project.description || undefined}
      />
      <Section
        id="environments"
        title="Environments"
        description={environments.length ? String(environments.length) : undefined}
        actions={
          canCreateEnv && environments.length > 0 ? (
            <Button size="sm" onClick={() => setAction({ kind: "create" })}>
              <Plus aria-hidden="true" />
              New environment
            </Button>
          ) : undefined
        }
      >
        {environments.length === 0 ? (
          <EmptyState
            id="environments-empty"
            title="No environments yet"
            action={canCreateEnv ? { label: "New environment", onAction: () => setAction({ kind: "create" }) } : { label: "New environment", unavailableReason: "You can’t add environments to this project." }}
          >
            Environments like production and staging keep each stage’s apps and settings apart.
          </EmptyState>
        ) : (
          <DataTable label="Environments" columns={columns} rows={longLived} rowKey={(env) => env.id} defaultSort={{ key: "created", direction: "ascending" }} />
        )}
      </Section>
      {previews.length > 0 ? (
        <Section id="preview-environments" title="Previews" description={String(previews.length)}>
          <DataTable label="Preview environments" columns={columns} rows={previews} rowKey={(env) => env.id} dense defaultSort={{ key: "created", direction: "descending" }} />
        </Section>
      ) : null}
      <Section
        id="project-policy"
        title="Runtime policy and quota"
        layout="aside"
        description="Rules every workload must follow and limits on what this project may use."
      >
        <div>
          <Link href={projectPolicyHref(project.id)} className="link">
            {perms.can("settings:manage") ? "Edit runtime policy and quota" : "View runtime policy and quota"}
          </Link>
        </div>
      </Section>
      <Section id="project-notifications" title="Notifications" layout="aside" description="Which of this project’s events reach the organization’s channels.">
        <div>
          <Link href={projectNotificationsHref(project.id)} className="link">
            {perms.can("project:update") || perms.can("notification:manage") ? "Edit notifications" : "View notifications"}
          </Link>
        </div>
      </Section>
      {recentlyDeleted.length > 0 ? (
        <Section id="deleted-environments" title="Recently deleted" description={String(recentlyDeleted.length)}>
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
                        notify.success(`Restored ${env.name}`)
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
      <ProjectSettings
        key={project.updated_at}
        project={project}
        canUpdate={perms.can("project:update")}
        canDelete={perms.can("project:delete")}
        environmentCount={environments.length}
        onDeleted={() => router.push("/projects" as Route)}
      />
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
      description={rows?.length ? String(rows.length) : undefined}
      actions={
        canManage ? (
          <Button size="sm" onClick={() => setInviting(true)}>
            <UserPlus aria-hidden="true" />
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

function ProjectSettings({
  project,
  canUpdate,
  canDelete,
  environmentCount,
  onDeleted,
}: {
  project: Project
  canUpdate: boolean
  canDelete: boolean
  environmentCount: number
  onDeleted: () => void
}) {
  const [name, setName] = useState(project.name)
  const [slug, setSlug] = useState(project.slug)
  const [description, setDescription] = useState(project.description)
  const [errors, setErrors] = useState<Record<string, string>>({})

  const dirty = name !== project.name || slug !== project.slug || description !== project.description

  return (
    <div>
      <Section id="project-details" title="Project details" description={canUpdate ? "Name, slug and description." : "Only maintainers and admins can change these."} layout="aside">
        <form
          className={styles.form}
          onSubmit={async (event) => {
            event.preventDefault()
            setErrors({})
            try {
              await api.patch(`/projects/${project.id}`, { name: name.trim(), slug: slug.trim(), description: description.trim() })
              notify.success("Project saved")
              await invalidate(`/projects/${project.id}`, (key) => key.startsWith(`/orgs/${project.org_id}/projects`))
            } catch (caught) {
              const byField = fieldErrors(caught)
              setErrors(byField)
              if (Object.keys(byField).length === 0) notify.error("Couldn’t save the project", { description: errorMessage(caught) })
            }
          }}
        >
          <FormField label="Name" error={errors.name} disabled={!canUpdate}>
            <TextInput name="name" required value={name} onValueChange={(value: string) => setName(value)} disabled={!canUpdate} />
          </FormField>
          <FormField label="Slug" description="Changing it changes URLs and API paths that use it." error={errors.slug} disabled={!canUpdate}>
            <TextInput name="slug" mono spellCheck={false} autoCapitalize="off" required value={slug} onValueChange={(value: string) => setSlug(value)} disabled={!canUpdate} />
          </FormField>
          <FormField label="Description" error={errors.description} disabled={!canUpdate}>
            <TextInput name="description" value={description} onValueChange={(value: string) => setDescription(value)} disabled={!canUpdate} />
          </FormField>
          {canUpdate ? (
            <div className={styles.formActions}>
              <Button type="submit" disabled={!dirty}>
                Save
              </Button>
            </div>
          ) : null}
        </form>
      </Section>
      {canDelete ? (
        <Section id="delete-project" title="Delete project" description="You can restore it from Projects until it’s removed for good." layout="aside">
          <div>
            <DestructiveConfirm
              resourceName={project.slug}
              resourceKind="project"
              actionLabel="Delete project"
              description="It stays restorable for the recovery window (7 days by default), then it’s removed for good."
              consequences={[
                `The project and its ${plural(environmentCount, "environment")} disappear from Projects right away.`,
                "Members with access only to this project lose it.",
              ]}
              onConfirm={async () => {
                await api.delete(`/projects/${project.id}`, { confirm: project.slug })
                notify.success(`Deleted ${project.name}`, { description: "Restore it from Projects › Recently deleted." })
                await invalidate((key) => key.startsWith(`/orgs/${project.org_id}/projects`))
                onDeleted()
              }}
            />
          </div>
        </Section>
      ) : null}
    </div>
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
  const [isProtected, setProtected] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})

  const handle = async (request: () => Promise<unknown>, success: string) => {
    setErrors({})
    try {
      await request()
      notify.success(success)
      await onChanged()
    } catch (caught) {
      const byField = fieldErrors(caught)
      if (caught instanceof ApiError && caught.code === "already_exists") byField.slug ??= "An environment with this slug already exists in this project."
      setErrors(byField)
      if (Object.keys(byField).length > 0) return false
      throw caught
    }
  }

  return (
    <>
      <TaskDialog
        open={action?.kind === "create"}
        onOpenChange={(open) => (open ? undefined : onClose())}
        title="New environment"
        submitLabel="Create environment"
        onSubmit={() =>
          handle(
            () => api.post(`/projects/${projectId}/environments`, { name: name.trim(), slug: slug.trim() || null, protected: isProtected }),
            `Created ${name.trim()}`,
          )
        }
      >
        <FormField label="Name" error={errors.name}>
          <TextInput name="environment-name" required value={name} onValueChange={(value: string) => setName(value)} autoFocus />
        </FormField>
        <FormField label="Slug" description="Leave empty to use the name." error={errors.slug}>
          <TextInput name="environment-slug" mono spellCheck={false} autoCapitalize="off" placeholder={slugify(name) || "staging"} value={slug} onValueChange={(value: string) => setSlug(value)} />
        </FormField>
        <SwitchField
          label="Protected"
          description="Deploys and rollbacks wait for approval. Choose approvers in the environment’s deploy controls."
          checked={isProtected}
          onCheckedChange={(checked: boolean) => setProtected(checked)}
        />
      </TaskDialog>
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
        <FormField label="Slug" error={errors.slug}>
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
          description="It stays restorable for the recovery window (7 days by default), then it’s removed for good."
          consequences={["The environment disappears from this project right away.", "Members with access only to this environment lose it."]}
          onConfirm={async () => {
            await api.delete(`/environments/${action.env.id}`, { confirm: action.env.slug })
            notify.success(`Deleted ${action.env.name}`, { description: "Restore it under Recently deleted." })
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
    <Section id={`deleted-resources-${environment.slug}`} title={`Recently deleted in ${environment.name}`} description={String(removed.length)}>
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
                    notify.success(`Restored ${row.name}`)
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
