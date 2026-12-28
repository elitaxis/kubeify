import { useSelector } from "@tanstack/react-form"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { CreatedInvite, Invite, ItemList, Membership, ProjectDetail, Role } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatRelative, plural } from "@/lib/format"
import { useSignedInUser } from "@/lib/session"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import { ScopeLabel, scopeSortKey } from "./scope"
import { SettingsBody } from "./settings-body"

type MemberDialog = { kind: "role"; membership: Membership } | { kind: "remove"; membership: Membership } | null

const skippedReasons: Record<string, string> = {
  "mail is not configured": "Email isn’t set up in Kubeify, so the invite wasn’t emailed.",
  "send_email was false": "You chose not to email it.",
}

export function MembersScreen() {
  const { org, permissions } = useWorkspace()
  const orgId = org?.id
  const members = useApi<ItemList<Membership>>(orgId ? `/orgs/${orgId}/members` : null)
  const canManage = permissions.can("member:manage")
  const invites = useApi<ItemList<Invite>>(orgId && canManage ? `/orgs/${orgId}/invites` : null)
  const roles = useApi<ItemList<Role>>(orgId ? `/orgs/${orgId}/roles` : null)
  const [inviting, setInviting] = useState(false)

  const pending = (invites.data?.items ?? []).filter((invite) => invite.status === "pending")
  const roleName = (id: string) => roles.data?.items.find((role) => role.id === id)?.name ?? "Role"
  const people = new Set((members.data?.items ?? []).map((item) => item.user.id)).size

  const inviteColumns: Column<Invite>[] = [
    { key: "email", header: "Email", cell: (row) => row.email, sortValue: (row) => row.email },
    { key: "role", header: "Role", cell: (row) => roleName(row.role_id) },
    { key: "scope", header: "Applies to", cell: (row) => <ScopeLabel scope={row.scope} />, muted: true, hideOnNarrow: true },
    { key: "expires", header: "Expires", cell: (row) => formatRelative(row.expires_at), muted: true, hideOnNarrow: true },
    {
      key: "revoke",
      header: "",
      align: "end",
      cell: (row) => (
        <Button
          size="sm"
          variant="ghost"
          aria-label={`Revoke invite for ${row.email}`}
          onClick={async () => {
            try {
              await api.delete(`/invites/${row.id}`)
              announce(`Revoked the invite for ${row.email}`)
              await invites.reload()
            } catch (caught) {
              notify.error("Couldn’t revoke the invite", { description: errorMessage(caught) })
            }
          }}
        >
          Revoke
        </Button>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Members"
        trail={[{ label: "Settings", link: linkTo({ to: "/settings" }) }]}
        meta={
          members.data ? (
            <>
              <span>{plural(people, "person", "people")}</span>
              {canManage && invites.data ? <span>{plural(pending.length, "pending invite")}</span> : null}
            </>
          ) : undefined
        }
        actions={
          canManage ? (
            <Button variant="primary" onClick={() => setInviting(true)}>
              Invite member
            </Button>
          ) : undefined
        }
      />
      <SettingsBody>
        {members.error ? (
          <LoadError error={members.error} onRetry={() => members.reload()} what="members" />
        ) : orgId ? (
          <MembershipTable label="Members" orgId={orgId} memberships={members.data?.items} roles={roles.data?.items ?? []} />
        ) : null}
        {canManage ? (
          <Section id="invites" title="Pending invites">
            {invites.error ? (
              <LoadError error={invites.error} onRetry={() => invites.reload()} what="invites" />
            ) : (
              <DataTable label="Pending invites" dense columns={inviteColumns} rows={pending} rowKey={(row) => row.id} loading={!invites.data} empty="No pending invites." />
            )}
          </Section>
        ) : null}
      </SettingsBody>
      {orgId ? (
        <InviteDialog
          orgId={orgId}
          roles={roles.data?.items ?? []}
          canGrantOwner={permissions.can("owner:manage")}
          open={inviting}
          onOpenChange={setInviting}
          onCreated={() => invites.reload()}
        />
      ) : null}
    </>
  )
}

// Who can act on a row depends on the row's scope: a project admin manages that project's members,
// and everyone can leave (the server still enforces the last-owner rule).
function MemberActions({ orgId, membership, onSelect }: { orgId: string; membership: Membership; onSelect: (dialog: MemberDialog) => void }) {
  const me = useSignedInUser()
  const perms = usePermissions({ orgId, projectId: membership.scope.project_id, environmentId: membership.scope.environment_id })
  const self = membership.user.id === me.id
  const canManage = perms.can("member:manage")
  const items = [
    ...(canManage ? [{ id: "role", label: "Change role", onSelect: () => onSelect({ kind: "role", membership }) }] : []),
    ...(canManage || self
      ? [{ id: "remove", label: self ? leaveLabel(membership) : "Remove", danger: true, separated: canManage, onSelect: () => onSelect({ kind: "remove", membership }) }]
      : []),
  ]
  if (items.length === 0) return null
  return <ActionMenu label={`Actions for ${membership.user.email}`} items={items} />
}

function leaveLabel(membership: Membership): string {
  return membership.scope.type === "org" ? "Leave organization" : membership.scope.type === "project" ? "Leave project" : "Leave environment"
}

// Memberships with per-row actions; used by Settings → Members and by each project page.
export function MembershipTable({
  label,
  orgId,
  memberships,
  roles,
  empty,
}: {
  label: string
  orgId: string
  memberships: Membership[] | undefined
  roles: readonly Role[]
  empty?: string
}) {
  const me = useSignedInUser()
  const [dialog, setDialog] = useState<MemberDialog>(null)
  const orgPermissions = usePermissions({ orgId })
  const columns = useMemo<Column<Membership>[]>(
    () => [
      {
        key: "member",
        header: "Member",
        cell: (row) => (
          <StackedCell
            primary={
              <>
                {row.user.display_name || row.user.email}
                {row.user.id === me.id ? <span className={styles.faint}> (you)</span> : null}
              </>
            }
            secondary={row.user.email}
          />
        ),
        sortValue: (row) => row.user.display_name || row.user.email,
      },
      { key: "role", header: "Role", cell: (row) => row.role_name, sortValue: (row) => row.role_name },
      { key: "scope", header: "Applies to", cell: (row) => <ScopeLabel scope={row.scope} />, sortValue: (row) => scopeSortKey(row.scope), muted: true, hideOnNarrow: true },
      {
        key: "status",
        header: "Status",
        cell: (row) => (row.user.status === "active" ? <Status tone="success" label="Active" /> : <Status tone="idle" label={row.user.status === "disabled" ? "Disabled" : row.user.status.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase())} />),
        hideOnNarrow: true,
      },
      {
        key: "actions",
        header: "",
        align: "end",
        width: "3rem",
        cell: (row) => <MemberActions orgId={orgId} membership={row} onSelect={setDialog} />,
      },
    ],
    [me.id, orgId],
  )
  const self = dialog?.kind === "remove" && dialog.membership.user.id === me.id
  return (
    <>
      <DataTable
        label={label}
        columns={columns}
        rows={memberships ?? []}
        rowKey={(row) => row.id}
        loading={!memberships}
        empty={empty}
        defaultSort={{ key: "member", direction: "ascending" }}
      />
      <ChangeRoleDialog
        membership={dialog?.kind === "role" ? dialog.membership : null}
        roles={roles}
        canGrantOwner={orgPermissions.can("owner:manage")}
        onClose={() => setDialog(null)}
        onChanged={() => invalidate(`/orgs/${orgId}/members`, "/me/permissions")}
      />
      {dialog?.kind === "remove" ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setDialog(null))}
          resourceName={dialog.membership.user.email}
          resourceKind={self ? "email" : "member’s email"}
          actionLabel={self ? leaveLabel(dialog.membership) : "Remove member"}
          description={self ? "Someone with access will have to invite you again." : "They can be invited again later."}
          consequences={[
            `${self ? "Your" : "The"} ${dialog.membership.role_name} role at ${dialog.membership.scope.type === "org" ? "the organization" : `this ${dialog.membership.scope.type}`} is taken away right away.`,
            self ? "Your API tokens lose the access this role gave them." : "Their API tokens lose the access this role gave them.",
          ]}
          onConfirm={async () => {
            await api.delete(`/memberships/${dialog.membership.id}`)
            notify.success(self ? "You left" : `Removed ${dialog.membership.user.email}`)
            await invalidate(`/orgs/${orgId}/members`, "/me/permissions", "/orgs", (key) => key.startsWith(`/orgs/${orgId}/projects`))
          }}
        />
      ) : null}
    </>
  )
}

function roleOptions(roles: readonly Role[], canGrantOwner: boolean) {
  return roles.filter((role) => canGrantOwner || role.key !== "owner").map((role) => ({ value: role.id, label: role.builtin ? role.name : `${role.name} (custom)` }))
}

// `project` pins the invite to one project (or one of its environments): the project page uses it.
export function InviteDialog({
  orgId,
  roles,
  canGrantOwner,
  open,
  onOpenChange,
  onCreated,
  project: pinned,
}: {
  orgId: string
  roles: readonly Role[]
  canGrantOwner: boolean
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: () => void
  project?: { id: string; name: string }
}) {
  const { projects } = useWorkspace()
  const [created, setCreated] = useState<CreatedInvite | null>(null)
  const defaultRole = roles.find((role) => role.key === "viewer")?.id ?? null
  const form = useAppForm({
    defaultValues: {
      email: "",
      // Until one is chosen it's the default role, which arrives with the roles.
      role_id: null as string | null,
      scope: (pinned ? "project" : "org") as "org" | "project" | "environment",
      project_id: (pinned?.id ?? null) as string | null,
      environment_id: null as string | null,
      expires_in_hours: "168",
      send_email: true,
    },
    onSubmit: async ({ value }) => {
      const result = await api.post<CreatedInvite>(`/orgs/${orgId}/invites`, {
        email: value.email.trim(),
        role_id: value.role_id ?? defaultRole,
        project_id: value.scope === "org" ? null : value.project_id,
        environment_id: value.scope === "environment" ? value.environment_id : null,
        expires_in_hours: Number(value.expires_in_hours),
        send_email: value.send_email,
      })
      setCreated(result)
      onCreated()
    },
  })
  const scope = useSelector(form.store, (state) => state.values.scope)
  const projectId = useSelector(form.store, (state) => state.values.project_id)
  const project = useApi<ProjectDetail>(scope === "environment" && projectId ? `/projects/${projectId}` : null)
  const clearEnvironment = () => form.setFieldValue("environment_id", null)

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          form.reset()
          setCreated(null)
        }
        onOpenChange(next)
      }}
      title={created ? "Invite sent" : pinned ? `Invite to ${pinned.name}` : "Invite member"}
      submitLabel="Create invite"
      footer={created ? <DialogDone /> : undefined}
      onSubmit={async () => {
        const value = form.state.values
        if (!(value.role_id ?? defaultRole)) return false
        if (value.scope !== "org" && !value.project_id) {
          showFieldErrors(form, { project_id: "Choose a project." })
          return false
        }
        if (value.scope === "environment" && !value.environment_id) {
          showFieldErrors(form, { environment_id: "Choose an environment." })
          return false
        }
        return submitDialog(form, { keepOpen: true })
      }}
    >
      {created ? (
        <>
        <p className={styles.muted}>
          {created.invite.email} has to accept first. With an account, the invite waits under Account → Invitations. Without one, the link lets them sign up.
        </p>
        {created.email_queued ? (
          <Notice tone="success" title={`Emailed to ${created.invite.email}.`} />
        ) : (
          <Notice tone="warning" title="Not emailed">
            {(created.email_skipped_reason && skippedReasons[created.email_skipped_reason]) ?? "The invite wasn’t emailed."} Copy the link and send it yourself.
          </Notice>
        )}
        {created.accept_url ? (
          <FormField label="Invite link" description="It works once, for this email address. You won’t see it again.">
            <Copyable variant="block" label="invite link" value={created.accept_url} />
          </FormField>
        ) : (
          <FormField label="Invite code" description="Kubeify has no public web address set, so there’s no link. The person can enter this code when signing up.">
            <Copyable variant="block" label="invite code" value={created.token} />
          </FormField>
        )}
        </>
      ) : (
        <>
      <form.AppField name="email">
        {(field) => <field.Text label="Email" type="email" name="invite-email" required spellCheck={false} autoCapitalize="off" autoFocus />}
      </form.AppField>
      <form.AppField name="role_id">
        {(field) => (
          <field.Box label="Role">
            <SelectInput options={roleOptions(roles, canGrantOwner)} value={field.state.value ?? defaultRole} onValueChange={(value) => field.handleChange(value)} name="invite-role" />
          </field.Box>
        )}
      </form.AppField>
      <form.AppField name="scope" listeners={{ onChange: clearEnvironment }}>
        {(field) => (
          <field.Segments
            label="Access to"
            options={[
              ...(pinned ? [] : [{ value: "org", label: "Whole organization" }]),
              { value: "project", label: pinned ? "This project" : "One project" },
              { value: "environment", label: "One environment" },
            ]}
          />
        )}
      </form.AppField>
      {scope !== "org" ? (
        <div className={styles.split}>
          <form.AppField name="project_id" listeners={{ onChange: clearEnvironment }}>
            {(field) => (
              <field.Select
                label="Project"
                options={pinned ? [{ value: pinned.id, label: pinned.name }] : projects.map((item) => ({ value: item.id, label: item.name }))}
                disabled={Boolean(pinned)}
                placeholder="Choose a project"
                name="invite-project"
              />
            )}
          </form.AppField>
          {scope === "environment" ? (
            <form.AppField name="environment_id">
              {(field) => (
                // Only the select is off without a project, not its cell.
                <field.Box label="Environment">
                  <SelectInput
                    options={(project.data?.environments ?? []).map((env) => ({ value: env.id, label: env.name }))}
                    value={field.state.value}
                    onValueChange={(value) => field.handleChange(value)}
                    placeholder={projectId ? "Choose an environment" : "Choose a project first"}
                    disabled={!projectId}
                    name="invite-environment"
                  />
                </field.Box>
              )}
            </form.AppField>
          ) : null}
        </div>
      ) : null}
      <form.AppField name="expires_in_hours">
        {(field) => (
          <field.Select
            label="Expires after"
            fallback="168"
            options={[
              { value: "24", label: "1 day" },
              { value: "72", label: "3 days" },
              { value: "168", label: "7 days" },
              { value: "720", label: "30 days" },
            ]}
            name="invite-expires"
          />
        )}
      </form.AppField>
      <form.AppField name="send_email">{(field) => <field.Switch label="Email the invite" />}</form.AppField>
        </>
      )}
    </TaskDialog>
  )
}

function ChangeRoleDialog({
  membership,
  roles,
  canGrantOwner,
  onClose,
  onChanged,
}: {
  membership: Membership | null
  roles: readonly Role[]
  canGrantOwner: boolean
  onClose: () => void
  onChanged: () => Promise<void>
}) {
  const form = useAppForm({
    // Nothing chosen yet: the role they have.
    defaultValues: { role_id: null as string | null },
    onSubmit: async ({ value }) => {
      if (!membership) return
      const next = value.role_id ?? membership.role_id
      if (next === membership.role_id) return
      await api.patch(`/memberships/${membership.id}`, { role_id: next })
      announce("Role changed")
      form.reset()
      await onChanged()
    },
  })
  return (
    <TaskDialog
      open={membership !== null}
      onOpenChange={(open) => {
        if (!open) {
          form.reset()
          onClose()
        }
      }}
      title={membership ? `Change role for ${membership.user.display_name || membership.user.email}` : "Change role"}
      description={membership ? <>Applies at <ScopeLabel scope={membership.scope} />.</> : undefined}
      submitLabel="Change role"
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="role_id">
        {(field) => (
          <field.Box label="Role">
            <SelectInput options={roleOptions(roles, canGrantOwner)} value={field.state.value ?? membership?.role_id ?? null} onValueChange={(value) => field.handleChange(value)} name="member-role" />
          </field.Box>
        )}
      </form.AppField>
    </TaskDialog>
  )
}
