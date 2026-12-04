"use client"

import { UserPlus } from "lucide-react"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { FormField, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { CreatedInvite, Invite, ItemList, Membership, ProjectDetail, Role } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatRelative, plural } from "@/lib/format"
import { useSignedInUser } from "@/lib/session"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { ScopeLabel, scopeSortKey } from "./scope"
import { SettingsBody } from "./settings-body"

type MemberDialog = { kind: "role"; membership: Membership } | { kind: "remove"; membership: Membership } | null

const skippedReasons: Record<string, string> = {
  "mail is not configured": "Mail isn’t set up on this instance, so the invite wasn’t emailed.",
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
    { key: "scope", header: "Scope", cell: (row) => <ScopeLabel scope={row.scope} />, muted: true, hideOnNarrow: true },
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
              notify.success(`Revoked the invite for ${row.email}`)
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
        trail={[{ label: "Settings", href: "/settings" }]}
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
              <UserPlus aria-hidden="true" />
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
          <Section id="invites" title="Pending invites" description={pending.length ? String(pending.length) : undefined}>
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
      { key: "scope", header: "Scope", cell: (row) => <ScopeLabel scope={row.scope} />, sortValue: (row) => scopeSortKey(row.scope), muted: true, hideOnNarrow: true },
      {
        key: "status",
        header: "Status",
        cell: (row) => (row.user.status === "active" ? <Status tone="success" label="Active" /> : <Status tone="idle" label={row.user.status === "disabled" ? "Disabled" : row.user.status} />),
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
  const [email, setEmail] = useState("")
  const [roleId, setRoleId] = useState<string | null>(null)
  const [scope, setScope] = useState<"org" | "project" | "environment">(pinned ? "project" : "org")
  const [projectId, setProjectId] = useState<string | null>(pinned?.id ?? null)
  const [environmentId, setEnvironmentId] = useState<string | null>(null)
  const [expires, setExpires] = useState("168")
  const [sendEmail, setSendEmail] = useState(true)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [created, setCreated] = useState<CreatedInvite | null>(null)
  const project = useApi<ProjectDetail>(scope === "environment" && projectId ? `/projects/${projectId}` : null)
  const defaultRole = roles.find((role) => role.key === "viewer")?.id ?? null

  const reset = () => {
    setEmail("")
    setRoleId(null)
    setScope(pinned ? "project" : "org")
    setProjectId(pinned?.id ?? null)
    setEnvironmentId(null)
    setExpires("168")
    setSendEmail(true)
    setErrors({})
    setCreated(null)
  }

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset()
        onOpenChange(next)
      }}
      title={created ? "Invite sent" : pinned ? `Invite to ${pinned.name}` : "Invite member"}
      submitLabel="Create invite"
      footer={created ? <DialogDone /> : undefined}
      onSubmit={async () => {
        setErrors({})
        const role = roleId ?? defaultRole
        if (!role) return false
        if (scope !== "org" && !projectId) {
          setErrors({ project_id: "Choose a project." })
          return false
        }
        if (scope === "environment" && !environmentId) {
          setErrors({ environment_id: "Choose an environment." })
          return false
        }
        try {
          const result = await api.post<CreatedInvite>(`/orgs/${orgId}/invites`, {
            email: email.trim(),
            role_id: role,
            project_id: scope === "org" ? null : projectId,
            environment_id: scope === "environment" ? environmentId : null,
            expires_in_hours: Number(expires),
            send_email: sendEmail,
          })
          setCreated(result)
          onCreated()
          return false
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length > 0) return false
          throw caught
        }
      }}
    >
      {created ? (
        <>
        <p className={styles.muted}>
          Nobody joins without accepting. If {created.invite.email} already has an account, the invite waits under Account → Invitations; otherwise the link signs them up.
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
          <FormField label="Invite token" description="No public URL is configured, so there’s no link. The person can use this token when signing up.">
            <Copyable variant="block" label="invite token" value={created.token} />
          </FormField>
        )}
        </>
      ) : (
        <>
      <FormField label="Email" error={errors.email}>
        <TextInput type="email" name="invite-email" required spellCheck={false} autoCapitalize="off" value={email} onValueChange={(value: string) => setEmail(value)} autoFocus />
      </FormField>
      <FormField label="Role" error={errors.role_id}>
        <SelectInput options={roleOptions(roles, canGrantOwner)} value={roleId ?? defaultRole} onValueChange={setRoleId} name="invite-role" />
      </FormField>
      <FormField label="Access to">
        <Segmented
          aria-label="Access to"
          value={scope}
          onValueChange={(value) => {
            setScope(value === "project" || value === "environment" ? value : pinned ? "project" : "org")
            setEnvironmentId(null)
          }}
          options={[
            ...(pinned ? [] : [{ value: "org", label: "Whole organization" }]),
            { value: "project", label: pinned ? "This project" : "One project" },
            { value: "environment", label: "One environment" },
          ]}
        />
      </FormField>
      {scope !== "org" ? (
        <div className={styles.split}>
          <FormField label="Project" error={errors.project_id} disabled={Boolean(pinned)}>
            <SelectInput
              options={pinned ? [{ value: pinned.id, label: pinned.name }] : projects.map((item) => ({ value: item.id, label: item.name }))}
              disabled={Boolean(pinned)}
              value={projectId}
              onValueChange={(value) => {
                setProjectId(value)
                setEnvironmentId(null)
              }}
              placeholder="Choose a project"
              name="invite-project"
            />
          </FormField>
          {scope === "environment" ? (
            <FormField label="Environment" error={errors.environment_id}>
              <SelectInput
                options={(project.data?.environments ?? []).map((env) => ({ value: env.id, label: env.name }))}
                value={environmentId}
                onValueChange={setEnvironmentId}
                placeholder={projectId ? "Choose an environment" : "Choose a project first"}
                disabled={!projectId}
                name="invite-environment"
              />
            </FormField>
          ) : null}
        </div>
      ) : null}
      <FormField label="Expires after">
        <SelectInput
          options={[
            { value: "24", label: "1 day" },
            { value: "72", label: "3 days" },
            { value: "168", label: "7 days" },
            { value: "720", label: "30 days" },
          ]}
          value={expires}
          onValueChange={(value) => setExpires(value ?? "168")}
          name="invite-expires"
        />
      </FormField>
      <SwitchField label="Email the invite" checked={sendEmail} onCheckedChange={(checked: boolean) => setSendEmail(checked)} />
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
  const [roleId, setRoleId] = useState<string | null>(null)
  return (
    <TaskDialog
      open={membership !== null}
      onOpenChange={(open) => {
        if (!open) {
          setRoleId(null)
          onClose()
        }
      }}
      title={membership ? `Change role for ${membership.user.display_name || membership.user.email}` : "Change role"}
      description={membership ? <>Applies at <ScopeLabel scope={membership.scope} />.</> : undefined}
      submitLabel="Change role"
      onSubmit={async () => {
        if (!membership) return
        const next = roleId ?? membership.role_id
        if (next === membership.role_id) return
        await api.patch(`/memberships/${membership.id}`, { role_id: next })
        notify.success("Role changed")
        setRoleId(null)
        await onChanged()
      }}
    >
      <FormField label="Role">
        <SelectInput options={roleOptions(roles, canGrantOwner)} value={roleId ?? membership?.role_id ?? null} onValueChange={setRoleId} name="member-role" />
      </FormField>
    </TaskDialog>
  )
}
