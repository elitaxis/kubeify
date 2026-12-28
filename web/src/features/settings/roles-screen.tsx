import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button, buttonClass } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { ItemList, PermissionCatalog, PermissionInfo, Role } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import { PermissionChecklist, PermissionList } from "./permissions"
import { SettingsBody } from "./settings-body"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

export function RolesScreen() {
  const { org, permissions } = useWorkspace()
  const roles = useApi<ItemList<Role>>(org ? `/orgs/${org.id}/roles` : null)
  const canManage = permissions.can("role:manage")

  const columns: Column<Role>[] = [
    {
      key: "name",
      header: "Role",
      cell: (row) => <StackedCell primary={row.name} secondary={row.description || undefined} />,
      sortValue: (row) => (row.builtin ? `0${row.name}` : `1${row.name}`),
    },
    { key: "type", header: "Type", cell: (row) => <span className={styles.nowrap}>{row.builtin ? "Built-in" : "Custom"}</span>, muted: true },
    { key: "permissions", header: "Permissions", cell: (row) => row.permissions.length, align: "end", sortValue: (row) => row.permissions.length, hideOnNarrow: true },
  ]

  return (
    <>
      <PageHeader
        title="Members"
        trail={trail}
        meta={roles.data ? <span>{plural(roles.data.items.filter((role) => !role.builtin).length, "custom role")}</span> : undefined}
        actions={
          canManage ? (
            <Link to="/settings/roles/new" className={buttonClass({ variant: "primary" })}>
              New role
            </Link>
          ) : undefined
        }
      />
      <SettingsBody>
        {roles.error ? (
          <LoadError error={roles.error} onRetry={() => roles.reload()} what="roles" />
        ) : (
          <DataTable
            label="Roles"
            columns={columns}
            rows={roles.data?.items ?? []}
            rowKey={(row) => row.id}
            loading={!roles.data}
            rowLink={(row) => linkTo({ to: "/settings/roles/$roleId", params: { roleId: row.id } })}
            defaultSort={{ key: "name", direction: "ascending" }}
          />
        )}
      </SettingsBody>
    </>
  )
}

export function RoleScreen({ roleId }: { roleId: string | null }) {
  const { org, permissions } = useWorkspace()
  const role = useApi<Role>(roleId ? `/roles/${roleId}` : null)
  const catalog = useApi<PermissionCatalog>("/permissions")
  const canManage = permissions.can("role:manage")
  const creating = roleId === null

  const grantable = useMemo(() => (catalog.data?.permissions ?? []).filter((item) => !item.owner_only), [catalog.data])

  if (role.error) {
    const missing = role.error instanceof ApiError && role.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "Role not found" : "Role"} trail={[...trail, { label: "Roles", link: linkTo({ to: "/settings/roles" }) }]} />
        <SettingsBody>
          {missing ? <Notice title="This role doesn’t exist or was deleted." /> : <LoadError error={role.error} onRetry={() => role.reload()} what="this role" />}
        </SettingsBody>
      </>
    )
  }

  const loading = (!creating && !role.data) || !catalog.data
  const builtin = role.data?.builtin ?? false
  const formKey = role.data ? `${role.data.id}:${role.data.name}:${role.data.description}:${role.data.permissions.join(",")}` : "new"

  if (loading || builtin) {
    return (
      <>
        <PageHeader
          title={creating ? "New role" : (role.data?.name ?? "Role")}
          trail={[...trail, { label: "Roles", link: linkTo({ to: "/settings/roles" }) }]}
          meta={
            role.data ? (
              <>
                <span>Built-in</span>
                <span>{plural(role.data.permissions.length, "permission")}</span>
              </>
            ) : undefined
          }
          description={role.data?.description || undefined}
        />
        <SettingsBody>
          {loading ? (
            <SkeletonLines lines={6} label="Loading role…" />
          ) : (
            <Section id="permissions" title="Permissions" description="Built-in roles can’t be changed.">
              <PermissionList permissions={catalog.data?.permissions ?? []} granted={new Set(role.data?.permissions ?? [])} />
            </Section>
          )}
        </SettingsBody>
      </>
    )
  }

  return <RoleForm key={formKey} role={role.data ?? null} grantable={grantable} canManage={canManage} orgId={org?.id ?? null} />
}

// Fields that show their own error under the input.
const inputFields = new Set(["name", "key", "description"])

function RoleForm({ role, grantable, canManage, orgId }: { role: Role | null; grantable: PermissionInfo[]; canManage: boolean; orgId: string | null }) {
  const navigate = useNavigate()
  const creating = role === null
  const roleId = role?.id ?? null
  const [error, setError] = useState<string | null>(null)
  const form = useAppForm({
    defaultValues: { name: role?.name ?? "", description: role?.description ?? "", key: "", permissions: new Set(role?.permissions ?? []) },
    onSubmit: async ({ value }) => {
      const key = value.key.trim()
      const body = { name: value.name.trim(), description: value.description.trim(), permissions: [...value.permissions].sort(), ...(creating && key ? { key } : {}) }
      if (creating) {
        const created = await api.post<Role>(`/orgs/${orgId}/roles`, body)
        announce(`Created ${created.name}`)
        await invalidate(`/orgs/${orgId}/roles`)
        navigate({ to: "/settings/roles/$roleId", params: { roleId: created.id }, replace: true })
      } else if (roleId) {
        await api.put(`/roles/${roleId}`, body)
        notify.success("Role saved")
        await invalidate(`/roles/${roleId}`, `/orgs/${orgId}/roles`, "/me/permissions")
      }
    },
  })
  const selected = useSelector(form.store, (state) => state.values.permissions)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const keyRefused = useSelector(form.store, (state) => (state.fieldMeta.key?.errors.length ?? 0) > 0)
  const editable = canManage
  const roleData = role

  const save = async () => {
    if (!orgId) return
    setError(null)
    try {
      const result = await submitDialog(form)
      if (typeof result !== "object") return
      // Errors for fields without an input here (permissions/3, or anything new) go in the block above the list.
      const byField = fieldErrors(result.refused)
      const unplaced = Object.entries(byField).find(([field]) => !inputFields.has(field))?.[1]
      setError(byField.permissions ?? unplaced ?? null)
    } catch (caught) {
      setError(errorMessage(caught))
    }
  }

  const title = creating ? "New role" : (roleData?.name ?? "Role")

  return (
    <>
      <PageHeader
        title={title}
        trail={[...trail, { label: "Roles", link: linkTo({ to: "/settings/roles" }) }]}
        meta={
          roleData ? (
            <>
              <span>Custom</span>
              <span>{plural(roleData.permissions.length, "permission")}</span>
            </>
          ) : undefined
        }
        actions={
          editable ? (
            <Button variant="primary" onClick={save} pending={saving}>
              {creating ? "Create role" : "Save"}
            </Button>
          ) : undefined
        }
      />
      <SettingsBody>
        <>
            <form
              className={styles.form}
              onSubmit={(event) => {
                event.preventDefault()
                void save()
              }}
            >
              <form.AppField name="name">{(field) => <field.Text label="Name" name="role-name" required disabled={!editable} autoFocus={creating} />}</form.AppField>
              <form.AppField name="description">{(field) => <field.Text label="Description" name="role-description" disabled={!editable} />}</form.AppField>
              <Disclosure title="Advanced" summary={roleData ? <span className="mono">{roleData.key}</span> : undefined} defaultOpen={keyRefused}>
                {creating ? (
                  <form.AppField name="key">
                    {(field) => (
                      <field.Text
                        label="Short name"
                        description="Used by the API and the audit log. Leave empty to use the name. It can’t be changed later."
                        name="role-key"
                        mono
                        spellCheck={false}
                        autoCapitalize="off"
                      />
                    )}
                  </form.AppField>
                ) : roleData ? (
                  <FormField label="Short name" description="Set when the role was created. The API and the audit log refer to the role by it." disabled>
                    <TextInput name="role-key" mono value={roleData.key} readOnly disabled />
                  </FormField>
                ) : null}
              </Disclosure>
              <button type="submit" hidden aria-hidden="true" tabIndex={-1} />
            </form>
            <Section id="permissions" title="Permissions" description={`${selected.size} of ${grantable.length}`}>
              {error ? (
                <p className={styles.errorBlock} role="alert">
                  {error}
                </p>
              ) : null}
              <PermissionChecklist permissions={grantable} selected={selected} onChange={(next) => form.setFieldValue("permissions", next)} disabled={!editable} />
            </Section>
            {!creating && canManage && roleData ? (
              <Section id="delete-role" title="Delete role" layout="aside" description="Members who hold it must get another role first.">
                <div>
                  <DestructiveConfirm
                    resourceName={roleData.name}
                    resourceKind="role"
                    actionLabel="Delete role"
                    consequences={["The role is removed from this organization.", "Invites that grant it stop working."]}
                    onConfirm={async () => {
                      await api.delete(`/roles/${roleData!.id}`)
                      announce(`Deleted ${roleData!.name}`)
                      if (orgId) await invalidate(`/orgs/${orgId}/roles`)
                      navigate({ to: "/settings/roles", replace: true })
                    }}
                  />
                </div>
              </Section>
            ) : null}
        </>
      </SettingsBody>
    </>
  )
}
