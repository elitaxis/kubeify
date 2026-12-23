"use client"

import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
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
import { PermissionChecklist, PermissionList } from "./permissions"
import { SettingsBody } from "./settings-body"

const trail = [{ label: "Settings", href: "/settings" as Route }]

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
            <Link href={"/settings/roles/new" as Route} className={buttonClass({ variant: "primary" })}>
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
            rowHref={(row) => `/settings/roles/${row.id}` as Route}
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
        <PageHeader title={missing ? "Role not found" : "Role"} trail={[...trail, { label: "Roles", href: "/settings/roles" as Route }]} />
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
          trail={[...trail, { label: "Roles", href: "/settings/roles" as Route }]}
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
  const router = useRouter()
  const creating = role === null
  const roleId = role?.id ?? null
  const [name, setName] = useState(role?.name ?? "")
  const [description, setDescription] = useState(role?.description ?? "")
  const [key, setKey] = useState("")
  const [selected, setSelected] = useState<Set<string>>(() => new Set(role?.permissions ?? []))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const editable = canManage
  const roleData = role

  const save = async () => {
    if (!orgId) return
    setSaving(true)
    setErrors({})
    setError(null)
    const body = { name: name.trim(), description: description.trim(), permissions: [...selected].sort(), ...(creating && key.trim() ? { key: key.trim() } : {}) }
    try {
      if (creating) {
        const created = await api.post<Role>(`/orgs/${orgId}/roles`, body)
        announce(`Created ${created.name}`)
        await invalidate(`/orgs/${orgId}/roles`)
        router.replace(`/settings/roles/${created.id}` as Route)
      } else if (roleId) {
        await api.put(`/roles/${roleId}`, body)
        notify.success("Role saved")
        await invalidate(`/roles/${roleId}`, `/orgs/${orgId}/roles`, "/me/permissions")
      }
    } catch (caught) {
      const byField = fieldErrors(caught)
      setErrors(byField)
      // Errors for fields without an input here (permissions/3, or anything new) go in the block above the list.
      const unplaced = Object.entries(byField).find(([field]) => !inputFields.has(field))?.[1]
      setError(Object.keys(byField).length === 0 ? errorMessage(caught) : (byField.permissions ?? unplaced ?? null))
    } finally {
      setSaving(false)
    }
  }

  const title = creating ? "New role" : (roleData?.name ?? "Role")

  return (
    <>
      <PageHeader
        title={title}
        trail={[...trail, { label: "Roles", href: "/settings/roles" as Route }]}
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
              <FormField label="Name" error={errors.name} disabled={!editable}>
                <TextInput name="role-name" required value={name} onValueChange={(value: string) => setName(value)} disabled={!editable} autoFocus={creating} />
              </FormField>
              <FormField label="Description" error={errors.description} disabled={!editable}>
                <TextInput name="role-description" value={description} onValueChange={(value: string) => setDescription(value)} disabled={!editable} />
              </FormField>
              <Disclosure title="Advanced" summary={roleData ? <span className="mono">{roleData.key}</span> : undefined} defaultOpen={Boolean(errors.key)}>
                {creating ? (
                  <FormField label="Short name" description="Used by the API and the audit log. Leave empty to use the name. It can’t be changed later." error={errors.key}>
                    <TextInput name="role-key" mono spellCheck={false} autoCapitalize="off" value={key} onValueChange={(value: string) => setKey(value)} />
                  </FormField>
                ) : roleData ? (
                  <FormField label="Short name" description="Set when the role was created. The API and the audit log refer to the role by it." error={errors.key} disabled>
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
              <PermissionChecklist permissions={grantable} selected={selected} onChange={setSelected} disabled={!editable} />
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
                      router.replace("/settings/roles" as Route)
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
