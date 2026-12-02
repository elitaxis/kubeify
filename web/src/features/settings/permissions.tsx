"use client"

import { CheckboxField } from "@/components/ui/forms"
import type { PermissionInfo } from "@/lib/api/types"
import styles from "./roles.module.css"

const groupLabels: Record<string, string> = {
  org: "Organization",
  owner: "Owners",
  member: "Members",
  role: "Roles",
  audit: "Audit log",
  settings: "Settings",
  provider: "Providers",
  notification: "Notifications",
  server: "Servers",
  host_shell: "Host shell",
  project: "Projects",
  environment: "Environments",
  resource: "Resources",
  env: "Variables",
  deploy: "Deploys",
  domain: "Domains",
  terminal: "Terminal",
  log: "Logs",
  volume: "Volumes",
  backup: "Backups",
}

const groupOrder = Object.keys(groupLabels)

export interface PermissionGroup {
  key: string
  label: string
  permissions: PermissionInfo[]
}

export function groupPermissions(permissions: readonly PermissionInfo[]): PermissionGroup[] {
  const groups = new Map<string, PermissionInfo[]>()
  for (const permission of permissions) {
    const key = permission.name.split(":")[0] ?? permission.name
    groups.set(key, [...(groups.get(key) ?? []), permission])
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (groupOrder.indexOf(a) + 1 || 99) - (groupOrder.indexOf(b) + 1 || 99) || a.localeCompare(b))
    .map(([key, list]) => ({ key, label: groupLabels[key] ?? key.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()), permissions: list }))
}

function sentence(text: string): string {
  const trimmed = text.trim()
  return trimmed ? trimmed.charAt(0).toUpperCase() + trimmed.slice(1) : trimmed
}

// Permissions grouped by area, each with a checkbox; a group's own checkbox selects all of it.
export function PermissionChecklist({
  permissions,
  selected,
  onChange,
  disabled = false,
}: {
  permissions: readonly PermissionInfo[]
  selected: ReadonlySet<string>
  onChange: (next: Set<string>) => void
  disabled?: boolean
}) {
  const groups = groupPermissions(permissions)
  const toggle = (names: string[], on: boolean) => {
    const next = new Set(selected)
    for (const name of names) {
      if (on) next.add(name)
      else next.delete(name)
    }
    onChange(next)
  }
  return (
    <div className={styles.groups}>
      {groups.map((group) => {
        const names = group.permissions.map((item) => item.name)
        const count = names.filter((name) => selected.has(name)).length
        const state = count === 0 ? false : count === names.length ? true : "indeterminate"
        return (
          <fieldset key={group.key} className={styles.group}>
            <legend className="visually-hidden">{group.label}</legend>
            <div className={styles.groupHead}>
              <CheckboxField
                label={<span className={styles.groupName}>{group.label}</span>}
                checked={state}
                onCheckedChange={(on) => toggle(names, on)}
                disabled={disabled}
              />
              <span className={styles.count}>
                {count} of {names.length}
              </span>
            </div>
            <div className={styles.items}>
              {group.permissions.map((permission) => (
                <CheckboxField
                  key={permission.name}
                  label={permission.name}
                  mono
                  description={sentence(permission.description)}
                  checked={selected.has(permission.name)}
                  onCheckedChange={(on) => toggle([permission.name], on)}
                  disabled={disabled}
                />
              ))}
            </div>
          </fieldset>
        )
      })}
    </div>
  )
}

// A read-only grouped list, for built-in roles.
export function PermissionList({ permissions, granted }: { permissions: readonly PermissionInfo[]; granted: ReadonlySet<string> }) {
  const groups = groupPermissions(permissions.filter((item) => granted.has(item.name)))
  return (
    <dl className={styles.list}>
      {groups.map((group) => (
        <div key={group.key} className={styles.listRow}>
          <dt className={styles.listTerm}>{group.label}</dt>
          <dd className={styles.listValue}>
            <ul>
              {group.permissions.map((permission) => (
                <li key={permission.name}>
                  <span className="mono">{permission.name}</span>
                  <span className={styles.desc}>{sentence(permission.description)}</span>
                </li>
              ))}
            </ul>
          </dd>
        </div>
      ))}
    </dl>
  )
}
