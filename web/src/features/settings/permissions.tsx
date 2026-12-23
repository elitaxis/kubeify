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
  settings: "Deploy controls",
  provider: "Integrations",
  notification: "Notifications",
  server: "Servers",
  host_shell: "Server terminal",
  project: "Projects",
  environment: "Environments",
  resource: "Resources",
  env: "Variables",
  deploy: "Deploys",
  domain: "Domains",
  custom_hostname: "Customer domains",
  terminal: "Terminal",
  log: "Logs",
  volume: "Storage",
  backup: "Backups",
  instance: "Kubeify",
}

const groupOrder = Object.keys(groupLabels)

// What each permission lets someone do, verb first, and the one consequence worth saying (where there is one).
// The id stays the value that is sent to the API; people never need to read it. A permission the API adds later
// falls back to the API's own description.
const permissionText: Record<string, { label: string; hint?: string }> = {
  "org:read": { label: "See the organization" },
  "org:manage": { label: "Rename the organization and change its profile" },
  "org:delete": { label: "Delete the organization and everything in it", hint: "Owners only." },
  "owner:manage": { label: "Grant, change or remove the Owner role", hint: "Owners only." },
  "member:read": { label: "See members, their roles and pending invites" },
  "member:manage": { label: "Invite and remove members and change their roles", hint: "They can only give roles that stay within their own permissions." },
  "role:manage": { label: "Create, edit and delete custom roles" },
  "audit:read": { label: "See and export the audit log" },
  "notification:manage": { label: "Manage notification channels and organization-wide notification rules" },
  "settings:manage": { label: "Manage deploy controls", hint: "Safety rules, limits, protected environments, approvals, deploy freezes and allowed sources." },
  "provider:manage": { label: "Manage integrations and their credentials", hint: "GitHub apps, image registries, DNS providers and backup destinations." },
  "server:read": { label: "See servers and their health" },
  "server:manage": { label: "Manage servers", hint: "Labels, maintenance, updates and freeing up disk space." },
  "host_shell:open": { label: "Open a server terminal", hint: "Full administrator access to the server. Recorded in the audit log." },
  "project:create": { label: "Create projects" },
  "project:read": { label: "See projects and their environments" },
  "project:update": { label: "Rename and edit projects" },
  "project:delete": { label: "Delete and restore projects" },
  "environment:create": { label: "Create environments" },
  "environment:update": { label: "Rename and edit environments", hint: "Protecting an environment also needs “Manage deploy controls”." },
  "environment:delete": { label: "Delete and restore environments" },
  "resource:read": { label: "See apps, databases and their deploys", hint: "Also background services, scheduled jobs and storage." },
  "resource:create": { label: "Create apps, databases and storage", hint: "Also background services and scheduled jobs." },
  "resource:update": { label: "Change how resources run", hint: "Source, build, health checks, limits and number of copies." },
  "resource:delete": { label: "Delete and restore resources" },
  "resource:operate": { label: "Start, stop, restart and scale" },
  "env:read": { label: "See variables", hint: "Secret values stay hidden." },
  "env:read_secret": { label: "See secret values and credentials", hint: "Every time someone does, it is recorded in the audit log." },
  "env:write": { label: "Change variables", hint: "Create, change and delete variables and variable groups." },
  "deploy:create": { label: "Deploy and redeploy" },
  "deploy:approve": { label: "Approve deploys to protected environments", hint: "Never their own." },
  "deploy:rollback": { label: "Roll back to an earlier deploy" },
  "deploy:cancel": { label: "Cancel running and waiting deploys" },
  "deploy:override_freeze": { label: "Deploy during a deploy freeze", hint: "They must give a reason, and it is recorded in the audit log." },
  "deploy:emergency_rollback": { label: "Roll back without approval", hint: "Also during a deploy freeze. They must give a reason, and it is recorded in the audit log." },
  "domain:manage": { label: "Manage domains", hint: "Also redirects, access rules and HTTPS certificates." },
  "custom_hostname:manage": { label: "Manage customer domains", hint: "What an app’s own API token needs to let its customers bring their domains (Cloudflare for SaaS)." },
  "log:read": { label: "See live and past logs" },
  "terminal:open": { label: "Open a terminal in an app", hint: "Recorded in the audit log." },
  "volume:read": { label: "Browse files in storage" },
  "volume:write": { label: "Upload, edit and delete files in storage" },
  "backup:read": { label: "See backups and their status" },
  "backup:create": { label: "Run backups now" },
  "backup:restore": { label: "Restore backups", hint: "Including over live data." },
  "backup:manage": { label: "Manage backup schedules", hint: "Also how long to keep backups, and deleting them." },
  "instance:settings": { label: "Change Kubeify settings", hint: "Sign-up mode, recovery window and audit log retention." },
  "instance:auth_providers": { label: "Manage sign-in providers", hint: "Password rules, passkeys, OAuth and OIDC." },
  "instance:mail": { label: "Manage email and send test emails" },
  "instance:update": { label: "Update Kubeify and choose its update channel" },
  "instance:servers": { label: "Manage the server pool", hint: "Join tokens, adding and removing servers." },
  "instance:orgs": { label: "Create and see every organization" },
  "instance:users": { label: "Disable and delete user accounts, and make people Kubeify admins" },
  "instance:audit": { label: "See and export the Kubeify audit log" },
  "instance:keys": { label: "Rotate encryption keys" },
}

export function permissionLabel(permission: PermissionInfo): string {
  return permissionText[permission.name]?.label ?? sentence(permission.description)
}

function permissionHint(permission: PermissionInfo): string | undefined {
  const known = permissionText[permission.name]
  return known ? known.hint : undefined
}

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
                  label={permissionLabel(permission)}
                  description={permissionHint(permission)}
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
                  <span>{permissionLabel(permission)}</span>
                  {permissionHint(permission) ? <span className={styles.desc}>{permissionHint(permission)}</span> : null}
                </li>
              ))}
            </ul>
          </dd>
        </div>
      ))}
    </dl>
  )
}
