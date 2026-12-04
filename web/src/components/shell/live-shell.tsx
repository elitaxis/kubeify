"use client"

import { FolderOpen, GitBranch, LogOut, Plus, Server as ServerIcon, Settings2, ShieldCheck, UserRound } from "lucide-react"
import type { Route } from "next"
import { useMemo, type ReactNode } from "react"
import { useRegisterCommands, type PaletteGroup } from "@/components/command/registry"
import { useBackupCommands } from "@/features/backups/commands"
import { approvalsHref } from "@/features/deploy-controls/model"
import { useActionableCount } from "@/features/deploy-controls/requests"
import { requestAddServer } from "@/features/servers/add-intent"
import { accountNav, instanceSettings, orgSettings, personalSettings } from "@/features/settings/nav"
import type { Server } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { initials } from "@/lib/format"
import { useSession, useSignedInUser } from "@/lib/session"
import { useWorkspace } from "@/lib/workspace"
import { AppShell } from "./app-shell"
import type { Workspace } from "./workspace"

function ShellCommands({ servers }: { servers: readonly Server[] }) {
  const { projects, permissions, instanceAdmin } = useWorkspace()
  const { signOut } = useSession()
  const canAddServer = permissions.data?.instance_permissions.includes("instance:servers") ?? false

  const serverGroup = useMemo<PaletteGroup | null>(
    () =>
      servers.length === 0 && !canAddServer
        ? null
        : {
            id: "servers",
            label: "Servers",
            order: 15,
            commands: [
              ...servers.map((server) => ({
                kind: "link" as const,
                id: `server:${server.id}`,
                label: server.name,
                href: `/servers/${server.id}` as Route,
                icon: ServerIcon,
                keywords: [server.hostname, ...Object.entries(server.labels).map(([key, value]) => `${key}=${value}`)],
              })),
              ...(canAddServer
                ? [
                    {
                      kind: "action" as const,
                      id: "server:add",
                      label: "Add server",
                      icon: Plus,
                      keywords: ["join", "enroll", "connect"],
                      run: ({ navigate }: { navigate: (href: Route) => void }) => {
                        requestAddServer()
                        navigate("/servers" as Route)
                      },
                    },
                  ]
                : []),
            ],
          },
    [servers, canAddServer],
  )

  const projectGroup = useMemo<PaletteGroup | null>(
    () =>
      projects.length === 0
        ? null
        : {
            id: "projects",
            label: "Projects",
            order: 10,
            commands: projects.map((project) => ({
              kind: "link",
              id: `project:${project.id}`,
              label: project.name,
              href: `/projects/${project.id}` as Route,
              icon: FolderOpen,
              keywords: [project.slug],
            })),
          },
    [projects],
  )

  const deployGroup = useMemo<PaletteGroup>(
    () => ({
      id: "deploy-controls",
      label: "Deploy controls",
      order: 12,
      commands: [
        { kind: "link" as const, id: "approvals", label: "Approvals inbox", href: approvalsHref, icon: ShieldCheck, keywords: ["approve", "reject", "deployment requests", "protected", "waiting"] },
        ...(permissions.can("provider:manage")
          ? [{ kind: "link" as const, id: "github:connect", label: "Connect GitHub", href: "/settings/integrations/github" as Route, icon: GitBranch, keywords: ["github app", "integration", "push to deploy"] }]
          : []),
        { kind: "link" as const, id: "runtime-policy", label: "Organization runtime policy", href: "/settings/runtime-policy" as Route, icon: ShieldCheck, keywords: ["privileged", "root", "digest", "policy"] },
      ],
    }),
    [permissions],
  )

  const settingsGroup = useMemo<PaletteGroup>(() => {
    const groups = [orgSettings, ...(instanceAdmin ? [instanceSettings] : []), personalSettings]
    return {
      id: "settings",
      label: "Settings",
      order: 20,
      commands: groups.flatMap((group) =>
        group.items
          .filter((item) => !item.permission || permissions.can(item.permission))
          .map((item) => ({
            kind: "link" as const,
            id: `settings:${item.href}`,
            label: group === instanceSettings && !item.label.startsWith("Instance") ? `Instance: ${item.label}` : item.label,
            href: item.href,
            icon: Settings2,
            keywords: item.keywords,
          })),
      ),
    }
  }, [instanceAdmin, permissions])

  const accountGroup = useMemo<PaletteGroup>(
    () => ({
      id: "account",
      label: "Account",
      order: 30,
      commands: [
        ...accountNav.items.map((item) => ({
          kind: "link" as const,
          id: `account:${item.href}`,
          label: item.href === "/account" ? "Account profile" : item.label,
          href: item.href,
          icon: UserRound,
          keywords: item.keywords,
        })),
        { kind: "action" as const, id: "account:sign-out", label: "Sign out", icon: LogOut, keywords: ["log out", "logout"], run: () => signOut() },
      ],
    }),
    [signOut],
  )

  useRegisterCommands(projectGroup)
  useRegisterCommands(deployGroup)
  useRegisterCommands(serverGroup)
  useRegisterCommands(settingsGroup)
  useRegisterCommands(accountGroup)
  useBackupCommands({ canAddDestination: permissions.can("provider:manage"), instanceAdmin })
  return null
}

export function LiveShell({ children }: { children: ReactNode }) {
  const user = useSignedInUser()
  const { signOut } = useSession()
  const { org, orgs, selectOrg, projects } = useWorkspace()
  // Same key as the servers page, which polls it, so the count follows along.
  const serverList = useApi<Server[]>("/servers")
  const servers = useMemo(() => serverList.data?.filter((server) => !server.removed_at) ?? [], [serverList.data])
  const approvals = useActionableCount()

  const workspace = useMemo<Workspace>(
    () => ({
      org: org?.name ?? "Kubeify",
      orgs: orgs.map((item) => ({ id: item.id, name: item.name })),
      currentOrgId: org?.id,
      onSelectOrg: selectOrg,
      projects: projects.map((project) => ({
        id: project.id,
        name: project.name,
        href: `/projects/${project.id}` as Route,
        paths: [`/projects/${project.id}`],
      })),
      serverCount: servers.length > 0 ? servers.length : undefined,
      approvals: { count: approvals, href: approvalsHref },
      account: { name: user.display_name || user.email, email: user.email, initials: initials(user.display_name, user.email) },
      onSignOut: () => void signOut(),
    }),
    [org, orgs, selectOrg, projects, servers.length, approvals, user, signOut],
  )

  return (
    <AppShell workspace={workspace} commands={<ShellCommands servers={servers} />}>
      {children}
    </AppShell>
  )
}
