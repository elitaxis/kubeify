"use client"

import { FolderOpen, LogOut, Settings2, UserRound } from "lucide-react"
import type { Route } from "next"
import { useMemo, type ReactNode } from "react"
import { useRegisterCommands, type PaletteGroup } from "@/components/command/registry"
import { accountNav, instanceSettings, orgSettings, personalSettings } from "@/features/settings/nav"
import { initials } from "@/lib/format"
import { useSession, useSignedInUser } from "@/lib/session"
import { useWorkspace } from "@/lib/workspace"
import { AppShell } from "./app-shell"
import type { Workspace } from "./workspace"

function ShellCommands() {
  const { projects, permissions, instanceAdmin } = useWorkspace()
  const { signOut } = useSession()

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
  useRegisterCommands(settingsGroup)
  useRegisterCommands(accountGroup)
  return null
}

export function LiveShell({ children }: { children: ReactNode }) {
  const user = useSignedInUser()
  const { signOut } = useSession()
  const { org, orgs, selectOrg, projects } = useWorkspace()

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
      account: { name: user.display_name || user.email, email: user.email, initials: initials(user.display_name, user.email) },
      onSignOut: () => void signOut(),
    }),
    [org, orgs, selectOrg, projects, user, signOut],
  )

  return (
    <AppShell workspace={workspace} commands={<ShellCommands />}>
      {children}
    </AppShell>
  )
}
