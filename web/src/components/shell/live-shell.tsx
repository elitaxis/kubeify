import { Box, Clock, Cog, Database, FolderOpen, GitBranch, HardDrive, LogOut, Plus, Server as ServerIcon, Settings2, ShieldCheck, UserRound, type LucideIcon } from "lucide-react"
import { useMemo, useState, type ReactNode } from "react"
import { CatalogCommands, usePaletteOpen, useRegisterCommands, type PaletteCommand, type PaletteGroup } from "@/components/command/registry"
import { useAttention } from "@/features/attention/use-attention"
import { useBackupCommands } from "@/features/backups/commands"
import { approvalsLink } from "@/features/deploy-controls/model"
import { useActionableCount } from "@/features/deploy-controls/requests"
import { requestAddServer } from "@/features/servers/add-intent"
import { accountNav, instanceSettings, orgSettings, visibleItems } from "@/features/settings/nav"
import type { ItemList, Project, ProjectDetail, Resource, ResourceKind, Server, VersionResponse } from "@/lib/api/types"
import { useApi, useApiMany } from "@/lib/data"
import { initials } from "@/lib/format"
import { useSession, useSignedInUser } from "@/lib/session"
import { useWorkspace } from "@/lib/workspace"
import { linkTo, type AppLink, type StaticPath } from "@/lib/links"
import { AppShell } from "./app-shell"
import type { Workspace } from "./workspace"

const kindIcons: Record<ResourceKind, LucideIcon> = { app: Box, service: Cog, cron: Clock, database: Database, volume: HardDrive }

// Every resource the person can see, for the palette: each project's environments, then each environment's
// resources (the same keys the canvas reads, so they share one cache). There's no org-wide list in the API,
// so this loads only once the palette has been opened, a few requests at a time.
function useResourceCommands(projects: readonly Project[]): PaletteGroup | null {
  const open = usePaletteOpen()
  const [wanted, setWanted] = useState(false)
  if (open && !wanted) setWanted(true)
  const detailKeys = useMemo(() => (wanted ? projects.map((project) => `/projects/${project.id}`) : []), [wanted, projects])
  const details = useApiMany<ProjectDetail>(detailKeys)
  const environments = projects.flatMap((project) => (details.get(`/projects/${project.id}`)?.data?.environments ?? []).map((environment) => ({ project, environment })))
  const resourceKeys = environments.map(({ environment }) => `/environments/${environment.id}/resources`)
  const lists = useApiMany<ItemList<Resource>>(resourceKeys)
  const signature = environments.map(({ environment }) => {
    const items = lists.get(`/environments/${environment.id}/resources`)?.data?.items ?? []
    return `${environment.id}:${items.map((item) => `${item.id}/${item.name}/${item.slug}`).join(",")}`
  })
  const key = `${signature.join("|")}#${projects.map((project) => project.name).join(",")}`
  return useMemo<PaletteGroup | null>(() => {
    const commands: PaletteCommand[] = environments.flatMap(({ project, environment }) =>
      (lists.get(`/environments/${environment.id}/resources`)?.data?.items ?? []).map((resource) => ({
        kind: "link" as const,
        id: `resource:${resource.id}`,
        label: resource.name,
        hint: `${project.name} · ${environment.name}`,
        link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id }, search: { environment: environment.slug, resource: resource.slug } }),
        icon: kindIcons[resource.kind],
        keywords: [resource.slug, resource.kind, project.slug],
        // On its own canvas the page registers "open:<id>", which opens the panel in place.
        yieldsTo: `open:${resource.id}`,
      })),
    )
    return commands.length ? { id: "resources", label: "Resources", order: 11, commands } : null
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `key` stands for the loaded lists
  }, [key])
}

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
                link: linkTo({ to: "/servers/$serverId", params: { serverId: server.id } }),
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
                      keywords: ["join", "connect", "new server"],
                      run: ({ navigate }: { navigate: (link: AppLink) => void }) => {
                        requestAddServer()
                        navigate({ to: "/servers" })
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
              link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }),
              icon: FolderOpen,
              keywords: [project.slug],
            })),
          },
    [projects],
  )

  const resourceGroup = useResourceCommands(projects)

  const deployGroup = useMemo<PaletteGroup>(
    () => ({
      id: "deploy-controls",
      label: "Deploys",
      order: 12,
      commands: [
        { kind: "link" as const, id: "approvals", label: "Approvals", link: approvalsLink, icon: ShieldCheck, keywords: ["approve", "reject", "inbox", "deploy requests", "protected", "waiting"] },
        ...(permissions.can("provider:manage")
          ? [{ kind: "link" as const, id: "github:connect", label: "Connect GitHub", link: linkTo({ to: "/settings/integrations/github" }), icon: GitBranch, keywords: ["github app", "integration", "push to deploy"] }]
          : []),
      ],
    }),
    [permissions],
  )

  // Every settings page the person can open, tabs included ("Audit log" opens Security's tab); instance pages
  // read "Kubeify: …".
  const settingsGroup = useMemo<PaletteGroup>(() => {
    const org = visibleItems(orgSettings.items, permissions.can).flatMap((item) => item.tabs ?? [item])
    // A page's first tab is the page itself; its other tabs are commands of their own.
    const instance = instanceAdmin ? instanceSettings.items.flatMap((item) => [item, ...(item.tabs ?? []).filter((tab) => tab.to !== item.to)]) : []
    const command = (to: StaticPath, label: string, keywords?: string[]) => ({ kind: "link" as const, id: `settings:${to}`, label, link: linkTo({ to }), icon: Settings2, keywords })
    return {
      id: "settings",
      label: "Settings",
      order: 20,
      commands: [
        ...org.map((item) => command(item.to, item.to === "/settings" ? "Settings overview" : item.label, item.keywords)),
        command("/settings/org", "Organization", ["rename", "delete organization", "general", "name", "short name"]),
        ...instance.map((item) => command(item.to, item.label === "Overview" ? "Kubeify" : `Kubeify: ${item.label}`, item.keywords)),
      ],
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
          id: `account:${item.to}`,
          label: item.to === "/account" ? "Account profile" : item.label,
          link: linkTo({ to: item.to }),
          icon: UserRound,
          keywords: item.keywords,
        })),
        { kind: "action" as const, id: "account:sign-out", label: "Sign out", icon: LogOut, keywords: ["log out", "logout"], run: () => signOut() },
      ],
    }),
    [signOut],
  )

  useRegisterCommands(projectGroup)
  useRegisterCommands(resourceGroup)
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
  const version = useApi<VersionResponse>("/version")
  const { entries: attention } = useAttention()

  const workspace = useMemo<Workspace>(
    () => ({
      org: org?.name ?? "Kubeify",
      orgs: orgs.map((item) => ({ id: item.id, name: item.name })),
      currentOrgId: org?.id,
      onSelectOrg: selectOrg,
      projects: projects.map((project) => ({
        id: project.id,
        name: project.name,
        link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }),
        paths: [`/projects/${project.id}`],
      })),
      serverCount: servers.length > 0 ? servers.length : undefined,
      approvals: { count: approvals, link: approvalsLink },
      attention,
      account: { name: user.display_name || user.email, email: user.email, initials: initials(user.display_name, user.email) },
      version: version.data?.version,
      onSignOut: () => void signOut(),
    }),
    [org, orgs, selectOrg, projects, servers.length, approvals, attention, user, signOut, version.data?.version],
  )

  return (
    <AppShell
      workspace={workspace}
      commands={
        <CatalogCommands>
          <ShellCommands servers={servers} />
        </CatalogCommands>
      }
    >
      {children}
    </AppShell>
  )
}
