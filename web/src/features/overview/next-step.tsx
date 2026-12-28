import { EmptyState } from "@/components/ui/empty-state"
import { newLink } from "@/features/create/model"
import type { Project, Server } from "@/lib/api/types"
import type { AppLink } from "@/lib/links"

export interface NextStepProps {
  projects: readonly Project[] | undefined
  // null: the person can't see the server pool.
  servers: readonly Server[] | null | undefined
  needsServer?: boolean
  // What the person may do; left out without the permission.
  onNewProject?: () => void
  addServerLink?: AppLink
  canAddApps?: boolean
}

// Whether any project may hold something. A project without a summary counts: nothing says it's empty.
export function hasApps(projects: readonly Project[]): boolean {
  return projects.some((project) => !project.summary || project.summary.resources > 0)
}

// The one thing to do next until something can run: a server, then a project, then an app. Nothing while the answers
// are loading or unknown, and nothing once there's an app.
export function NextStep({ projects, servers, needsServer, onNewProject, addServerLink, canAddApps = false }: NextStepProps) {
  if (!projects || hasApps(projects) || servers === undefined) return null

  if (servers && (needsServer ?? servers.length === 0)) {
    const buildsOnly = servers.length > 0
    if (addServerLink) {
      return (
        <EmptyState id="overview-next" title={buildsOnly ? "Add a server for apps" : "Add a server first"} action={{ label: "Add server", link: addServerLink }}>
          {buildsOnly ? "The servers here only build apps. Connect a Linux server to run apps and databases." : "Connect a Linux server you own or rent to run apps and databases."}
        </EmptyState>
      )
    }
    const startProject = projects.length === 0 && onNewProject
    return (
      <EmptyState id="overview-next" title={buildsOnly ? "No servers for apps yet" : "No servers yet"} action={startProject ? { label: "Create project", onAction: startProject, secondary: true } : undefined}>
        {buildsOnly ? "The servers here only build apps. " : ""}Ask a Kubeify admin to add a server for apps and databases.
      </EmptyState>
    )
  }

  if (projects.length === 0) {
    return onNewProject ? (
      <EmptyState id="overview-next" title="Create your first project" action={{ label: "Create project", onAction: onNewProject }}>
        A project keeps an app and what it needs, such as its database, in one place.
      </EmptyState>
    ) : (
      <EmptyState id="overview-next" title="No projects yet">
        Projects you can open will appear here. Ask an organization admin to create one or give you access.
      </EmptyState>
    )
  }

  if (!canAddApps) return null
  // The project made last is the one being set up.
  const project = projects.reduce((latest, item) => (item.created_at > latest.created_at ? item : latest))
  return (
    <EmptyState id="overview-next" title="Add your first app" action={{ label: "Choose what to add", link: newLink(project.id, { step: "list" }) }}>
      Put an app or a database in <span translate="no">{project.name}</span> to get it running.
    </EmptyState>
  )
}
