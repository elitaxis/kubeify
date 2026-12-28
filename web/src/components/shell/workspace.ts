import type { Tone } from "@/components/ui/status"
import type { AppLink } from "@/lib/links"
import type { AttentionEntry } from "./attention"

export interface WorkspaceProject {
  // Stable identity (names can repeat across renames); falls back to `href`.
  id?: string
  name: string
  link: AppLink
  // Only projects that need a look carry a dot, with a label for screen readers.
  tone?: Tone
  toneLabel?: string
  // Paths that count as being inside this project.
  paths?: readonly string[]
}

export interface WorkspaceOrg {
  id: string
  name: string
}

// What the sidebar shows: the org, its projects and the signed-in person.
export interface Workspace {
  org: string
  // Every org the person belongs to; the switcher appears only when there is more than one.
  orgs?: readonly (string | WorkspaceOrg)[]
  currentOrgId?: string
  onSelectOrg?: (id: string) => void
  projects: readonly WorkspaceProject[]
  serverCount?: number
  // Deployment requests the person can decide now; listed under Projects while any wait.
  approvals?: { count: number; link: AppLink }
  account: { name: string; email: string; initials: string }
  // Things to look at, marked in the sidebar and sub-navigation (see attention.ts).
  attention?: readonly AttentionEntry[]
  // The Kubeify server's version, shown at the foot of the account menu.
  version?: string
  // Turns the account into a menu (Account, Sign out).
  onSignOut?: () => void
}

export function orgOptions(workspace: Workspace): WorkspaceOrg[] {
  return (workspace.orgs ?? [workspace.org]).map((org) => (typeof org === "string" ? { id: org, name: org } : org))
}
