import type { Route } from "next"
import type { Tone } from "@/components/ui/status"

export interface WorkspaceProject {
  name: string
  href: Route
  // Only projects that need a look carry a dot, with a label for screen readers.
  tone?: Tone
  toneLabel?: string
  // Paths that count as being inside this project.
  paths?: readonly string[]
}

// What the sidebar shows once accounts and orgs exist. The real app has none yet, so it passes nothing.
export interface Workspace {
  org: string
  orgs?: readonly string[]
  projects: readonly WorkspaceProject[]
  serverCount?: number
  account: { name: string; email: string; initials: string }
}
