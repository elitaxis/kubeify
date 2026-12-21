import type { Route } from "next"
import { Archive, Gauge, Hammer, MessagesSquare, PanelsTopLeft, Server, SlidersHorizontal, type LucideIcon } from "lucide-react"

export interface NavItem {
  href: Route
  label: string
  icon: LucideIcon
  keywords: string[]
  // The second key of its `G` chord ("G then P").
  chord: string
}

// Where signed-in people land ("/", after sign-in, the mark and the org crumb).
export const HOME_ROUTE = "/overview" as Route

export const navItems: readonly NavItem[] = [
  { href: "/overview", label: "Overview", icon: Gauge, keywords: ["home", "dashboard", "summary", "attention", "health", "status"], chord: "o" },
  { href: "/projects", label: "Projects", icon: PanelsTopLeft, keywords: ["apps", "environments", "deploy"], chord: "p" },
  { href: "/servers", label: "Servers", icon: Server, keywords: ["nodes", "hosts", "machines", "cluster"], chord: "s" },
  { href: "/builds", label: "Builds", icon: Hammer, keywords: ["build", "cache", "insights", "analytics", "buildkit", "history"], chord: "u" },
  { href: "/backups", label: "Backups", icon: Archive, keywords: ["restore", "snapshots", "destinations"], chord: "b" },
  { href: "/chat", label: "AI chat", icon: MessagesSquare, keywords: ["assistant", "model", "openrouter", "openai", "conversations"], chord: "c" },
  { href: "/settings", label: "Settings", icon: SlidersHorizontal, keywords: ["preferences", "appearance", "instance"], chord: "," },
]

export function chordLabel(key: string): string {
  return key === "," ? "comma" : key.toUpperCase()
}

// Gallery screen mocks stand in for pages inside these sections, so the rail marks them the same way.
const galleryAliases: Record<string, string> = {
  "/_gallery/screens/overview": "/overview",
  "/_gallery/screens/projects": "/projects",
  "/_gallery/screens/project": "/projects",
  "/_gallery/screens/app": "/projects",
  "/_gallery/screens/deploy-log": "/projects",
  "/_gallery/screens/resource-sample": "/projects",
  "/_gallery/screens/deployment-sample": "/projects",
  "/_gallery/screens/servers": "/servers",
  "/_gallery/screens/server": "/servers",
  "/_gallery/screens/server-pool": "/servers",
  "/_gallery/screens/server-host": "/servers",
  "/_gallery/screens/backups-sample": "/backups",
  "/_gallery/screens/backup-sample": "/backups",
  "/_gallery/screens/resource-backups-sample": "/backups",
  "/_gallery/screens/self-backup-sample": "/backups",
}

export function isCurrentPath(pathname: string, href: string): boolean {
  const path = galleryAliases[pathname] ?? pathname
  // Resources and deployments live inside projects.
  if (href === "/projects" && path.startsWith("/resources/")) return true
  return path === href || path.startsWith(`${href}/`)
}
