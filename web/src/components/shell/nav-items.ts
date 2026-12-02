import type { Route } from "next"
import { DatabaseBackup, FolderKanban, Server, Settings, type LucideIcon } from "lucide-react"

export interface NavItem {
  href: Route
  label: string
  icon: LucideIcon
  keywords: string[]
}

export const navItems: readonly NavItem[] = [
  { href: "/projects", label: "Projects", icon: FolderKanban, keywords: ["apps", "environments", "deploy"] },
  { href: "/servers", label: "Servers", icon: Server, keywords: ["nodes", "hosts", "machines", "cluster"] },
  { href: "/backups", label: "Backups", icon: DatabaseBackup, keywords: ["restore", "snapshots", "destinations"] },
  { href: "/settings", label: "Settings", icon: Settings, keywords: ["preferences", "appearance", "instance"] },
]

// Gallery screen mocks stand in for pages inside these sections, so the rail marks them the same way.
const galleryAliases: Record<string, string> = {
  "/_gallery/screens/server": "/servers",
  "/_gallery/screens/project": "/projects",
  "/_gallery/screens/app": "/projects",
  "/_gallery/screens/deploy-log": "/projects",
}

export function isCurrentPath(pathname: string, href: string): boolean {
  const path = galleryAliases[pathname] ?? pathname
  return path === href || path.startsWith(`${href}/`)
}
