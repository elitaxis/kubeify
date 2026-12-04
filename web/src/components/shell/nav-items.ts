import type { Route } from "next"
import { Archive, PanelsTopLeft, Server, SlidersHorizontal, type LucideIcon } from "lucide-react"

export interface NavItem {
  href: Route
  label: string
  icon: LucideIcon
  keywords: string[]
}

export const navItems: readonly NavItem[] = [
  { href: "/projects", label: "Projects", icon: PanelsTopLeft, keywords: ["apps", "environments", "deploy"] },
  { href: "/servers", label: "Servers", icon: Server, keywords: ["nodes", "hosts", "machines", "cluster"] },
  { href: "/backups", label: "Backups", icon: Archive, keywords: ["restore", "snapshots", "destinations"] },
  { href: "/settings", label: "Settings", icon: SlidersHorizontal, keywords: ["preferences", "appearance", "instance"] },
]

// Gallery screen mocks stand in for pages inside these sections, so the sidebar marks them the same way.
const galleryAliases: Record<string, string> = {
  "/_gallery/screens/projects": "/projects",
  "/_gallery/screens/project": "/projects",
  "/_gallery/screens/app": "/projects",
  "/_gallery/screens/deploy-log": "/projects",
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
  return path === href || path.startsWith(`${href}/`)
}
