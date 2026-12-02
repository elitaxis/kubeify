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

export function isCurrentPath(pathname: string, href: string): boolean {
  return pathname === href || pathname.startsWith(`${href}/`)
}
