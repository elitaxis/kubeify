import Link from "next/link"
import type { ReactNode } from "react"
import { BaseCommands } from "@/components/command/base-commands"
import { CommandPalette, CommandPaletteTrigger } from "@/components/command/command-palette"
import { CommandRegistryProvider } from "@/components/command/registry"
import { ToastViewport } from "@/components/ui/toast"
import { AgentBridge } from "./agent-bridge"
import { ApiStatus } from "./api-status"
import { Brand, BrandMark } from "./brand"
import { MobileNav } from "./mobile-nav"
import { SidebarNav } from "./sidebar-nav"
import { UserArea } from "./user-area"
import { orgOptions, type Workspace } from "./workspace"
import { WorkspaceSwitcher } from "./workspace-switcher"
import styles from "./shell.module.css"

export function AppShell({ children, workspace, commands }: { children: ReactNode; workspace?: Workspace; commands?: ReactNode }) {
  return (
    <CommandRegistryProvider>
      <BaseCommands />
      {commands}
      <AgentBridge />
      <CommandPalette>
        <a href="#main" className={styles.skipLink}>
          Skip to content
        </a>
        <div className={styles.shell}>
          <aside className={styles.sidebar} aria-label="Sidebar">
            <div className={styles.sidebarInner}>
              {workspace ? (
                <WorkspaceSwitcher org={workspace.org} orgs={orgOptions(workspace)} currentId={workspace.currentOrgId} onSelect={workspace.onSelectOrg} />
              ) : (
                <Brand className={styles.org} />
              )}
              <CommandPaletteTrigger variant="sidebar" />
              <SidebarNav label="Main" workspace={workspace} />
              <div className={styles.sidebarFooter}>
                {workspace ? null : <ApiStatus className={styles.api} />}
                <UserArea account={workspace?.account} onSignOut={workspace?.onSignOut} />
              </div>
            </div>
          </aside>
          <div className={styles.column}>
            <header className={styles.mobileBar}>
              <Link href="/projects" className={styles.brand} translate="no">
                <BrandMark />
                <span>{workspace?.org ?? "Kubeify"}</span>
              </Link>
              <div className={styles.mobileActions}>
                <CommandPaletteTrigger variant="icon" />
                <MobileNav workspace={workspace} />
              </div>
            </header>
            <main id="main" tabIndex={-1} className={styles.main}>
              {children}
            </main>
          </div>
        </div>
      </CommandPalette>
      <ToastViewport />
    </CommandRegistryProvider>
  )
}
