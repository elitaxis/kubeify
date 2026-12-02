import type { ReactNode } from "react"
import { BaseCommands } from "@/components/command/base-commands"
import { CommandPalette } from "@/components/command/command-palette"
import { CommandRegistryProvider } from "@/components/command/registry"
import { ToastViewport } from "@/components/ui/toast"
import { AgentBridge } from "./agent-bridge"
import { ApiStatus } from "./api-status"
import { Brand } from "./brand"
import { MobileNav } from "./mobile-nav"
import { SidebarNav } from "./sidebar-nav"
import { UserArea } from "./user-area"
import styles from "./shell.module.css"

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <CommandRegistryProvider>
      <BaseCommands />
      <AgentBridge />
      <a href="#main" className={styles.skipLink}>
        Skip to content
      </a>
      <div className={styles.shell}>
        <aside className={styles.sidebar} aria-label="Sidebar">
          <div className={styles.sidebarInner}>
            <div className={styles.sidebarHeader}>
              <Brand />
            </div>
            <SidebarNav label="Main" />
            <div className={styles.sidebarFooter}>
              <ApiStatus className={styles.api} />
              <UserArea />
            </div>
          </div>
        </aside>
        <div className={styles.column}>
          <header className={styles.header}>
            <MobileNav />
            <div className={styles.headerBrand}>
              <Brand />
            </div>
            <div className={styles.headerSearch}>
              <CommandPalette />
            </div>
          </header>
          <main id="main" tabIndex={-1} className={styles.main}>
            {children}
          </main>
        </div>
      </div>
      <ToastViewport />
    </CommandRegistryProvider>
  )
}
