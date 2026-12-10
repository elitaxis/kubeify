"use client"

import Link from "next/link"
import type { ReactNode } from "react"
import { BaseCommands } from "@/components/command/base-commands"
import { CommandPalette, CommandPaletteTrigger } from "@/components/command/command-palette"
import { CommandRegistryProvider } from "@/components/command/registry"
import { ToastViewport } from "@/components/ui/toast"
import { AgentBridge } from "./agent-bridge"
import { ApiStatus } from "./api-status"
import { AttentionProvider } from "./attention-context"
import { BrandMark } from "./brand"
import { HOME_ROUTE } from "./nav-items"
import { ShellActionsProvider } from "./shell-actions"
import { ApprovalsIndicator, ShellShortcuts } from "./shell-shortcuts"
import { RailNav, SidebarToggle, TabBar } from "./sidebar-nav"
import { TopbarSlotProvider, useTopbarSlots } from "./topbar-slot"
import { UserArea } from "./user-area"
import { orgOptions, type Workspace } from "./workspace"
import { WorkspaceSwitcher } from "./workspace-switcher"
import styles from "./shell.module.css"

// The sidebar (labeled, or a 56px icon rail when collapsed) beside a 48px top bar: org / page crumbs on the left,
// the page's own controls, the approvals indicator and search on the right. Phones swap the sidebar for a tab bar
// at the bottom.
export function AppShell({ children, workspace, commands }: { children: ReactNode; workspace?: Workspace; commands?: ReactNode }) {
  const [slots, { start: startSlot, end: endSlot }] = useTopbarSlots()
  return (
    <CommandRegistryProvider>
      <AttentionProvider entries={workspace?.attention}>
        <ShellActionsProvider>
          <BaseCommands />
          {commands}
          <AgentBridge />
          <TopbarSlotProvider slots={slots}>
            <CommandPalette>
              <a href="#main" className={styles.skipLink} data-modal-inert="">
                Skip to content
              </a>
              <div className={styles.shell}>
                <aside id="sidebar" className={styles.rail} aria-label="Sidebar" data-shell-chrome="">
                  {workspace ? (
                    <WorkspaceSwitcher org={workspace.org} orgs={orgOptions(workspace)} currentId={workspace.currentOrgId} onSelect={workspace.onSelectOrg} />
                  ) : (
                    <Link href={HOME_ROUTE} className={styles.org} aria-label="Kubeify" translate="no">
                      <BrandMark />
                      <span className={`${styles.orgName} ${styles.railText}`} aria-hidden="true">
                        Kubeify
                      </span>
                    </Link>
                  )}
                  <RailNav workspace={workspace} />
                  <div className={styles.railFooter}>
                    <ApiStatus quiet className={styles.apiStatus} textClassName={styles.railText} />
                    <div className={styles.footRow}>
                      <UserArea account={workspace?.account} onSignOut={workspace?.onSignOut} version={workspace?.version} />
                      <SidebarToggle />
                    </div>
                  </div>
                </aside>
                <header className={styles.topbar} data-shell-chrome="">
                  <Link href={HOME_ROUTE} className={styles.phoneMark} aria-label={workspace?.org ?? "Kubeify"} translate="no">
                    <BrandMark />
                  </Link>
                  <div className={styles.crumbRow}>
                    <Link href={HOME_ROUTE} className={styles.orgCrumb} translate="no">
                      {workspace?.org ?? "Kubeify"}
                    </Link>
                    <div ref={startSlot} className={styles.slotStart} />
                  </div>
                  <div ref={endSlot} className={styles.slotEnd} />
                  <ApprovalsIndicator workspace={workspace} />
                  <CommandPaletteTrigger variant="topbar" />
                  <span className={styles.phoneAccount}>
                    <UserArea account={workspace?.account} onSignOut={workspace?.onSignOut} version={workspace?.version} placement="bar" />
                  </span>
                </header>
                <main id="main" tabIndex={-1} className={styles.main}>
                  {children}
                </main>
                <TabBar workspace={workspace} />
              </div>
            </CommandPalette>
          </TopbarSlotProvider>
          <ShellShortcuts workspace={workspace} />
          <ToastViewport />
        </ShellActionsProvider>
      </AttentionProvider>
    </CommandRegistryProvider>
  )
}
