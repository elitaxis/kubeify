"use client"

import { Drawer, DrawerBackdrop, DrawerClose, DrawerContent, DrawerTitle, DrawerTrigger } from "@ui-sdk/react/drawer"
import { Menu, X } from "lucide-react"
import { useState } from "react"
import { buttonClass } from "@/components/ui/button"
import { ApiStatus } from "./api-status"
import { Brand, BrandMark } from "./brand"
import { SidebarNav } from "./sidebar-nav"
import { UserArea } from "./user-area"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

const iconButton = buttonClass({ variant: "ghost", size: "lg", iconOnly: true })

export function MobileNav({ workspace }: { workspace?: Workspace }) {
  const [open, setOpen] = useState(false)
  return (
    <Drawer side="start" open={open} onOpenChange={setOpen}>
      <DrawerTrigger className={iconButton} aria-label="Open navigation">
        <Menu aria-hidden="true" />
      </DrawerTrigger>
      <DrawerBackdrop className={styles.drawerBackdrop} data-layer="" />
      <DrawerContent className={styles.drawer} data-layer="">
        <div className={styles.drawerHeader}>
          <DrawerTitle className="visually-hidden">Navigation</DrawerTitle>
          {workspace ? (
            <span className={styles.brand} translate="no">
              <BrandMark />
              <span>{workspace.org}</span>
            </span>
          ) : (
            <Brand />
          )}
          <DrawerClose className={iconButton} aria-label="Close navigation">
            <X aria-hidden="true" />
          </DrawerClose>
        </div>
        <SidebarNav label="Main" workspace={workspace} onNavigate={() => setOpen(false)} />
        <div className={styles.sidebarFooter}>
          {workspace ? null : <ApiStatus className={styles.api} />}
          <UserArea account={workspace?.account} onSignOut={workspace?.onSignOut} onNavigate={() => setOpen(false)} />
        </div>
      </DrawerContent>
    </Drawer>
  )
}
