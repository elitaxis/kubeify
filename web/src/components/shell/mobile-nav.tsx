"use client"

import {
  Drawer,
  DrawerBackdrop,
  DrawerClose,
  DrawerContent,
  DrawerTitle,
  DrawerTrigger,
} from "@ui-sdk/react/drawer"
import { Menu, X } from "lucide-react"
import { useState } from "react"
import { buttonClass } from "@/components/ui/button"
import { ApiStatus } from "./api-status"
import { Brand } from "./brand"
import { SidebarNav } from "./sidebar-nav"
import { UserArea } from "./user-area"
import styles from "./shell.module.css"

const iconButton = buttonClass({ variant: "ghost", iconOnly: true })

export function MobileNav() {
  const [open, setOpen] = useState(false)
  return (
    <Drawer side="start" open={open} onOpenChange={setOpen}>
      <DrawerTrigger className={`${iconButton} ${styles.menuTrigger}`} aria-label="Open navigation">
        <Menu aria-hidden="true" />
      </DrawerTrigger>
      <DrawerBackdrop className={styles.drawerBackdrop} />
      <DrawerContent className={styles.drawer}>
        <div className={styles.drawerHeader}>
          <DrawerTitle className="visually-hidden">Navigation</DrawerTitle>
          <Brand />
          <DrawerClose className={iconButton} aria-label="Close navigation">
            <X aria-hidden="true" />
          </DrawerClose>
        </div>
        <SidebarNav label="Main" onNavigate={() => setOpen(false)} />
        <div className={styles.sidebarFooter}>
          <ApiStatus className={styles.api} />
          <UserArea />
        </div>
      </DrawerContent>
    </Drawer>
  )
}
