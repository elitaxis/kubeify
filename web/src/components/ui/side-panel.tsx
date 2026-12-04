"use client"

import { Drawer, DrawerBackdrop, DrawerClose, DrawerContent, DrawerDescription, DrawerTitle } from "@ui-sdk/react/drawer"
import { X } from "lucide-react"
import type { ReactNode } from "react"
import { buttonClass } from "./button-class"
import styles from "./side-panel.module.css"

export interface SidePanelProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  description?: ReactNode
  children: ReactNode
}

// Details of one row, beside the list it came from: an audit entry, a log line.
export function SidePanel({ open, onOpenChange, title, description, children }: SidePanelProps) {
  return (
    <Drawer side="end" open={open} onOpenChange={onOpenChange}>
      <DrawerBackdrop className={styles.backdrop} data-layer="" />
      <DrawerContent className={styles.panel} data-layer="">
        <div className={styles.header}>
          <div className={styles.heading}>
            <DrawerTitle className={styles.title}>{title}</DrawerTitle>
            {description ? <DrawerDescription className={styles.description}>{description}</DrawerDescription> : null}
          </div>
          <DrawerClose className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Close">
            <X aria-hidden="true" />
          </DrawerClose>
        </div>
        <div className={styles.body}>{children}</div>
      </DrawerContent>
    </Drawer>
  )
}
