"use client"

import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@ui-sdk/react/menu"
import { MoreHorizontal } from "lucide-react"
import { Fragment } from "react"
import { buttonClass } from "./button-class"
import styles from "./action-menu.module.css"

export interface ActionMenuItem {
  id: string
  label: string
  onSelect: () => void
  danger?: boolean
  disabled?: boolean
  // Starts a new group with a rule above it.
  separated?: boolean
}

// A row's secondary actions behind one "More actions" button. Name it after the row: "Actions for production".
export function ActionMenu({ label, items }: { label: string; items: readonly ActionMenuItem[] }) {
  if (items.length === 0) return null
  return (
    <Menu
      onAction={(value) => {
        items.find((item) => item.id === value)?.onSelect()
      }}
    >
      <MenuTrigger className={buttonClass({ variant: "ghost", size: "sm", iconOnly: true })} aria-label={label}>
        <MoreHorizontal aria-hidden="true" />
      </MenuTrigger>
      <MenuContent className={styles.menu} sideOffset={4} align="end">
        {items.map((item) => (
          <Fragment key={item.id}>
            {item.separated ? <MenuSeparator className={styles.separator} /> : null}
            <MenuItem value={item.id} disabled={item.disabled} className={styles.item} data-danger={item.danger || undefined}>
              {item.label}
            </MenuItem>
          </Fragment>
        ))}
      </MenuContent>
    </Menu>
  )
}
