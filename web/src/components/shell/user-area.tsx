"use client"

import { Menu, MenuContent, MenuGroup, MenuGroupLabel, MenuItem, MenuSeparator, MenuTrigger } from "@ui-sdk/react/menu"
import { UserRound } from "lucide-react"
import Link from "next/link"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

// The signed-in person as an avatar: at the bottom of the rail, at the end of the phone bar.
export function UserArea({ account, onSignOut, placement = "rail" }: { account?: Workspace["account"]; onSignOut?: () => void; placement?: "rail" | "bar" }) {
  if (account && onSignOut) {
    return (
      <Menu onAction={(value) => (value === "sign-out" ? onSignOut() : undefined)}>
        <MenuTrigger className={styles.accountButton}>
          <span className={styles.avatar} aria-hidden="true">
            {account.initials}
          </span>
          <span className="visually-hidden">Account: {account.name}</span>
        </MenuTrigger>
        <MenuContent className={styles.menu} sideOffset={8} align={placement === "rail" ? "end" : "end"} side={placement === "rail" ? "right" : "bottom"}>
          <MenuGroup>
            <MenuGroupLabel className={styles.menuWho}>
              <span className={styles.whoName}>{account.name}</span>
              <span className={styles.whoNote}>{account.email}</span>
            </MenuGroupLabel>
            <MenuItem className={styles.menuItem} render={<Link href="/account" />}>
              Account
            </MenuItem>
            <MenuItem className={styles.menuItem} render={<Link href="/account/security" />}>
              Security
            </MenuItem>
          </MenuGroup>
          <MenuSeparator className={styles.menuSeparator} />
          <MenuItem value="sign-out" className={styles.menuItem}>
            Sign out
          </MenuItem>
        </MenuContent>
      </Menu>
    )
  }
  if (account) {
    return (
      <span className={styles.accountButton} role="img" aria-label={`Signed in as ${account.name}`}>
        <span className={styles.avatar} aria-hidden="true">
          {account.initials}
        </span>
      </span>
    )
  }
  return (
    <span className={styles.accountButton} role="img" aria-label="Not signed in">
      <span className={styles.avatar} data-empty="" aria-hidden="true">
        <UserRound />
      </span>
    </span>
  )
}
