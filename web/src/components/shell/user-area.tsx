"use client"

import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@ui-sdk/react/menu"
import { ChevronsUpDown, UserRound } from "lucide-react"
import Link from "next/link"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

function Who({ account }: { account: Workspace["account"] }) {
  return (
    <>
      <span className={styles.avatar} aria-hidden="true">
        {account.initials}
      </span>
      <span className={styles.who}>
        <span className={styles.whoName}>{account.name}</span>
        <span className={styles.whoNote}>{account.email}</span>
      </span>
    </>
  )
}

export function UserArea({ account, onSignOut, onNavigate }: { account?: Workspace["account"]; onSignOut?: () => void; onNavigate?: () => void }) {
  if (account && onSignOut) {
    return (
      <Menu onAction={(value) => (value === "sign-out" ? onSignOut() : undefined)}>
        <MenuTrigger className={`${styles.account} ${styles.accountButton}`}>
          <Who account={account} />
          <ChevronsUpDown aria-hidden="true" className={styles.orgChevron} />
        </MenuTrigger>
        <MenuContent className={styles.menu} sideOffset={4} align="start" side="top">
          <MenuItem className={styles.menuItem} render={<Link href="/account" onClick={onNavigate} />}>
            Account
          </MenuItem>
          <MenuItem className={styles.menuItem} render={<Link href="/account/security" onClick={onNavigate} />}>
            Security
          </MenuItem>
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
      <div className={styles.account}>
        <Who account={account} />
      </div>
    )
  }
  return (
    <div className={styles.account}>
      <span className={styles.avatar} data-empty="" aria-hidden="true">
        <UserRound />
      </span>
      <span className={styles.who}>
        <span className={styles.whoName}>Not signed in</span>
      </span>
    </div>
  )
}
