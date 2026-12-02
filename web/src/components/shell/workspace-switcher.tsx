"use client"

import { Menu, MenuContent, MenuGroup, MenuGroupLabel, MenuItem, MenuTrigger } from "@ui-sdk/react/menu"
import { Check, ChevronsUpDown } from "lucide-react"
import Link from "next/link"
import { BrandMark } from "./brand"
import type { WorkspaceOrg } from "./workspace"
import styles from "./shell.module.css"

export function WorkspaceSwitcher({
  org,
  orgs,
  currentId,
  onSelect,
}: {
  org: string
  orgs: readonly WorkspaceOrg[]
  currentId?: string
  onSelect?: (id: string) => void
}) {
  // A single org needs no switcher: the UI stays single-org until a second one exists.
  if (orgs.length < 2) {
    return (
      <Link href="/projects" className={styles.org} translate="no">
        <BrandMark />
        <span className={styles.orgName}>{org}</span>
      </Link>
    )
  }
  const current = currentId ?? orgs.find((item) => item.name === org)?.id
  return (
    <Menu onAction={(value) => (typeof value === "string" ? onSelect?.(value) : undefined)}>
      <MenuTrigger className={styles.org} aria-label={`Organization: ${org}. Switch organization`}>
        <BrandMark />
        <span className={styles.orgName} translate="no">
          {org}
        </span>
        <ChevronsUpDown aria-hidden="true" className={styles.orgChevron} />
      </MenuTrigger>
      <MenuContent className={styles.menu} sideOffset={4} align="start">
        <MenuGroup>
          <MenuGroupLabel className={styles.menuLabel}>Organizations</MenuGroupLabel>
          {orgs.map((item) => (
            <MenuItem key={item.id} value={item.id} className={styles.menuItem}>
              <span translate="no">{item.name}</span>
              {item.id === current ? <Check aria-label="current" className={styles.menuCheck} /> : null}
            </MenuItem>
          ))}
        </MenuGroup>
      </MenuContent>
    </Menu>
  )
}
