"use client"

import { Menu, MenuContent, MenuGroup, MenuGroupLabel, MenuItem, MenuTrigger } from "@ui-sdk/react/menu"
import { Check, ChevronsUpDown } from "lucide-react"
import { BrandMark } from "./brand"
import styles from "./shell.module.css"

export function WorkspaceSwitcher({ org, orgs }: { org: string; orgs: readonly string[] }) {
  return (
    <Menu>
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
          {orgs.map((name) => (
            <MenuItem key={name} value={name} className={styles.menuItem}>
              <span translate="no">{name}</span>
              {name === org ? <Check aria-label="current" className={styles.menuCheck} /> : null}
            </MenuItem>
          ))}
        </MenuGroup>
      </MenuContent>
    </Menu>
  )
}
