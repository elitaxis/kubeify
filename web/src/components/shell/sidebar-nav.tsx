"use client"

import { Tooltip, TooltipContent, TooltipTrigger } from "@ui-sdk/react/tooltip"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { useSingleKeyShortcuts } from "@/components/theme/shortcut-keys-switch"
import { chordLabel, isCurrentPath, navItems } from "./nav-items"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

// The rail: the four sections as an icon over its name. The current one has a filled square behind its icon
// and its name in full weight. With single-key shortcuts on, a tooltip shows its G chord.
export function RailNav({ workspace }: { workspace?: Workspace }) {
  const pathname = usePathname()
  const keys = useSingleKeyShortcuts()
  const waiting = (workspace?.approvals?.count ?? 0) > 0
  return (
    <nav aria-label="Main" className={styles.railNav}>
      <ul className={styles.railList}>
        {navItems.map((item) => {
          const current = isCurrentPath(pathname, item.href)
          const Icon = item.icon
          const badge = item.href === "/projects" && waiting
          const link = (
            <>
              <span className={styles.railIcon}>
                <Icon aria-hidden="true" />
                {badge ? <span className={styles.railBadge} aria-hidden="true" /> : null}
              </span>
              <span className={styles.railLabel}>{item.label}</span>
            </>
          )
          return (
            <li key={item.href}>
              {keys ? (
                <Tooltip delay={300} type="description">
                  <TooltipTrigger render={<Link href={item.href} className={styles.railItem} aria-current={current ? "page" : undefined} />}>{link}</TooltipTrigger>
                  <TooltipContent className={styles.tip} side="right" sideOffset={6}>
                    <span className={styles.tipKeys} aria-hidden="true" data-shortcut-hint="">
                      <kbd>G</kbd>
                      <kbd>{item.chord === "," ? "," : item.chord.toUpperCase()}</kbd>
                    </span>
                    <span className="visually-hidden" data-shortcut-hint="">
                      Shortcut: G then {chordLabel(item.chord)}
                    </span>
                  </TooltipContent>
                </Tooltip>
              ) : (
                <Link href={item.href} className={styles.railItem} aria-current={current ? "page" : undefined}>
                  {link}
                </Link>
              )}
            </li>
          )
        })}
      </ul>
    </nav>
  )
}

// Phones: the same four destinations as a tab bar at the bottom.
export function TabBar({ workspace }: { workspace?: Workspace }) {
  const pathname = usePathname()
  const waiting = (workspace?.approvals?.count ?? 0) > 0
  return (
    <nav aria-label="Main" className={styles.tabBar} data-shell-chrome="">
      {navItems.map((item) => {
        const current = isCurrentPath(pathname, item.href)
        const Icon = item.icon
        return (
          <Link key={item.href} href={item.href} className={styles.tabItem} aria-current={current ? "page" : undefined}>
            <Icon aria-hidden="true" />
            {item.href === "/projects" && waiting ? <span className={styles.tabBadge} aria-hidden="true" /> : null}
            {item.label}
          </Link>
        )
      })}
    </nav>
  )
}
