"use client"

import type { Route } from "next"
import Link from "next/link"
import { usePathname } from "next/navigation"
import type { ReactNode } from "react"
import type { SubnavGroup } from "@/features/settings/nav"
import styles from "./subnav.module.css"

// A page body with its section's navigation on the left. On phones the list shows only on the
// section's index page; deeper pages lead back through the breadcrumb.
export function SubnavBody({ label, groups, indexHref, children }: { label: string; groups: readonly SubnavGroup[]; indexHref: Route; children: ReactNode }) {
  const pathname = usePathname()
  const current = groups
    .flatMap((group) => group.items)
    .filter((item) => pathname === item.href || pathname.startsWith(`${item.href}/`))
    .sort((a, b) => b.href.length - a.href.length)[0]?.href
  return (
    <div className={styles.body} data-index={pathname === indexHref || undefined}>
      <nav aria-label={label} className={styles.nav}>
        {groups.map((group) => (
          <div key={group.label} className={styles.group}>
            <p className={styles.groupLabel} id={`subnav-${group.label}`}>
              {group.label}
            </p>
            <ul aria-labelledby={`subnav-${group.label}`} className={styles.list}>
              {group.items.map((item) => (
                <li key={item.href}>
                  <Link href={item.href} className={styles.link} aria-current={item.href === current ? "page" : undefined}>
                    {item.label}
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>
      <div className={styles.content}>{children}</div>
    </div>
  )
}
