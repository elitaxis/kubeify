"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import type { ReactNode } from "react"
import { attentionLabel, type AttentionMark } from "@/components/shell/attention"
import { useAttentionEntries } from "@/components/shell/attention-context"
import { AttentionDot } from "@/components/shell/sidebar-nav"
import { currentItem, type SubnavGroup } from "@/features/settings/nav"
import styles from "./subnav.module.css"

// A page body with its section's navigation on the left. On phones the list is hidden: a group shows only on
// its own index page (`phoneIndex`), alone, and deeper pages lead back through the breadcrumb. Groups without
// one never show on phones, because their index lists the same places itself (the Settings overview).
export function SubnavBody({ label, groups, children }: { label: string; groups: readonly SubnavGroup[]; children: ReactNode }) {
  const pathname = usePathname()
  const items = groups.flatMap((group) => group.items)
  const current = currentItem(items, pathname)?.href
  const indexGroup = groups.findIndex((group) => group.phoneIndex === pathname)
  // Each entry marks the item its page belongs to (the same longest match as the current item).
  const entries = useAttentionEntries()
  const marks = new Map<string, AttentionMark>()
  for (const entry of entries) {
    const owner = currentItem(items, entry.href.split(/[?#]/)[0] ?? entry.href)
    if (!owner) continue
    const before = marks.get(owner.href)
    marks.set(owner.href, { tone: before?.tone === "danger" || entry.tone === "danger" ? "danger" : "warning", count: (before?.count ?? 0) + 1 })
  }
  return (
    <div className={styles.body} data-subnav-shell="" data-index={indexGroup >= 0 || undefined}>
      <nav aria-label={label} className={styles.nav}>
        {groups.map((group, position) => {
          const id = `subnav-${label}-${position}`.replace(/\s+/g, "-")
          return (
            <div key={group.label ?? position} className={styles.group} data-phone-listed={position === indexGroup || undefined}>
              {group.label ? (
                <p className={styles.groupLabel} id={id}>
                  {group.label}
                </p>
              ) : null}
              <ul aria-labelledby={group.label ? id : undefined} className={styles.list}>
                {group.items.map((item) => {
                  const found = marks.get(item.href) ?? null
                  return (
                    <li key={item.href}>
                      <Link href={item.href} className={styles.link} aria-current={item.href === current ? "page" : undefined} aria-label={found ? attentionLabel(item.label, found) : undefined} data-attention={found ? found.tone : undefined}>
                        {item.label}
                        <AttentionDot mark={found} />
                      </Link>
                    </li>
                  )
                })}
              </ul>
            </div>
          )
        })}
      </nav>
      <div className={styles.content}>{children}</div>
    </div>
  )
}
