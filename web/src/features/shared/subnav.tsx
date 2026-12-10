"use client"

import { ChevronLeft, ChevronRight } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { usePathname } from "next/navigation"
import type { ReactNode } from "react"
import { attentionLabel, pathMark, type AttentionMark } from "@/components/shell/attention"
import { useAttentionEntries } from "@/components/shell/attention-context"
import { AttentionDot } from "@/components/shell/sidebar-nav"
import { currentItem, type SubnavGroup } from "@/features/settings/nav"
import styles from "./subnav.module.css"

// A page body with its section's navigation on the left. On phones the list shows only on the
// section's index page (unless the index lists the same places itself, `phoneIndexNav={false}`);
// deeper pages lead back through the breadcrumb.
export function SubnavBody({
  label,
  groups,
  indexHref,
  before,
  after,
  phoneIndexNav = true,
  children,
}: {
  label: string
  groups: readonly SubnavGroup[]
  indexHref: Route
  // Above and below the groups: a way up to the parent list, a way into a nested one.
  before?: ReactNode
  after?: ReactNode
  phoneIndexNav?: boolean
  children: ReactNode
}) {
  const pathname = usePathname()
  const current = currentItem(
    groups.flatMap((group) => group.items),
    pathname,
  )?.href
  const index = pathname === indexHref
  // Each entry marks the item its page belongs to (the same longest match as the current item).
  const entries = useAttentionEntries()
  const items = groups.flatMap((group) => group.items)
  const marks = new Map<string, AttentionMark>()
  for (const entry of entries) {
    const owner = currentItem(items, entry.href.split(/[?#]/)[0] ?? entry.href)
    if (!owner) continue
    const before = marks.get(owner.href)
    marks.set(owner.href, { tone: before?.tone === "danger" || entry.tone === "danger" ? "danger" : "warning", count: (before?.count ?? 0) + 1 })
  }
  return (
    <div className={styles.body} data-index={(index && phoneIndexNav) || undefined}>
      <nav aria-label={label} className={styles.nav}>
        {before}
        {groups.map((group, position) => {
          const id = `subnav-${label}-${position}`.replace(/\s+/g, "-")
          return (
            <div key={group.label ?? position} className={styles.group}>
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
        {after}
      </nav>
      <div className={styles.content}>{children}</div>
    </div>
  )
}

// A step between nested lists: "Instance ›" into the instance's settings, "‹ Settings" back out.
export function SubnavStep({ href, label, direction }: { href: Route; label: string; direction: "into" | "up" }) {
  // Stepping into a list: marked when something in it needs attention.
  const entries = useAttentionEntries()
  const found = direction === "into" ? pathMark(entries, href.replace(/\/overview$/, "")) : null
  return (
    <ul className={styles.list} data-step={direction}>
      <li>
        <Link href={href} className={styles.link} data-step={direction} aria-label={found ? attentionLabel(label, found) : undefined}>
          {direction === "up" ? <ChevronLeft aria-hidden="true" className={styles.stepIcon} /> : null}
          <span className={styles.stepLabel}>
            {label}
            <AttentionDot mark={found} />
          </span>
          {direction === "into" ? <ChevronRight aria-hidden="true" className={styles.stepIcon} /> : null}
        </Link>
      </li>
    </ul>
  )
}
