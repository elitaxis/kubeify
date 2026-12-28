import { useLocation } from "@tanstack/react-router"
import type { ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { attentionLabel, type AttentionMark } from "@/components/shell/attention"
import { useAttentionEntries } from "@/components/shell/attention-context"
import { AttentionDot } from "@/components/shell/sidebar-nav"
import { currentItem, type SubnavGroup } from "@/features/settings/nav"
import { addressOf } from "@/lib/links"
import styles from "./subnav.module.css"

// A page body with its section's navigation on the left. On phones the list is hidden: a group shows only on
// its own index page (`phoneIndex`), alone, and deeper pages lead back through the breadcrumb. Groups without
// one never show on phones, because their index lists the same places itself (the Settings overview).
export function SubnavBody({ label, groups, children }: { label: string; groups: readonly SubnavGroup[]; children: ReactNode }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const items = groups.flatMap((group) => group.items)
  const current = currentItem(items, pathname)?.to
  const indexGroup = groups.findIndex((group) => group.phoneIndex === pathname)
  // Each entry marks the item its page belongs to (the same longest match as the current item).
  const entries = useAttentionEntries()
  const marks = new Map<string, AttentionMark>()
  for (const entry of entries) {
    const owner = currentItem(items, addressOf(entry.link).split(/[?#]/)[0] ?? "")
    if (!owner) continue
    const before = marks.get(owner.to)
    marks.set(owner.to, { tone: before?.tone === "danger" || entry.tone === "danger" ? "danger" : "warning", count: (before?.count ?? 0) + 1 })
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
                  const found = marks.get(item.to) ?? null
                  return (
                    <li key={item.to}>
                      <Link to={item.to} className={styles.link} current={item.to === current ? "page" : undefined} aria-label={found ? attentionLabel(item.label, found) : undefined} data-attention={found ? found.tone : undefined}>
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
