"use client"

import { ChevronLeft, ChevronRight } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { usePathname } from "next/navigation"
import type { ReactNode } from "react"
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
  return (
    <div className={styles.body} data-subnav-shell="" data-index={(index && phoneIndexNav) || undefined}>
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
                {group.items.map((item) => (
                  <li key={item.href}>
                    <Link href={item.href} className={styles.link} aria-current={item.href === current ? "page" : undefined}>
                      {item.label}
                    </Link>
                  </li>
                ))}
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
  return (
    <ul className={styles.list} data-step={direction}>
      <li>
        <Link href={href} className={styles.link} data-step={direction}>
          {direction === "up" ? <ChevronLeft aria-hidden="true" className={styles.stepIcon} /> : null}
          <span>{label}</span>
          {direction === "into" ? <ChevronRight aria-hidden="true" className={styles.stepIcon} /> : null}
        </Link>
      </li>
    </ul>
  )
}
