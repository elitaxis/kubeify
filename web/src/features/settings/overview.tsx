"use client"

import { ChevronRight } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import type { ReactNode } from "react"
import { Skeleton } from "@/components/ui/skeleton"
import styles from "./settings.module.css"

export interface OverviewRow {
  href: Route
  name: string
  // What's there now, in a few words. `undefined` while it loads.
  summary: ReactNode | undefined
}

// One ruled row per place, each row the link: its name and what's in it now. The pages themselves hold the
// actions, so a row never repeats one.
export function OverviewRows({ label, rows }: { label: string; rows: readonly OverviewRow[] }) {
  return (
    <ul className={styles.rows} aria-label={label}>
      {rows.map((row) => (
        <li key={row.href} className={styles.rowItem}>
          <Link href={row.href} className={styles.row}>
            <span className={styles.rowName}>{row.name}</span>
            <span className={styles.rowSummary}>{row.summary === undefined ? <Skeleton width="9rem" /> : row.summary}</span>
            <ChevronRight aria-hidden="true" className={styles.rowChevron} />
          </Link>
        </li>
      ))}
    </ul>
  )
}

// "3 people · 1 pending invite": the parts that are known, joined.
export function joined(...parts: (ReactNode | null | undefined | false)[]): ReactNode {
  const shown = parts.filter((part): part is ReactNode => part !== null && part !== undefined && part !== false && part !== "")
  return shown.map((part, index) => (
    <span key={index} className={styles.part}>
      {part}
    </span>
  ))
}
