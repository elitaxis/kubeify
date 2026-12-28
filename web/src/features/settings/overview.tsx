import { ChevronRight } from "lucide-react"
import type { ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { attentionLabel, type AttentionMark } from "@/components/shell/attention"
import { AttentionDot } from "@/components/shell/sidebar-nav"
import { Skeleton } from "@/components/ui/skeleton"
import type { AppLink } from "@/lib/links"
import styles from "./settings.module.css"

export interface OverviewRow {
  link: AppLink
  name: string
  // What's there now, in a few words. `undefined` while it loads.
  summary: ReactNode | undefined
  // Something on that page (or under it) needs a look: the shell's attention dot after the name.
  attention?: AttentionMark | null
}

// One ruled row per place, each row the link: its name and what's in it now. The pages themselves hold the
// actions, so a row never repeats one.
export function OverviewRows({ label, rows }: { label: string; rows: readonly OverviewRow[] }) {
  return (
    <ul className={styles.rows} aria-label={label}>
      {rows.map((row) => (
        <li key={row.name} className={styles.rowItem}>
          <Link {...row.link} className={styles.row}>
            <span className={styles.rowName}>
              {row.name}
              <AttentionDot mark={row.attention ?? null} />
            </span>
            <span className={styles.rowSummary}>{row.summary === undefined ? <Skeleton width="9rem" /> : row.summary}</span>
            <ChevronRight aria-hidden="true" className={styles.rowChevron} />
            {/* Last, so the row still reads name first, then what's there. */}
            {row.attention ? <span className="visually-hidden">{attentionLabel("", row.attention)}</span> : null}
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
