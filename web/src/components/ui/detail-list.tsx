import type { ReactNode } from "react"
import styles from "./detail-list.module.css"

export interface DetailItem {
  term: string
  value: ReactNode
}

// Key-value facts about one thing. Terms are plain labels; values may hold Status, Copyable, links.
export function DetailList({ items, columns = 1, label }: { items: readonly DetailItem[]; columns?: 1 | 2; label?: string }) {
  return (
    <dl className={styles.list} data-columns={columns} aria-label={label}>
      {items.map((item) => (
        <div key={item.term} className={styles.row}>
          <dt className={styles.term}>{item.term}</dt>
          <dd className={styles.value}>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}
