import type { CSSProperties, ReactNode } from "react"
import styles from "./detail-list.module.css"

export interface DetailItem {
  term: string
  value: ReactNode
}

export interface DetailListProps {
  items: readonly DetailItem[]
  columns?: 1 | 2
  label?: string
  // Width of the term column; 136px fits most labels.
  termWidth?: string
}

// Key-value facts about one thing, one fact per ruled row. Values may hold Status, Copyable, links.
export function DetailList({ items, columns = 1, label, termWidth }: DetailListProps) {
  const style = termWidth ? ({ "--term-width": termWidth } as CSSProperties) : undefined
  return (
    <dl className={styles.list} data-columns={columns} aria-label={label} style={style}>
      {items.map((item) => (
        <div key={item.term} className={styles.row}>
          <dt className={styles.term}>{item.term}</dt>
          <dd className={styles.value}>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}
