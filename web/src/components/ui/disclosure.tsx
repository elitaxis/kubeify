import { ChevronRight } from "lucide-react"
import type { ReactNode } from "react"
import styles from "./disclosure.module.css"

export interface DisclosureProps {
  // Plain words for what is inside ("More options", "Restore on a new server").
  title: ReactNode
  // A quieter line at the end of the summary: what is set inside, when it helps to know without opening.
  summary?: ReactNode
  // Open from the start: use it when anything inside is required, invalid or already set.
  defaultOpen?: boolean
  // A band of the page between rules, instead of a line inside a form.
  ruled?: boolean
  id?: string
  children: ReactNode
}

// Rarely used or technical content folded behind one plain-worded line. Native <details>, so it works without
// script and keeps its own keyboard handling.
export function Disclosure({ title, summary, defaultOpen = false, ruled = false, id, children }: DisclosureProps) {
  return (
    <details className={styles.disclosure} data-ruled={ruled ? "" : undefined} open={defaultOpen || undefined} id={id}>
      <summary>
        <ChevronRight aria-hidden="true" className={styles.chevron} />
        <span className={styles.title}>{title}</span>
        {summary ? <span className={styles.summary}>{summary}</span> : null}
      </summary>
      <div className={styles.body}>{children}</div>
    </details>
  )
}
