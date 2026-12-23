"use client"

import { ChevronRight } from "lucide-react"
import { useState, type ReactNode } from "react"
import styles from "./disclosure.module.css"

export interface DisclosureProps {
  // Plain words for what is inside ("More options", "Restore on a new server").
  title: ReactNode
  // A quieter line at the end of the summary: what is set inside, when it helps to know without opening.
  summary?: ReactNode
  // Open from the start: use it when anything inside is required or already set. It also opens when this turns true
  // later, and never closes by itself: emptying the last field inside doesn't fold it away under the person.
  defaultOpen?: boolean
  // Something inside is wrong: it opens each time this turns true, even if the person had closed it.
  invalid?: boolean
  id?: string
  children: ReactNode
}

// Rarely used or technical content folded behind one plain-worded line. Native <details>, so it works without
// script and keeps its own keyboard handling.
export function Disclosure({ title, summary, defaultOpen = false, invalid = false, id, children }: DisclosureProps) {
  const [open, setOpen] = useState(defaultOpen || invalid)
  const [seen, setSeen] = useState({ defaultOpen, invalid })
  if (seen.defaultOpen !== defaultOpen || seen.invalid !== invalid) {
    setSeen({ defaultOpen, invalid })
    if ((defaultOpen && !seen.defaultOpen) || (invalid && !seen.invalid)) setOpen(true)
  }
  return (
    <details className={styles.disclosure} open={open} onToggle={(event) => setOpen(event.currentTarget.open)} id={id}>
      <summary>
        <ChevronRight aria-hidden="true" className={styles.chevron} />
        <span className={styles.title}>{title}</span>
        {summary ? <span className={styles.summary}>{summary}</span> : null}
      </summary>
      <div className={styles.body}>{children}</div>
    </details>
  )
}
